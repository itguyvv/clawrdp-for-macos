// Turns client input into macOS events (CGEvent at the HID tap). Requires Accessibility.
//
// State it keeps, because RDP sends deltas of state rather than full snapshots:
// held keys (for modifier flags and auto-repeat), held mouse buttons (drag event types),
// pointer position (relative motion, clicks), click counts (double/triple click), Caps Lock,
// and pending UTF-16 high surrogates. `releaseAll()` lifts everything on disconnect so a
// dropped session never leaves a key or button stuck down on the Mac.

import AppKit
import Carbon.HIToolbox
import CoreGraphics

/// Where events go. Production posts to the system; tests record.
protocol EventPoster: AnyObject {
    func post(_ event: CGEvent)
    func postMediaKey(_ key: ScancodeMap.MediaKey, down: Bool)
}

final class SystemEventPoster: EventPoster {
    func post(_ event: CGEvent) {
        event.post(tap: .cghidEventTap)
    }

    func postMediaKey(_ key: ScancodeMap.MediaKey, down: Bool) {
        let state = down ? 0xA : 0xB
        let event = NSEvent.otherEvent(
            with: .systemDefined, location: .zero, modifierFlags: NSEvent.ModifierFlags(rawValue: UInt(state << 8)),
            timestamp: 0, windowNumber: 0, context: nil, subtype: 8,
            data1: Int((key.rawValue << 16) | Int32(state << 8)), data2: -1)
        event?.cgEvent?.post(tap: .cghidEventTap)
    }
}

/// Client input, as decoded by the core (mirrors `CtInputEvent`).
enum ClientInput: Equatable, Sendable {
    case key(scancode: UInt8, extended: Bool, down: Bool)
    case unicode(UInt16, down: Bool)
    case sync(capsLock: Bool)
    case move(x: Int, y: Int)
    case relativeMove(dx: Int, dy: Int)
    case button(Int, down: Bool)
    case wheel(vertical: Int, horizontal: Int)
    /// One MS-RDPEI touch contact. `flags`: 1 down, 2 update, 4 up, 8 in-range,
    /// 0x10 in-contact, 0x20 canceled. `x`, `y` in session pixels.
    case touch(contactId: Int, flags: UInt32, x: Int, y: Int)
}

final class InputInjector {
    /// Pixels scrolled per 120 wheel units (one notch).
    static let pixelsPerNotch = 40.0

    var mapper: CoordinateMapper
    var swapControlCommand: Bool

    private let poster: EventPoster
    private let source = CGEventSource(stateID: .hidSystemState)
    private var heldKeys: Set<CGKeyCode> = []
    private var heldButtons: Set<Int> = []
    private var position: CGPoint
    private var capsLock = false
    private var highSurrogate: UInt16?
    private struct Click {
        let button: Int
        let time: TimeInterval
        let point: CGPoint
        let count: Int
    }

    private var lastClick: Click?

    /// The cursor position in display points (after the latest injected event).
    var cursorDisplayPoint: CGPoint { position }
    private var scrollRemainder = (vertical: 0.0, horizontal: 0.0)

    // Touch (MS-RDPEI) state. Contacts are tracked in display points; one finger taps,
    // swipes to scroll (content follows the finger), rests then drags with the left button,
    // or press-and-holds for a right click. Two fingers pan by centroid motion or zoom by
    // changing separation, and a quick two-finger tap is a right click.
    private struct TouchContact {
        var point: CGPoint
        let start: CGPoint
        let started: TimeInterval
        /// When the finger first left its resting spot. A finger that starts moving
        /// quickly is swiping (scroll); one that rested before moving is dragging.
        var firstMotionTime: TimeInterval?
        var moved = false
        var longPressed = false
    }
    private struct TwoFingerGesture {
        let first: Int
        let second: Int
        var initialDistance: CGFloat
        var lastDistance: CGFloat
        var lastCentroid: CGPoint
        var lastPoint: CGPoint
        let initialCentroid: CGPoint
        let started: TimeInterval
        var zooming = false
        var zoomAccumulator: CGFloat = 0
        var panned = false
    }
    private enum ScrollAxis {
        case vertical, horizontal
    }
    private enum SinglePhase {
        case pending
        case scrolling(ScrollAxis)
        case dragging
    }
    private enum TouchMode {
        case idle
        case single(Int, phase: SinglePhase)
        case twoFinger(TwoFingerGesture)
    }
    static let longPressDelay: TimeInterval = 0.5
    /// A finger that rests at least this long before it starts moving starts a left-button
    /// drag; moving sooner is a swipe that scrolls. Measured from touch-down to first
    /// movement, not to crossing `touchSlop`, so a slow continuous swipe still scrolls.
    static let dragHoldDelay: TimeInterval = 0.25
    static let touchSlop: CGFloat = 6
    /// Movement below this is treated as finger jitter while resting.
    private static let stillSlop: CGFloat = 1.5
    private static let touchDown: UInt32 = 0x0001
    private static let touchUpdate: UInt32 = 0x0002
    private static let touchUp: UInt32 = 0x0004
    private static let touchCanceled: UInt32 = 0x0020
    private var touches: [Int: TouchContact] = [:]
    private var touchMode: TouchMode = .idle
    private var panRemainder = (x: 0.0, y: 0.0)
    private let clock: () -> TimeInterval

    init(mapper: CoordinateMapper, swapControlCommand: Bool, poster: EventPoster = SystemEventPoster(),
         clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.mapper = mapper
        self.swapControlCommand = swapControlCommand
        self.poster = poster
        self.clock = clock
        self.position = CGPoint(x: mapper.displayBounds.midX, y: mapper.displayBounds.midY)
    }

    var currentFlags: CGEventFlags {
        var flags = CGEventFlags()
        for key in heldKeys {
            if let flag = ScancodeMap.modifierFlag(for: key) { flags.insert(flag) }
        }
        if capsLock { flags.insert(.maskAlphaShift) }
        return flags
    }

    func handle(_ input: ClientInput) {
        switch input {
        case let .key(scancode, extended, down): key(scancode: scancode, extended: extended, down: down)
        case let .unicode(unit, down): unicode(unit, down: down)
        case let .sync(caps): capsLock = caps
        case let .move(x, y): move(to: mapper.displayPoint(sessionX: Double(x), sessionY: Double(y)))
        case let .relativeMove(dx, dy):
            let scale = mapper.scale
            move(to: mapper.clamp(CGPoint(x: position.x + Double(dx) / scale, y: position.y + Double(dy) / scale)))
        case let .button(button, down): self.button(button, down: down)
        case let .wheel(vertical, horizontal): wheel(vertical: vertical, horizontal: horizontal)
        case let .touch(contactId, flags, x, y):
            touch(contactId: contactId, flags: flags,
                  at: mapper.displayPoint(sessionX: Double(x), sessionY: Double(y)))
        }
    }

    /// Releases every held key and button (call on disconnect).
    func releaseAll() {
        // End any in-flight touch sequence first: lift its left/right buttons through the
        // normal paths, then clear the contact table.
        if case .single(let id, let phase) = touchMode, case .dragging = phase,
           let contact = touches[id] {
            position = contact.point
            button(0, down: false)
        }
        touches.removeAll()
        touchMode = .idle
        panRemainder = (0, 0)
        for button in heldButtons.sorted() { self.button(button, down: false) }
        for key in heldKeys.sorted() {
            heldKeys.remove(key)
            postKey(key, down: false, isRepeat: false)
        }
        highSurrogate = nil
    }

    // MARK: Keyboard

    private func key(scancode: UInt8, extended: Bool, down: Bool) {
        switch ScancodeMap.target(scancode: scancode, extended: extended, swapControlCommand: swapControlCommand) {
        case .media(let mediaKey):
            poster.postMediaKey(mediaKey, down: down)
        case .key(let code):
            if Int(code) == kVK_CapsLock {
                if down { capsLock.toggle() }
                postKey(code, down: down, isRepeat: false)
                return
            }
            let isRepeat = down && heldKeys.contains(code)
            if down { heldKeys.insert(code) } else { heldKeys.remove(code) }
            postKey(code, down: down, isRepeat: isRepeat)
        case nil:
            break
        }
    }

    private func postKey(_ code: CGKeyCode, down: Bool, isRepeat: Bool) {
        guard let event = CGEvent(keyboardEventSource: source, virtualKey: code, keyDown: down) else { return }
        if ScancodeMap.modifierFlag(for: code) != nil || Int(code) == kVK_CapsLock {
            event.type = .flagsChanged
        }
        event.flags = currentFlags
        if isRepeat { event.setIntegerValueField(.keyboardEventAutorepeat, value: 1) }
        poster.post(event)
    }

    private func unicode(_ unit: UInt16, down: Bool) {
        var units = [unit]
        if UTF16.isLeadSurrogate(unit) {
            if down { highSurrogate = unit }
            return
        }
        if UTF16.isTrailSurrogate(unit) {
            guard let high = highSurrogate else { return }
            units = [high, unit]
            if !down { highSurrogate = nil }
        }
        guard let event = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: down) else { return }
        event.keyboardSetUnicodeString(stringLength: units.count, unicodeString: units)
        // Set flags explicitly: otherwise the HID-state source can leak a modifier that was
        // just released (seen live: "é" typed with Shift after Shift+1).
        event.flags = currentFlags
        poster.post(event)
    }

    // MARK: Touch

    private func touch(contactId: Int, flags: UInt32, at point: CGPoint) {
        let down = flags & Self.touchDown != 0
        let up = flags & Self.touchUp != 0
        let canceled = flags & Self.touchCanceled != 0
        let now = clock()
        let clamped = mapper.clamp(point)

        if down {
            // Ignore extra fingers while a gesture is active; a third finger ends a two-finger
            // gesture cleanly instead of being mistaken for a new one.
            if touches[contactId] == nil {
                touches[contactId] = TouchContact(point: clamped, start: clamped, started: now)
            }
            switch touchMode {
            case .idle:
                guard touches.count == 1 else { return }
                // Do not press or scroll yet: until the finger leaves the slop area it may
                // still be a tap, a long press, a swipe (scroll), or a resting drag.
                panRemainder = (0, 0)
                move(to: clamped)
                touchMode = .single(contactId, phase: .pending)
            case .single(let first, let phase):
                guard contactId != first, touches.count == 2,
                      let firstPoint = touches[first]?.point else { return }
                if case .dragging = phase { button(0, down: false) }
                panRemainder = (0, 0)
                let centroid = midpoint(firstPoint, clamped)
                let separation = distance(firstPoint, clamped)
                touchMode = .twoFinger(TwoFingerGesture(
                    first: first, second: contactId,
                    initialDistance: separation, lastDistance: separation,
                    lastCentroid: centroid, lastPoint: centroid,
                    initialCentroid: centroid, started: now))
            case .twoFinger:
                // Third finger: cancel the gesture, lifting any pointer button.
                endTwoFingerGesture(canceled: true, now: now)
            }
            return
        }

        // UPDATE or UP on an unknown contact (e.g. after a lost frame): ignore safely.
        guard touches[contactId] != nil else { return }

        if up {
            let contact = touches[contactId]!
            switch touchMode {
            case .single(let id, let phase) where id == contactId:
                touches.removeValue(forKey: contactId)
                switch phase {
                case .pending:
                    if !contact.longPressed && !canceled {
                        // A tap: press and lift at the touch point. Going through `button`
                        // keeps double/triple-tap click counts working.
                        position = clamped
                        button(0, down: true)
                        button(0, down: false)
                    }
                case .scrolling:
                    // A swipe scrolls and never turns into a click or drag on lift.
                    break
                case .dragging:
                    if !canceled { position = clamped }
                    button(0, down: false)
                }
                touchMode = .idle
            case .twoFinger:
                touches.removeValue(forKey: contactId)
                finishTwoFingerIfDone(now: now, canceled: canceled)
            default:
                touches.removeValue(forKey: contactId)
            }
            if touches.isEmpty, case .idle = touchMode {
                panRemainder = (0, 0)
            }
            return
        }

        // UPDATE
        let previous = touches[contactId]!.point
        touches[contactId]?.point = clamped
        switch touchMode {
        case .single(let id, let phase) where id == contactId:
            guard var contact = touches[id] else { return }
            switch phase {
            case .pending:
                if contact.longPressed {
                    // After the press-and-hold right click the pointer follows the finger
                    // without pressing another button; the menu stays open until lift.
                    contact.moved = true
                    touches[id] = contact
                    move(to: clamped)
                } else {
                    let displacement = distance(contact.start, clamped)
                    if contact.firstMotionTime == nil, displacement > Self.stillSlop {
                        contact.firstMotionTime = now
                    }
                    if displacement > Self.touchSlop {
                        contact.moved = true
                        touches[id] = contact
                        let motionStart = contact.firstMotionTime ?? now
                        if motionStart - contact.started >= Self.dragHoldDelay {
                            // The finger rested before moving: grab with the left button. This
                            // keeps window moves, scrollbar drags and text selection possible.
                            move(to: clamped)
                            button(0, down: true)
                            touchMode = .single(id, phase: .dragging)
                        } else {
                            // An ordinary swipe scrolls the content under the finger instead
                            // of synthesizing a left-button drag, which on macOS selects text.
                            let dx = clamped.x - contact.start.x
                            let dy = clamped.y - contact.start.y
                            let axis: ScrollAxis = abs(dy) >= abs(dx) ? .vertical : .horizontal
                            touchMode = .single(id, phase: .scrolling(axis))
                            accumulateScroll(dx: dx, dy: dy, at: clamped, axis: axis)
                        }
                    } else {
                        touches[id] = contact
                    }
                }
            case .scrolling(let axis):
                contact.moved = true
                touches[id] = contact
                accumulateScroll(dx: clamped.x - previous.x, dy: clamped.y - previous.y,
                                 at: clamped, axis: axis)
            case .dragging:
                contact.moved = true
                touches[id] = contact
                move(to: clamped)
            }
        case .twoFinger(var gesture):
            guard contactId == gesture.first || contactId == gesture.second else { return }
            guard let firstPoint = touches[gesture.first]?.point,
                  let secondPoint = touches[gesture.second]?.point else { return }
            let centroid = midpoint(firstPoint, secondPoint)
            let separation = distance(firstPoint, secondPoint)
            // Decide pinch vs pan from the displacement since the gesture started, not just
            // the last frame: when one finger's update arrives before the other's, the
            // interim separation changes even though the two fingers are moving together.
            // A pinch changes separation much more than the centroid moves; a pan moves the
            // centroid while keeping the spacing roughly stable.
            let separationChange = abs(separation - gesture.initialDistance)
            let centroidTravel = distance(gesture.initialCentroid, centroid)
            if !gesture.zooming,
               separationChange > max(Self.touchSlop, gesture.initialDistance * 0.08),
               separationChange > centroidTravel * 1.5 {
                gesture.zooming = true
                gesture.zoomAccumulator = 0
            }
            if gesture.zooming {
                let delta = separation - gesture.lastDistance
                gesture.zoomAccumulator += delta / max(gesture.initialDistance, 40)
                while gesture.zoomAccumulator >= 0.18 {
                    postZoomShortcut(in: true)
                    gesture.zoomAccumulator -= 0.18
                }
                while gesture.zoomAccumulator <= -0.18 {
                    postZoomShortcut(in: false)
                    gesture.zoomAccumulator += 0.18
                }
                gesture.lastDistance = separation
            } else {
                let dx = centroid.x - gesture.lastCentroid.x
                let dy = centroid.y - gesture.lastCentroid.y
                if abs(dx) > 0.01 || abs(dy) > 0.01 {
                    gesture.panned = true
                    accumulateScroll(dx: dx, dy: dy, at: centroid)
                }
                gesture.lastDistance = separation
            }
            gesture.lastCentroid = centroid
            gesture.lastPoint = centroid
            touchMode = .twoFinger(gesture)
        default:
            break
        }
    }

    /// Fires the press-and-hold right click for a still finger. Call shortly after touch
    /// down; it is safe to call at any time (it does nothing unless a still finger is down).
    func tick(_ now: TimeInterval? = nil) {
        let current = now ?? clock()
        guard case .single(let id, let phase) = touchMode, case .pending = phase,
              let contact = touches[id], !contact.longPressed, !contact.moved,
              current - contact.started >= Self.longPressDelay else { return }
        // Press-and-hold: open the context menu with a right click at the finger's position.
        // Further movement only moves the pointer (no drag or scroll) until the finger lifts.
        touches[id]?.longPressed = true
        position = contact.point
        button(1, down: true)
        button(1, down: false)
    }

    private func finishTwoFingerIfDone(now: TimeInterval, canceled: Bool) {
        guard touches.count < 2 else { return }
        endTwoFingerGesture(canceled: canceled, now: now)
    }

    /// Ends the two-finger gesture: a still, quick lift with no pan/zoom is a right click;
    /// otherwise any finger still down is ignored until it lifts so it cannot turn a scroll
    /// into an accidental drag.
    private func endTwoFingerGesture(canceled: Bool, now: TimeInterval) {
        if case .twoFinger(let gesture) = touchMode {
            let duration = now - gesture.started
            let drift = distance(gesture.initialCentroid, gesture.lastCentroid)
            let still = !gesture.panned && !gesture.zooming && drift < Self.touchSlop
            if !canceled && still && duration < 0.35 {
                position = gesture.lastPoint
                button(1, down: true)
                button(1, down: false)
            }
        }
        touchMode = .idle
    }

    private func midpoint(_ a: CGPoint, _ b: CGPoint) -> CGPoint {
        CGPoint(x: (a.x + b.x) / 2, y: (a.y + b.y) / 2)
    }

    private func distance(_ a: CGPoint, _ b: CGPoint) -> CGFloat {
        hypot(b.x - a.x, b.y - a.y)
    }

    /// Adds finger movement to the scroll wheel. With an axis, single-finger swipes lock to
    /// their dominant direction so tiny sideways drift does not scroll a vertical document
    /// sideways; two-finger pans pass no axis and can move both ways.
    private func accumulateScroll(dx: CGFloat, dy: CGFloat, at point: CGPoint,
                                  axis: ScrollAxis? = nil) {
        let moveX: CGFloat
        let moveY: CGFloat
        switch axis {
        case .vertical: moveX = 0; moveY = dy
        case .horizontal: moveX = dx; moveY = 0
        case nil: moveX = dx; moveY = dy
        }
        panRemainder.x += moveX
        panRemainder.y += moveY
        let px = panRemainder.x.rounded(.towardZero)
        let py = panRemainder.y.rounded(.towardZero)
        panRemainder.x -= px
        panRemainder.y -= py
        if px != 0 || py != 0 {
            postTouchScroll(dx: px, dy: py, at: point)
        }
    }

    /// Touch-style pan: content follows the fingers, so both wheel axes use the finger delta
    /// directly (matching the sign convention in `wheel(vertical:horizontal:)`).
    private func postTouchScroll(dx: CGFloat, dy: CGFloat, at point: CGPoint) {
        guard let event = CGEvent(scrollWheelEvent2Source: source, units: .pixel, wheelCount: 2,
                                  wheel1: Int32(dy.rounded()), wheel2: Int32(dx.rounded()), wheel3: 0) else {
            return
        }
        event.setIntegerValueField(.scrollWheelEventIsContinuous, value: 1)
        event.location = point
        event.flags = currentFlags
        position = mapper.clamp(point)
        poster.post(event)
    }

    /// Pinch is delivered as the macOS zoom shortcut (⌘= / ⌘-), which zooms in Safari, Preview,
    /// Photos, Finder and most document viewers without private gesture APIs.
    private func postZoomShortcut(in zoomIn: Bool) {
        let key: CGKeyCode = zoomIn ? CGKeyCode(kVK_ANSI_Equal) : CGKeyCode(kVK_ANSI_Minus)
        for down in [true, false] {
            guard let event = CGEvent(keyboardEventSource: source, virtualKey: key, keyDown: down) else {
                continue
            }
            event.flags = currentFlags.union(.maskCommand)
            poster.post(event)
        }
    }

    // MARK: Mouse

    private func move(to point: CGPoint) {
        position = point
        var type = CGEventType.mouseMoved
        var button = CGMouseButton.left
        if heldButtons.contains(0) {
            type = .leftMouseDragged
        } else if heldButtons.contains(1) {
            type = .rightMouseDragged
            button = .right
        } else if let other = heldButtons.min() {
            type = .otherMouseDragged
            button = CGMouseButton(rawValue: UInt32(other)) ?? .center
        }
        guard let event = CGEvent(mouseEventSource: source, mouseType: type, mouseCursorPosition: point,
                                  mouseButton: button) else { return }
        event.flags = currentFlags
        poster.post(event)
    }

    /// RDP button numbers: 0 left, 1 right, 2 middle, 3 X1/back, 4 X2/forward. These match
    /// CGMouseButton numbering (left 0, right 1, center 2, then 3, 4).
    private func button(_ button: Int, down: Bool) {
        if down { heldButtons.insert(button) } else { heldButtons.remove(button) }
        let type: CGEventType = switch (button, down) {
        case (0, true): .leftMouseDown
        case (0, false): .leftMouseUp
        case (1, true): .rightMouseDown
        case (1, false): .rightMouseUp
        case (_, true): .otherMouseDown
        case (_, false): .otherMouseUp
        }
        let cgButton = CGMouseButton(rawValue: UInt32(button)) ?? .left
        guard let event = CGEvent(mouseEventSource: source, mouseType: type, mouseCursorPosition: position,
                                  mouseButton: cgButton) else { return }
        event.setIntegerValueField(.mouseEventButtonNumber, value: Int64(button))
        event.setIntegerValueField(.mouseEventClickState, value: Int64(clickCount(button: button, down: down)))
        event.flags = currentFlags
        poster.post(event)
    }

    private func clickCount(button: Int, down: Bool) -> Int {
        let now = ProcessInfo.processInfo.systemUptime
        guard down else { return lastClick?.button == button ? lastClick?.count ?? 1 : 1 }
        var count = 1
        if let last = lastClick, last.button == button, now - last.time <= NSEvent.doubleClickInterval,
           abs(last.point.x - position.x) <= 4, abs(last.point.y - position.y) <= 4 {
            count = last.count + 1
        }
        lastClick = Click(button: button, time: now, point: position, count: count)
        return count
    }

    /// Wheel units (120 per notch) → continuous pixel scrolling. RDP +vertical is "wheel away
    /// from user" (scroll up) like CG's +wheel1; RDP +horizontal is "tilt right", CG's +wheel2 is
    /// left, hence the sign flip.
    private func wheel(vertical: Int, horizontal: Int) {
        scrollRemainder.vertical += Double(vertical) / 120 * Self.pixelsPerNotch
        scrollRemainder.horizontal += Double(-horizontal) / 120 * Self.pixelsPerNotch
        let dy = Int32(scrollRemainder.vertical.rounded(.towardZero))
        let dx = Int32(scrollRemainder.horizontal.rounded(.towardZero))
        scrollRemainder.vertical -= Double(dy)
        scrollRemainder.horizontal -= Double(dx)
        guard dx != 0 || dy != 0,
              let event = CGEvent(scrollWheelEvent2Source: source, units: .pixel, wheelCount: 2,
                                  wheel1: dy, wheel2: dx, wheel3: 0) else { return }
        event.setIntegerValueField(.scrollWheelEventIsContinuous, value: 1)
        event.location = position
        event.flags = currentFlags
        poster.post(event)
    }
}
