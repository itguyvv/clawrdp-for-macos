import AppKit
import Carbon.HIToolbox
import XCTest
@testable import ClawTank

/// Records events instead of posting them to the system.
final class RecordingPoster: EventPoster {
    var events: [CGEvent] = []
    var media: [(ScancodeMap.MediaKey, Bool)] = []
    func post(_ event: CGEvent) { events.append(event) }
    func postMediaKey(_ key: ScancodeMap.MediaKey, down: Bool) { media.append((key, down)) }
}

final class ScancodeMapTests: XCTestCase {
    private func map(_ code: UInt8, extended: Bool = false, swap: Bool = false) -> ScancodeMap.Target? {
        ScancodeMap.target(scancode: code, extended: extended, swapControlCommand: swap)
    }

    private func key(_ virtualKey: Int) -> ScancodeMap.Target { .key(CGKeyCode(virtualKey)) }

    func testLettersModifiersAndExtendedKeys() {
        XCTAssertEqual(map(0x1E), key(kVK_ANSI_A))
        XCTAssertEqual(map(0x48, extended: true), key(kVK_UpArrow))
        XCTAssertEqual(map(0x48), key(kVK_ANSI_Keypad8), "keypad 8 without E0")
        XCTAssertEqual(map(0x5B, extended: true), key(kVK_Command))
        XCTAssertEqual(map(0x56), key(kVK_ISO_Section), "ISO <> key")
        XCTAssertEqual(map(0x30, extended: true), .media(.volumeUp))
        XCTAssertNil(map(0x7F))
    }

    func testControlCommandSwap() {
        XCTAssertEqual(map(0x1D, swap: true), key(kVK_Command))
        XCTAssertEqual(map(0x1D, extended: true, swap: true), key(kVK_RightCommand))
        XCTAssertEqual(map(0x5B, extended: true, swap: true), key(kVK_Control))
        XCTAssertEqual(map(0x1E, swap: true), key(kVK_ANSI_A))
    }
}

final class CoordinateMapperTests: XCTestCase {
    func testCornersAndLetterbox() {
        // 1280x800-point display in a 1920x1080 session: scale 1.35 (height-bound), so the content
        // is 1728 px wide with 96 px bars left and right.
        let mapper = CoordinateMapper(sessionWidth: 1920, sessionHeight: 1080,
                                      displayBounds: CGRect(x: 0, y: 0, width: 1280, height: 800))
        XCTAssertEqual(mapper.scale, 1.35, accuracy: 0.0001)
        XCTAssertEqual(mapper.displayPoint(sessionX: 0, sessionY: 0), CGPoint(x: 0, y: 0), "clamped from the bar")
        let centre = mapper.displayPoint(sessionX: 960, sessionY: 540)
        XCTAssertEqual(centre.x, 640, accuracy: 0.1)
        XCTAssertEqual(centre.y, 400, accuracy: 0.1)
        let bottomRight = mapper.displayPoint(sessionX: 1919, sessionY: 1079)
        XCTAssertEqual(bottomRight, CGPoint(x: 1279, y: 799))
    }

    func testMatchesCaptureContentRect() {
        let config = ScreenCapture.Configuration(contentWidth: 1920, contentHeight: 1080, codedWidth: 1920,
                                                 codedHeight: 1088, displaySize: CGSize(width: 1280, height: 800))
        XCTAssertEqual(config.contentRect, CGRect(x: 0, y: 0, width: 1728, height: 1080).offsetBy(dx: 96, dy: 0))
    }
}

final class InputInjectorTests: XCTestCase {
    private func makeInjector(swap: Bool = false) -> (InputInjector, RecordingPoster) {
        let poster = RecordingPoster()
        let mapper = CoordinateMapper(sessionWidth: 1000, sessionHeight: 500,
                                      displayBounds: CGRect(x: 0, y: 0, width: 1000, height: 500))
        return (InputInjector(mapper: mapper, swapControlCommand: swap, poster: poster), poster)
    }

    private final class TestClock {
        var now: TimeInterval = 100
        func advance(_ seconds: TimeInterval) { now += seconds }
    }

    private func makeClockedInjector(swap: Bool = false) -> (InputInjector, RecordingPoster, TestClock) {
        let clock = TestClock()
        let poster = RecordingPoster()
        let mapper = CoordinateMapper(sessionWidth: 1000, sessionHeight: 500,
                                      displayBounds: CGRect(x: 0, y: 0, width: 1000, height: 500))
        let injector = InputInjector(mapper: mapper, swapControlCommand: swap, poster: poster,
                                     clock: { clock.now })
        return (injector, poster, clock)
    }

    func testShiftAppliesToFollowingKeysAndRepeatIsFlagged() {
        let (injector, poster) = makeInjector()
        injector.handle(.key(scancode: 0x2A, extended: false, down: true))   // shift
        injector.handle(.key(scancode: 0x1E, extended: false, down: true))   // a
        injector.handle(.key(scancode: 0x1E, extended: false, down: true))   // a (repeat)
        injector.handle(.key(scancode: 0x1E, extended: false, down: false))
        injector.handle(.key(scancode: 0x2A, extended: false, down: false))
        let events = poster.events
        XCTAssertEqual(events.map(\.type), [.flagsChanged, .keyDown, .keyDown, .keyUp, .flagsChanged])
        XCTAssertTrue(events[1].flags.contains(.maskShift))
        XCTAssertEqual(events[1].getIntegerValueField(.keyboardEventKeycode), Int64(kVK_ANSI_A))
        XCTAssertEqual(events[2].getIntegerValueField(.keyboardEventAutorepeat), 1)
        XCTAssertFalse(events[4].flags.contains(.maskShift), "shift released")
    }

    func testSwappedControlBecomesCommand() {
        let (injector, poster) = makeInjector(swap: true)
        injector.handle(.key(scancode: 0x1D, extended: false, down: true))
        injector.handle(.key(scancode: 0x2E, extended: false, down: true))   // c
        XCTAssertTrue(poster.events[1].flags.contains(.maskCommand), "Ctrl+C arrives as ⌘C")
    }

    func testClickDragAndDoubleClick() {
        let (injector, poster) = makeInjector()
        injector.handle(.move(x: 100, y: 50))
        injector.handle(.button(0, down: true))
        injector.handle(.move(x: 110, y: 50))
        injector.handle(.button(0, down: false))
        injector.handle(.button(0, down: true))   // same place, quickly: double click
        injector.handle(.button(0, down: false))
        injector.handle(.move(x: 200, y: 50))
        injector.handle(.button(0, down: true))   // moved away: single click again
        XCTAssertEqual(poster.events.map(\.type),
                       [.mouseMoved, .leftMouseDown, .leftMouseDragged, .leftMouseUp, .leftMouseDown, .leftMouseUp,
                        .mouseMoved, .leftMouseDown])
        XCTAssertEqual(poster.events[0].location, CGPoint(x: 100, y: 50))
        XCTAssertEqual(poster.events[1].getIntegerValueField(.mouseEventClickState), 1)
        XCTAssertEqual(poster.events[4].getIntegerValueField(.mouseEventClickState), 1,
                       "drag moved 10 px since the first press, beyond the 4 px double-click slop")
        XCTAssertEqual(poster.events[7].getIntegerValueField(.mouseEventClickState), 1)
    }

    func testDoubleClickInPlace() {
        let (injector, poster) = makeInjector()
        injector.handle(.move(x: 100, y: 50))
        for _ in 0..<3 {
            injector.handle(.button(0, down: true))
            injector.handle(.button(0, down: false))
        }
        let downs = poster.events.filter { $0.type == .leftMouseDown }
        let counts = downs.map { $0.getIntegerValueField(.mouseEventClickState) }
        XCTAssertEqual(counts, [1, 2, 3], "single, double, triple")
    }

    func testMiddleAndBackButtonsUseOtherMouseEvents() {
        let (injector, poster) = makeInjector()
        injector.handle(.button(2, down: true))
        injector.handle(.button(3, down: true))
        XCTAssertEqual(poster.events.map(\.type), [.otherMouseDown, .otherMouseDown])
        XCTAssertEqual(poster.events.map { $0.getIntegerValueField(.mouseEventButtonNumber) }, [2, 3])
    }

    func testWheelBecomesContinuousPixelScroll() {
        let (injector, poster) = makeInjector()
        injector.handle(.wheel(vertical: 120, horizontal: 0))
        injector.handle(.wheel(vertical: 0, horizontal: 120))
        injector.handle(.wheel(vertical: 1, horizontal: 0))   // below one pixel: accumulates
        XCTAssertEqual(poster.events.count, 2)
        XCTAssertEqual(poster.events[0].getIntegerValueField(.scrollWheelEventPointDeltaAxis1), 40)
        XCTAssertEqual(poster.events[1].getIntegerValueField(.scrollWheelEventPointDeltaAxis2), -40, "tilt right")
        XCTAssertEqual(poster.events[0].getIntegerValueField(.scrollWheelEventIsContinuous), 1)
    }

    func testReleaseAllLiftsHeldKeysAndButtons() {
        let (injector, poster) = makeInjector()
        injector.handle(.key(scancode: 0x1D, extended: false, down: true))
        injector.handle(.key(scancode: 0x1E, extended: false, down: true))
        injector.handle(.button(1, down: true))
        poster.events.removeAll()
        injector.releaseAll()
        XCTAssertEqual(Set(poster.events.map(\.type)), [.rightMouseUp, .keyUp, .flagsChanged])
        XCTAssertEqual(injector.currentFlags, [])
    }

    func testUnicodeAfterReleasedShiftCarriesNoShift() {
        let (injector, poster) = makeInjector()
        injector.handle(.key(scancode: 0x2A, extended: false, down: true))
        injector.handle(.key(scancode: 0x2A, extended: false, down: false))
        injector.handle(.unicode(0x00E9, down: true))
        XCTAssertFalse(try XCTUnwrap(poster.events.last).flags.contains(.maskShift))
    }

    func testMediaKeysAndUnicodeSurrogates() {
        let (injector, poster) = makeInjector()
        injector.handle(.key(scancode: 0x20, extended: true, down: true))
        XCTAssertEqual(poster.media.first?.0, .mute)
        injector.handle(.unicode(0xD83D, down: true))   // 😀 = D83D DE00
        injector.handle(.unicode(0xDE00, down: true))
        XCTAssertEqual(poster.events.count, 1, "high surrogate waits for its pair")
        var length = 0
        var chars = [UniChar](repeating: 0, count: 4)
        poster.events[0].keyboardGetUnicodeString(
            maxStringLength: 4, actualStringLength: &length, unicodeString: &chars)
        XCTAssertEqual(Array(chars.prefix(length)), [0xD83D, 0xDE00])
    }

    // MARK: Touch (MS-RDPEI)

    private static let touchDown: UInt32 = 0x19   // down | in-range | in-contact
    private static let touchMove: UInt32 = 0x1A   // update | in-range | in-contact
    private static let touchUp: UInt32 = 0x1C     // up | in-range | in-contact

    func testSingleFingerTapClicksAtTouchPoint() {
        let (injector, poster) = makeInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 100, y: 50))
        injector.handle(.touch(contactId: 1, flags: Self.touchUp, x: 100, y: 50))
        XCTAssertEqual(poster.events.map(\.type),
                       [.mouseMoved, .leftMouseDown, .leftMouseUp])
        XCTAssertEqual(poster.events.first?.location, CGPoint(x: 100, y: 50))
        XCTAssertEqual(poster.events.last?.location, CGPoint(x: 100, y: 50))
        XCTAssertTrue(poster.events.isEmpty == false)
    }

    func testSingleFingerSwipeScrollsInsteadOfSelectingText() {
        let (injector, poster, clock) = makeClockedInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 100, y: 300))
        clock.advance(0.02)
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 100, y: 260))
        clock.advance(0.02)
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 100, y: 200))
        injector.handle(.touch(contactId: 1, flags: Self.touchUp, x: 100, y: 200))

        let scrolls = poster.events.filter { $0.type == .scrollWheel }
        let vertical = scrolls.reduce(Int64(0)) {
            $0 + $1.getIntegerValueField(.scrollWheelEventPointDeltaAxis1)
        }
        let horizontal = scrolls.reduce(Int64(0)) {
            $0 + $1.getIntegerValueField(.scrollWheelEventPointDeltaAxis2)
        }
        XCTAssertEqual(scrolls.map(\.location), [CGPoint(x: 100, y: 260), CGPoint(x: 100, y: 200)])
        XCTAssertEqual(vertical, -100, "content follows the finger upward")
        XCTAssertEqual(horizontal, 0)
        XCTAssertTrue(scrolls.allSatisfy { $0.getIntegerValueField(.scrollWheelEventIsContinuous) == 1 })
        XCTAssertFalse(poster.events.contains {
            $0.type == .leftMouseDown || $0.type == .leftMouseUp || $0.type == .leftMouseDragged
        }, "a swipe must not synthesize a left-button drag (which selects text)")
        XCTAssertFalse(poster.events.contains { $0.type == .rightMouseDown })
    }

    func testSingleFingerSwipeLocksToItsDominantAxis() {
        let (injector, poster, clock) = makeClockedInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 300, y: 100))
        clock.advance(0.02)
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 240, y: 104))
        clock.advance(0.02)
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 160, y: 108))
        injector.handle(.touch(contactId: 1, flags: Self.touchUp, x: 160, y: 108))

        let scrolls = poster.events.filter { $0.type == .scrollWheel }
        let horizontal = scrolls.reduce(Int64(0)) {
            $0 + $1.getIntegerValueField(.scrollWheelEventPointDeltaAxis2)
        }
        let vertical = scrolls.reduce(Int64(0)) {
            $0 + $1.getIntegerValueField(.scrollWheelEventPointDeltaAxis1)
        }
        XCTAssertEqual(horizontal, -140)
        XCTAssertEqual(vertical, 0, "small sideways/vertical drift must not scroll the other axis")
        XCTAssertFalse(poster.events.contains { $0.type == .leftMouseDown || $0.type == .leftMouseDragged })
    }

    func testSlowContinuousSwipeStillScrollsEvenAfterHoldDelay() {
        let (injector, poster, clock) = makeClockedInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 100, y: 300))
        // A slow swipe starts moving right away but takes longer than dragHoldDelay to
        // travel touchSlop; it is still a swipe, not a press-and-hold drag.
        clock.advance(0.05)
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 100, y: 297))
        // 1 pt every 80 ms: it starts moving at 0.05 s, but does not cross touchSlop
        // until 0.37 s, well past dragHoldDelay. It must still count as a swipe.
        for y in stride(from: 296.0, through: 280.0, by: -1.0) {
            clock.advance(0.08)
            injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 100, y: Int(y)))
        }
        clock.advance(0.02)
        injector.handle(.touch(contactId: 1, flags: Self.touchUp, x: 100, y: 280))
        let scrolls = poster.events.filter { $0.type == .scrollWheel }
        XCTAssertGreaterThan(scrolls.count, 0)
        let vertical = scrolls.reduce(Int64(0)) {
            $0 + $1.getIntegerValueField(.scrollWheelEventPointDeltaAxis1)
        }
        XCTAssertEqual(vertical, -20)
        XCTAssertFalse(poster.events.contains {
            $0.type == .leftMouseDown || $0.type == .leftMouseUp || $0.type == .leftMouseDragged
        }, "slow swipe must scroll, not drag/select")
    }

    func testRestThenDragHoldsLeftButton() {
        let (injector, poster, clock) = makeClockedInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 100, y: 50))
        clock.advance(0.30)
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 115, y: 50))
        clock.advance(0.02)
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 140, y: 70))
        clock.advance(0.40)
        injector.tick()   // would fire a right click if the phase were still pending
        injector.handle(.touch(contactId: 1, flags: Self.touchUp, x: 140, y: 70))
        let dragged = poster.events.filter { $0.type == .leftMouseDragged }
        XCTAssertEqual(dragged.map(\.location), [CGPoint(x: 140, y: 70)])
        XCTAssertTrue(poster.events.contains { $0.type == .leftMouseDown })
        XCTAssertEqual(poster.events.last?.type, .leftMouseUp)
        XCTAssertEqual(poster.events.last?.location, CGPoint(x: 140, y: 70))
        XCTAssertFalse(poster.events.contains { $0.type == .scrollWheel })
        XCTAssertFalse(poster.events.contains { $0.type == .rightMouseDown })
    }

    func testTwoFingerPanScrollsAndDoesNotClick() {
        let (injector, poster) = makeInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 100, y: 100))
        injector.handle(.touch(contactId: 2, flags: Self.touchDown, x: 200, y: 100))
        XCTAssertFalse(poster.events.contains { $0.type == .leftMouseDown || $0.type == .leftMouseUp },
                       "a second finger cancels the pending tap without clicking")
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 120, y: 130))
        injector.handle(.touch(contactId: 2, flags: Self.touchMove, x: 220, y: 130))
        injector.handle(.touch(contactId: 1, flags: Self.touchUp, x: 120, y: 130))
        injector.handle(.touch(contactId: 2, flags: Self.touchUp, x: 220, y: 130))

        let scrolls = poster.events.filter { $0.type == .scrollWheel }
        let vertical = scrolls.reduce(Int64(0)) {
            $0 + $1.getIntegerValueField(.scrollWheelEventPointDeltaAxis1)
        }
        let horizontal = scrolls.reduce(Int64(0)) {
            $0 + $1.getIntegerValueField(.scrollWheelEventPointDeltaAxis2)
        }
        XCTAssertEqual(scrolls.map { $0.getIntegerValueField(.scrollWheelEventIsContinuous) },
                       Array(repeating: 1, count: scrolls.count))
        XCTAssertEqual(horizontal, 20, "content follows fingers horizontally")
        XCTAssertEqual(vertical, 30, "content follows fingers vertically")
        XCTAssertFalse(poster.events.contains { $0.type == .rightMouseDown || $0.type == .rightMouseUp },
                       "a pan is not a two-finger tap")
        XCTAssertFalse(poster.events.contains { $0.type == .leftMouseDragged },
                       "two-finger pan must not drag a selection")
    }

    func testTwoFingerTapRightClicksAtCentroid() {
        let (injector, poster, _) = makeClockedInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 100, y: 100))
        injector.handle(.touch(contactId: 2, flags: Self.touchDown, x: 200, y: 100))
        injector.handle(.touch(contactId: 1, flags: Self.touchUp, x: 100, y: 100))
        injector.handle(.touch(contactId: 2, flags: Self.touchUp, x: 200, y: 100))
        let rights = poster.events.filter { $0.type == .rightMouseDown || $0.type == .rightMouseUp }
        XCTAssertEqual(rights.map(\.type), [.rightMouseDown, .rightMouseUp])
        XCTAssertEqual(rights.first?.location, CGPoint(x: 150, y: 100))
        XCTAssertFalse(poster.events.contains { $0.type == .rightMouseDragged })
    }

    func testPressAndHoldRightClicksWithoutDragging() {
        let (injector, poster, clock) = makeClockedInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 300, y: 200))
        clock.advance(0.6)
        injector.tick()
        XCTAssertEqual(Array(poster.events.map(\.type).suffix(2)),
                       [.rightMouseDown, .rightMouseUp])
        XCTAssertEqual(poster.events.last?.location, CGPoint(x: 300, y: 200))
        XCTAssertFalse(poster.events.contains { $0.type == .leftMouseDown || $0.type == .leftMouseUp })
        let count = poster.events.count
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 320, y: 220))
        injector.handle(.touch(contactId: 1, flags: Self.touchUp, x: 320, y: 220))
        XCTAssertEqual(Array(poster.events.dropFirst(count).map(\.type)), [.mouseMoved],
                       "after a long press the pointer follows the finger without dragging or scrolling")
        XCTAssertFalse(poster.events.contains { $0.type == .scrollWheel })
    }

    func testMovingBeforeHoldTimeoutScrollsAndSuppressesRightClick() {
        let (injector, poster, clock) = makeClockedInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 300, y: 200))
        clock.advance(0.02)
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 300, y: 160))
        clock.advance(1.0)
        injector.tick()
        XCTAssertFalse(poster.events.contains { $0.type == .rightMouseDown })
        XCTAssertTrue(poster.events.contains { $0.type == .scrollWheel })
        XCTAssertFalse(poster.events.contains { $0.type == .leftMouseDragged })
    }

    func testPinchSendsZoomShortcuts() {
        let (injector, poster) = makeInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 100, y: 100))
        injector.handle(.touch(contactId: 2, flags: Self.touchDown, x: 200, y: 100))
        // Separate the fingers: zoom in (⌘=).
        injector.handle(.touch(contactId: 2, flags: Self.touchMove, x: 260, y: 100))
        let zoomsIn = poster.events.filter {
            $0.type == .keyDown && $0.getIntegerValueField(.keyboardEventKeycode) == Int64(kVK_ANSI_Equal)
        }
        XCTAssertGreaterThanOrEqual(zoomsIn.count, 2)
        XCTAssertTrue(zoomsIn.allSatisfy { $0.flags.contains(.maskCommand) })
        XCTAssertFalse(poster.events.contains { $0.type == .scrollWheel }, "pinch is zoom, not pan")
        // Bring them back together: zoom out (⌘-).
        injector.handle(.touch(contactId: 2, flags: Self.touchMove, x: 150, y: 100))
        let zoomsOut = poster.events.filter {
            $0.type == .keyDown && $0.getIntegerValueField(.keyboardEventKeycode) == Int64(kVK_ANSI_Minus)
        }
        XCTAssertGreaterThanOrEqual(zoomsOut.count, 2)
        injector.handle(.touch(contactId: 1, flags: Self.touchUp, x: 100, y: 100))
        injector.handle(.touch(contactId: 2, flags: Self.touchUp, x: 150, y: 100))
        XCTAssertFalse(poster.events.contains { $0.type == .rightMouseDown })
    }

    func testReleaseAllLiftsTouchDrag() {
        let (injector, poster, clock) = makeClockedInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 100, y: 100))
        clock.advance(0.30)
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 120, y: 120))
        injector.releaseAll()
        XCTAssertEqual(poster.events.last?.type, .leftMouseUp)
        XCTAssertEqual(poster.events.last?.location, CGPoint(x: 120, y: 120))
        XCTAssertFalse(injector.mapper.displayBounds.isEmpty)
    }

    func testReleaseAllDuringSwipeDoesNotEmitClickOrDrag() {
        let (injector, poster, clock) = makeClockedInjector()
        injector.handle(.touch(contactId: 1, flags: Self.touchDown, x: 100, y: 100))
        clock.advance(0.02)
        injector.handle(.touch(contactId: 1, flags: Self.touchMove, x: 100, y: 60))
        injector.releaseAll()
        XCTAssertTrue(poster.events.contains { $0.type == .scrollWheel })
        XCTAssertFalse(poster.events.contains {
            $0.type == .leftMouseDown || $0.type == .leftMouseUp || $0.type == .leftMouseDragged
        })
    }

}

final class CursorPublisherTests: XCTestCase {
    func testArrowRendersBottomUpWithinLimits() throws {
        let cursor = NSCursor.arrow
        let shape = try XCTUnwrap(CursorPublisher.render(cursor.image, hotSpot: cursor.hotSpot, scale: 1))
        XCTAssertLessThanOrEqual(max(shape.width, shape.height), CursorPublisher.maxSide)
        XCTAssertEqual(shape.bgra.count, shape.width * shape.height * 4)
        XCTAssertLessThan(shape.hotX, shape.width)
        XCTAssertLessThan(shape.hotY, shape.height)
        XCTAssertTrue(shape.bgra.enumerated().contains { $0.offset % 4 == 3 && $0.element == 255 }, "has opaque pixels")
    }

    func testLargeScaleIsCappedAndHotspotScales() throws {
        let image = NSImage(size: NSSize(width: 64, height: 64), flipped: false) { rect in
            NSColor.black.setFill()
            rect.fill()
            return true
        }
        let shape = try XCTUnwrap(CursorPublisher.render(image, hotSpot: NSPoint(x: 32, y: 32), scale: 2))
        XCTAssertEqual(shape.width, 32)
        XCTAssertEqual(shape.hotX, 16)
    }
}
