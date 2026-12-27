// Runs the InputInjector on its own serial queue: input arrives on the core's network thread
// and must never wait on anything; ordering is preserved by the serial queue.

import ApplicationServices
import Foundation

final class InputPipeline: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.clawrdp.input", qos: .userInteractive)
    private let injector: InputInjector
    private var trusted = false
    private var lastTrustCheck = 0.0

    /// Called after each mouse-position-affecting input with the cursor position in
    /// session pixels. The server turns this into a ~10-byte RDP pointer-position PDU
    /// so the client's local cursor follows the hand instantly instead of waiting for
    /// a video frame — this is what makes remote control feel 1:1.
    var cursorPositionEcho: ((Int, Int) -> Void)?

    /// Called for every user input event. Input activity predicts an on-screen change,
    /// so the video session boosts to its max frame rate BEFORE the change is captured.
    var inputActivityHandler: (() -> Void)?

    private var lastPublishedPosition: (x: Int, y: Int)?

    init(swapControlCommand: Bool, poster: EventPoster = SystemEventPoster()) {
        let bounds = CGDisplayBounds(CGMainDisplayID())
        injector = InputInjector(
            mapper: CoordinateMapper(sessionWidth: bounds.width, sessionHeight: bounds.height, displayBounds: bounds),
            swapControlCommand: swapControlCommand, poster: poster)
    }

    func handle(_ input: ClientInput) {
        queue.async { [self] in
            // CGEvent posting silently does nothing without Accessibility; re-check now and then
            // so a grant made mid-session starts working without a reconnect.
            let now = ProcessInfo.processInfo.systemUptime
            if !trusted, now - lastTrustCheck > 2 {
                trusted = AXIsProcessTrusted()
                lastTrustCheck = now
            }
            if trusted {
                inputActivityHandler?()
                injector.handle(input)
                publishPosition(while: input)
                if case .touch(_, let flags, _, _) = input, flags & 0x0001 != 0 {
                    // Press-and-hold fires only if the finger stays still; tick checks that.
                    self.queue.asyncAfter(deadline: .now() + InputInjector.longPressDelay + 0.05) { [self] in
                        injector.tick()
                    }
                }
            }
        }
    }

    /// Echoes the cursor position (session pixels) after position-affecting inputs.
    private func publishPosition(while input: ClientInput) {
        guard let cursorPositionEcho else { return }
        let point: CGPoint
        switch input {
        case let .move(x, y), let .touch(_, _, x, y):
            point = CGPoint(x: x, y: y) // exact session pixels from the client
        case .relativeMove, .button:
            point = mapper.sessionPoint(display: injector.cursorDisplayPoint)
        case .key, .unicode, .sync, .wheel:
            return // cursor didn't move
        }
        let px = Int(point.x.rounded()), py = Int(point.y.rounded())
        guard lastPublishedPosition?.x != px || lastPublishedPosition?.y != py else { return }
        lastPublishedPosition = (x: px, y: py)
        // Rate-limit to ~60/s and always carry the LATEST position: a burst of pointer
        // PDUs queuing behind large video frames reaches the client as a stream of stale
        // positions, which the client renders as the cursor jumping around.
        let now = ProcessInfo.processInfo.systemUptime
        if now - lastEchoTime >= 1.0 / 60 {
            lastEchoTime = now
            cursorPositionEcho(px, py)
        } else {
            pendingEcho = (px, py)
            if !echoFlushScheduled {
                echoFlushScheduled = true
                queue.asyncAfter(deadline: .now() + 1.0 / 60) { [weak self] in
                    guard let self, let pending = self.pendingEcho else { self?.echoFlushScheduled = false; return }
                    self.pendingEcho = nil
                    self.echoFlushScheduled = false
                    self.lastPublishedPosition = pending
                    self.cursorPositionEcho?(pending.x, pending.y)
                }
            }
        }
    }
    private var lastEchoTime = 0.0
    private var pendingEcho: (x: Int, y: Int)?
    private var echoFlushScheduled = false

    /// Session started or resized: map client coordinates onto the display being shown.
    func setSession(width: Int, height: Int, displayBounds bounds: CGRect) {
        queue.async { [self] in
            injector.mapper = CoordinateMapper(sessionWidth: Double(width), sessionHeight: Double(height),
                                               displayBounds: bounds)
        }
    }

    func setSwapControlCommand(_ swap: Bool) {
        queue.async { [self] in injector.swapControlCommand = swap }
    }

    /// Lifts all held keys and buttons (session ended).
    func releaseAll() {
        queue.async { [self] in injector.releaseAll() }
    }

    /// Session pixels per display point, for cursor scaling.
    /// Always read on `queue` (this queue is where `setSession` mutates it), so no
    /// synchronization is needed — a `queue.sync` here would deadlock if called while
    /// already running on `queue` (EXC_BREAKPOINT crash, fixed 2026-12-27).
    var mapper: CoordinateMapper {
        injector.mapper
    }

    /// Called from the CursorPublisher's main-actor timer — read without `queue.sync`
    /// so the main thread can never block behind a burst of input events (and so this
    /// can never deadlock if ever called while already running on `queue`).
    func currentScale() -> Double {
        injector.mapper.scale
    }
}
