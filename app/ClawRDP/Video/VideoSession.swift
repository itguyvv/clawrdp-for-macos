// One client's video stream: ScreenCapture → (optional StatsOverlay) → H264Encoder → core.
//
// Backpressure is applied *before* encoding: if the core says a frame would not be sent, the
// captured frame is skipped (nothing was encoded, so the reference chain is intact). If the
// core ever refuses an encoded frame, the next frame is forced to be an IDR.
//
// Clients without an H.264 decoder (the Windows App on Android/iOS negotiates EGFX with
// AVC disabled) get the raw path instead: ScreenCapture → BGRA → core, which sends only the
// changed tiles as a hybrid of lossless ClearCodec (text/flat UI) and RemoteFX Progressive
// (photos/motion). Raw frames go through a one-slot mailbox: only the newest unsent frame is
// kept and retried until the core takes it, so a frame dropped under backpressure can't leave
// the client showing stale content on a now-static screen.
//
// H.264 sessions default to an automatic frame rate: 30 fps capture/encode for office and
// static content (half the encode work and bitrate of 60 fps), switching to 60 fps while the
// screen is in sustained motion and back to 30 fps after two quiet seconds.

import CoreMedia
import CoreVideo
import Foundation
import os

final class VideoSession: @unchecked Sendable {
    /// Monotonic counters; the controller turns deltas into per-second rates.
    struct Counters: Equatable {
        var capturedFrames = 0
        var encodeRequests = 0
        var skippedFrames = 0
        var encodedFrames = 0
        var keyframes = 0
        var sentBytes = 0
        var encodeSeconds = 0.0
    }

    let contentWidth: Int
    let contentHeight: Int
    private let server: RdpServer
    private let overlayEnabled: @Sendable () -> Bool
    private let lock = NSLock()
    private var counters = Counters()
    private var needKeyframe = true
    private var overlayText = ""
    private var encoder: H264Encoder?
    private var capture: ScreenCapture?
    private let overlay = StatsOverlay()
    private var adaptive: AdaptiveBitrate?
    private let log = Logger(subsystem: "dev.clawrdp.ClawRDP", category: "video")

    let target: DisplayTarget

    /// Capture/encode rate at session start (30 fps in automatic mode, or the fixed choice).
    let frameRate: Int
    /// Highest rate the session may use (60 fps boost target in automatic mode).
    let maxFrameRate: Int
    /// Automatic frame rate: 30 fps for office/static content, 60 fps while the screen moves.
    private let adaptiveFrameRate: Bool
    /// Active capture/encode rate, guarded by `lock`.
    private var currentFrameRate: Int
    private var lastAdaptActiveMotionFrames = 0
    private var quietSeconds = 0
    /// Downsampled luma grid of the previous frame, used to tell real motion from a ticking
    /// clock. Capture queue only.
    private var motion = FrameMotion()
    /// Captured frames whose luma changed noticeably since the previous frame, guarded by `lock`.
    private var activeMotionFrames = 0
    /// Mean luma (0...255) of the most recent captured frame, guarded by `lock`; 0 until the
    /// first frame. Lets the controller tell a black virtual display from a sending failure.
    private var lastCapturedLuma: Double = 0
    /// Raw path only: capture/submit rate the client can keep up with (30 or 15 fps). When the
    /// client's software decode can't drain near-lossless frames fast enough, acks lag behind,
    /// the core fills up and the server skips most frames — halving the rate halves the client
    /// decode load and bounds the perceived input latency. Guarded by `lock`.
    private var rawFps: Int = 30
    /// ABR ceilings for the 30 fps base and the 60 fps motion boost (set in `start`).
    private var baseTarget = 0
    private var boostTarget = 0
    /// Until-when recent user input keeps the session at max frame rate. User input is
    /// the *predictor* of an on-screen change: waiting for the motion detector to see
    /// enough changed frames means the first second of every interaction runs at the
    /// base rate — exactly the laggy feel this guards against. Guarded by `lock`.
    private var inputActiveUntil = Date.distantPast
    let bitRateFactor: Double
    /// Raw BGRA instead of H.264 (decided by the core from the client's capabilities).
    let isRaw: Bool

    // Raw path state: newest unsent frame (guarded by `lock`), its serial submit queue, the
    // retry timer and the core's byte counter at start (for the stats readout).
    private var pendingRaw: CVPixelBuffer?
    private var encodeLatencySamples: [Double] = []
    private let rawQueue = DispatchQueue(label: "dev.clawrdp.rawvideo", qos: .userInteractive)
    private var rawTimer: DispatchSourceTimer?
    private var coreBytesAtStart: UInt64 = 0

    /// Raw frames cost CPU and bandwidth per changed pixel; there's no point going faster.
    static let rawMaxFrameRate = 30

    /// Append-only perf forensics (os_log info is not persisted).
    nonisolated static func debugLog(_ line: String) {
        let stamped = "[\(Date())] \(line)\n"
        let url = URL(fileURLWithPath: NSString(string: "~/Library/Application Support/ClawRDP/capture-debug.log").expandingTildeInPath)
        if let handle = try? FileHandle(forWritingTo: url) {
            handle.seekToEndOfFile()
            handle.write(stamped.data(using: .utf8)!)
            try? handle.close()
        } else {
            try? stamped.data(using: .utf8)?.write(to: url)
        }
    }

    init(server: RdpServer, width: Int, height: Int, target: DisplayTarget, frameRate: Int = 30,
         maxFrameRate: Int? = nil, bitRateFactor: Double = 1,
         overlayEnabled: @escaping @Sendable () -> Bool) {
        self.server = server
        self.target = target
        let raw = server.videoCodec == .raw
        self.isRaw = raw
        let base = raw ? min(frameRate, Self.rawMaxFrameRate) : frameRate
        let ceiling = raw ? base : max(base, maxFrameRate ?? base)
        // H.264 sessions capture at the ceiling (60 fps) CONSTANTLY. The old 30<->60
        // switch reconfigured the ScreenCaptureKit stream on every transition; real
        // sessions flip-flopped several times a second (input boost vs. congestion
        // drop) and the reconfiguration storm stalled the capture stream entirely —
        // the encoder then sat at 0 fps and the picture froze (measured 2026-12-27).
        // Static content costs nothing at 60 fps (tiny P-frames), and ABR still
        // governs the bit rate, so nothing is lost by never switching.
        let h264Rate = raw ? base : ceiling
        self.frameRate = h264Rate
        self.maxFrameRate = h264Rate
        self.adaptiveFrameRate = false
        self.currentFrameRate = base
        self.bitRateFactor = bitRateFactor
        self.contentWidth = width
        self.contentHeight = height
        self.overlayEnabled = overlayEnabled
    }

    var codedWidth: Int { isRaw ? contentWidth : H264Encoder.Settings.aligned(contentWidth) }
    var codedHeight: Int { isRaw ? contentHeight : H264Encoder.Settings.aligned(contentHeight) }

    var isHardwareAccelerated: Bool { encoder?.isHardwareAccelerated ?? false }

    func snapshot() -> Counters {
        lock.withLock { counters }
    }

    /// ScreenCaptureKit callback accounting for the current stream (nil before capture starts).
    func captureStats() -> ScreenCapture.Stats? {
        lock.withLock { capture }?.stats
    }

    /// Text drawn by the overlay (set by the controller once per second).
    func setOverlayText(_ text: String) {
        lock.withLock { overlayText = text }
    }

    /// Active capture/encode frame rate (30 or 60 in automatic mode).
    var activeFrameRate: Int { lock.withLock { currentFrameRate } }

    /// Raw path only: adjusts the capture rate to the client's decode speed (30 or 15 fps).
    /// Returns true when the rate changed and capture must be updated.
    func setRawFrameRate(_ fps: Int) -> Bool {
        guard isRaw, fps != rawFps, fps == 15 || fps == 30 else { return false }
        let changed = lock.withLock { () -> Bool in
            if rawFps == fps { return false }
            rawFps = fps
            return true
        }
        if changed {
            capture?.setFrameRate(fps)
            log.info("Raw fps 30 → \(fps, privacy: .public) (matched to client decode speed)")
        }
        return changed
    }

    /// Current throttled raw frame rate (for the stats readout).
    var activeRawFrameRate: Int { lock.withLock { rawFps } }

    /// Mean luma of the most recent captured frame (0 until the first frame arrives).
    var capturedLuma: Double { lock.withLock { lastCapturedLuma } }

    /// Feeds one second of network measurements; returns the bit rate in use and whether the
    /// link looked congested. Also drives the automatic 30↔60 fps switch: at least half of the
    /// captured frames must show real pixel motion over the last second to raise the rate to
    /// 60 fps (and the link must not be congested); two quiet seconds — or congestion while
    /// boosted — bring it back to 30 fps. The ABR ceiling follows: the 60 fps target is the
    /// encoder's 60 fps default for the session size, the 30 fps target half of that.
    /// User input just arrived (key/mouse/touch). Boost to the max frame rate
    /// immediately — input activity predicts an on-screen change, and capturing at
    /// 60 fps halves the frame-interval wait for that change. Holds the boost while
    /// input keeps arriving (1.5 s tail), then the motion-based logic takes over.
    func noteInputActivity(now: Date = Date()) {
        guard !isRaw else { return }
        let boost = lock.withLock { () -> Bool in
            inputActiveUntil = now.addingTimeInterval(1.5)
            // Never re-boost while the link is congested: boost→congestion-drop→boost
            // flip-flops the capture rate every few hundred ms, and each switch
            // reconfigures the ScreenCaptureKit stream (which then drops frames).
            guard adaptiveFrameRate, currentFrameRate < maxFrameRate,
                  !(adaptive?.congested ?? false) else { return false }
            currentFrameRate = maxFrameRate
            quietSeconds = 0
            return true
        }
        guard boost else { return }
        encoder?.setExpectedFrameRate(maxFrameRate)
        let cap = lock.withLock { capture }
        cap?.setFrameRate(maxFrameRate)
        let target = boostTarget
        if let changed = lock.withLock({ adaptive?.setTarget(target) }) {
            encoder?.setBitRate(changed)
        }
        log.info("Input activity → \(self.maxFrameRate, privacy: .public) fps")
    }

    func adapt(_ sample: AdaptiveBitrate.Sample) -> (bitRate: Int, congested: Bool)? {
        let (changed, state, newRate, oldRate) = lock.withLock {
            () -> (Int?, AdaptiveBitrate?, Int?, Int) in
            var changed = adaptive?.update(sample)
            let congested = adaptive?.congested ?? false
            let old = currentFrameRate
            var new: Int?
            if adaptiveFrameRate {
                let active = activeMotionFrames - lastAdaptActiveMotionFrames
                lastAdaptActiveMotionFrames = activeMotionFrames
                let inputHold = Date() < inputActiveUntil
                if currentFrameRate < maxFrameRate {
                    let boostThreshold = max(15, frameRate / 2)
                    if inputHold, !congested {
                        currentFrameRate = maxFrameRate
                        quietSeconds = 0
                        new = currentFrameRate
                    } else if active >= boostThreshold, !congested {
                        currentFrameRate = maxFrameRate
                        quietSeconds = 0
                        new = currentFrameRate
                    }
                } else if currentFrameRate > frameRate {
                    if congested {
                        currentFrameRate = frameRate
                        quietSeconds = 0
                        new = currentFrameRate
                    } else if inputHold {
                        quietSeconds = 0
                    } else if active <= max(4, frameRate / 5) {
                        quietSeconds += 1
                        if quietSeconds >= 2 {
                            currentFrameRate = frameRate
                            quietSeconds = 0
                            new = currentFrameRate
                        }
                    } else {
                        quietSeconds = 0
                    }
                }
            }
            if let new, let moved = adaptive?.setTarget(new == maxFrameRate ? boostTarget : baseTarget) {
                changed = moved
            }
            return (changed, adaptive, new, old)
        }
        if let changed { encoder?.setBitRate(changed) }
        if let newRate {
            encoder?.setExpectedFrameRate(newRate)
            lock.withLock { capture }?.setFrameRate(newRate)
            log.info("Frame rate \(oldRate, privacy: .public) → \(newRate, privacy: .public) fps")
        }
        return state.map { ($0.current, $0.congested) }
    }

    func start() async throws {
        if isRaw {
            try await startRaw()
            return
        }
        let baseRate = H264Encoder.Settings.defaultBitRate(width: codedWidth, height: codedHeight, frameRate: frameRate)
        let boostRate = H264Encoder.Settings.defaultBitRate(width: codedWidth, height: codedHeight, frameRate: maxFrameRate)
        baseTarget = max(1_000_000, Int(Double(baseRate) * bitRateFactor))
        boostTarget = max(baseTarget, Int(Double(boostRate) * bitRateFactor))
        let settings = H264Encoder.Settings(
            width: codedWidth, height: codedHeight, frameRate: frameRate,
            averageBitRate: baseTarget,
            lowLatencyRateControl: true)  // ADR-016: tighter p95 encode latency
        lock.withLock { adaptive = AdaptiveBitrate(target: baseTarget) }
        let encoder = try H264Encoder(settings: settings) { [weak self] frame in
            self?.deliver(frame)
        }
        self.encoder = encoder
        log.info("Encoder \(settings.width)x\(settings.height) \(encoder.encoderID, privacy: .public)")

        let capture = ScreenCapture(
            onFrame: { [weak self] buffer, time in self?.handle(buffer, time) },
            onStop: { [weak self] _ in self?.log.notice("Capture ended") })
        try await capture.start(.init(
            contentWidth: contentWidth, contentHeight: contentHeight,
            codedWidth: codedWidth, codedHeight: codedHeight, frameRate: frameRate,
            displaySize: target.bounds.size), displayID: target.displayID)
        lock.withLock { self.capture = capture }
    }

    func stop() async {
        let capture = lock.withLock { () -> ScreenCapture? in
            defer { self.capture = nil }
            return self.capture
        }
        await capture?.stop()
        encoder?.flush()
        encoder = nil
        rawTimer?.cancel()
        rawTimer = nil
        lock.withLock { pendingRaw = nil }
    }

    private func startRaw() async throws {
        coreBytesAtStart = server.videoStats.bytes_sent
        log.info("Raw video \(self.contentWidth)x\(self.contentHeight)@\(self.frameRate) (client has no H.264)")
        let timer = DispatchSource.makeTimerSource(queue: rawQueue)
        timer.schedule(deadline: .now() + .milliseconds(25), repeating: .milliseconds(25))
        timer.setEventHandler { [weak self] in self?.drainRaw() }
        timer.resume()
        rawTimer = timer

        let capture = ScreenCapture(
            onFrame: { [weak self] buffer, _ in self?.handleRaw(buffer) },
            onStop: { [weak self] _ in self?.log.notice("Capture ended") })
        try await capture.start(.init(
            contentWidth: contentWidth, contentHeight: contentHeight,
            codedWidth: codedWidth, codedHeight: codedHeight, frameRate: frameRate,
            displaySize: target.bounds.size, pixelFormat: kCVPixelFormatType_32BGRA),
            displayID: target.displayID)
        lock.withLock { self.capture = capture }
    }

    private func handleRaw(_ buffer: CVPixelBuffer) {
        let luma = Self.meanLumaBGRA(buffer)
        let text = lock.withLock { () -> String in
            counters.capturedFrames += 1
            lastCapturedLuma = luma
            return overlayText
        }
        var frame = buffer
        if overlayEnabled(), let drawn = overlay.render(text, onto: buffer) {
            frame = drawn
        }
        let replaced = lock.withLock { () -> Bool in
            defer { pendingRaw = frame }
            return pendingRaw != nil
        }
        if replaced { lock.withLock { counters.skippedFrames += 1 } }
        rawQueue.async { [weak self] in self?.drainRaw() }
    }

    /// Runs on `rawQueue`: offers the newest pending frame to the core, keeping it for the
    /// next try if the core can't take it yet (unless a newer frame arrived meanwhile).
    private func drainRaw() {
        guard let frame = lock.withLock({ () -> CVPixelBuffer? in
            defer { pendingRaw = nil }
            return pendingRaw
        }) else { return }
        guard server.canAcceptVideo else {
            lock.withLock { if pendingRaw == nil { pendingRaw = frame } }
            return
        }
        let started = ProcessInfo.processInfo.systemUptime
        let result = submitRaw(frame)
        let elapsed = ProcessInfo.processInfo.systemUptime - started
        let coreBytes = server.videoStats.bytes_sent
        lock.withLock {
            switch result {
            case .sent:
                counters.encodedFrames += 1
                counters.encodeSeconds += elapsed
                counters.sentBytes = Int(coreBytes &- coreBytesAtStart)
            case .notReady, .needKeyframe:
                if pendingRaw == nil { pendingRaw = frame }
            }
        }
    }

    /// Mean luma (0...255) of a BGRA buffer on a 16-pixel grid; 0 when the buffer can't be read.
    private static func meanLumaBGRA(_ buffer: CVPixelBuffer) -> Double {
        guard CVPixelBufferLockBaseAddress(buffer, .readOnly) == kCVReturnSuccess else { return 0 }
        defer { CVPixelBufferUnlockBaseAddress(buffer, .readOnly) }
        guard let base = CVPixelBufferGetBaseAddress(buffer) else { return 0 }
        let width = CVPixelBufferGetWidth(buffer)
        let height = CVPixelBufferGetHeight(buffer)
        let stride = CVPixelBufferGetBytesPerRow(buffer)
        let pixels = base.assumingMemoryBound(to: UInt8.self)
        var total = 0
        var count = 0
        for y in Swift.stride(from: 0, to: height, by: 16) {
            let line = pixels + y * stride
            for x in Swift.stride(from: 0, to: width, by: 16) {
                let o = x * 4  // BGRA: blue, green, red, alpha
                total += 29 * Int(line[o]) + 150 * Int(line[o + 1]) + 77 * Int(line[o + 2])
                count += 1
            }
        }
        return count == 0 ? 0 : Double(total) / Double(count) / 255.0 * 255.0
    }

    private func submitRaw(_ buffer: CVPixelBuffer) -> RdpServer.SubmitResult {
        guard CVPixelBufferGetPixelFormatType(buffer) == kCVPixelFormatType_32BGRA,
              CVPixelBufferLockBaseAddress(buffer, .readOnly) == kCVReturnSuccess else { return .notReady }
        defer { CVPixelBufferUnlockBaseAddress(buffer, .readOnly) }
        guard let base = CVPixelBufferGetBaseAddress(buffer) else { return .notReady }
        let stride = CVPixelBufferGetBytesPerRow(buffer)
        let rows = CVPixelBufferGetHeight(buffer)
        guard CVPixelBufferGetWidth(buffer) >= contentWidth, rows >= contentHeight else { return .notReady }
        return server.submitBGRA(UnsafeRawPointer(base), length: stride * rows,
                                 width: contentWidth, height: contentHeight, stride: stride)
    }

    private func handle(_ buffer: CVPixelBuffer, _ time: CMTime) {
        let moving = motion.changed(buffer)
        let luma = motion.lastMeanLuma
        lock.withLock {
            counters.capturedFrames += 1
            lastCapturedLuma = luma
            if adaptiveFrameRate, moving { activeMotionFrames += 1 }
        }
        guard let encoder else { return }
        guard server.canAcceptVideo else {
            lock.withLock { counters.skippedFrames += 1 }
            return
        }
        let (forceKeyframe, text) = lock.withLock { () -> (Bool, String) in
            counters.encodeRequests += 1
            let force = needKeyframe
            needKeyframe = false
            return (force, overlayText)
        }
        var frame = buffer
        if overlayEnabled(), let drawn = overlay.render(text, onto: buffer) {
            frame = drawn
        }
        encoder.encode(frame, presentationTime: time, forceKeyframe: forceKeyframe)
    }

    private func deliver(_ frame: EncodedFrame) {
        let result = server.submitH264(frame.data, keyframe: frame.isKeyframe,
                                       width: contentWidth, height: contentHeight)
        lock.withLock {
            counters.encodedFrames += 1
            counters.encodeSeconds += frame.encodeDuration
            encodeLatencySamples.append(frame.encodeDuration)
            if encodeLatencySamples.count >= 120 {
                let sorted = encodeLatencySamples.sorted()
                let avg = sorted.reduce(0.0, +) / Double(sorted.count)
                let p95 = sorted[Int(Double(sorted.count) * 0.95)]
                encodeLatencySamples.removeAll()
                Self.debugLog(String(format: "VT encode: avg %.1fms p95 %.1fms max %.1fms (n=%d, %dx%d@%dfps)", avg * 1000, p95 * 1000, sorted.last! * 1000, sorted.count, contentWidth, contentHeight, currentFrameRate))
            }
            switch result {
            case .sent:
                counters.sentBytes += frame.data.count
                if frame.isKeyframe { counters.keyframes += 1 }
            case .needKeyframe:
                needKeyframe = true
            case .notReady:
                break
            }
        }
    }
}
