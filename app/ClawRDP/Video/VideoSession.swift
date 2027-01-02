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
// Coalesce H.264 before encoding. Only sustained changes reach ScreenCaptureKit.

import ClawRDPCore
import CoreMedia
import CoreVideo
import Foundation
import os

final class VideoSession: @unchecked Sendable {
    /// Monotonic counters; the controller turns deltas into per-second rates.
    struct Counters: Equatable {
        var capturedFrames = 0
        var localUpdates = 0
        var encodeRequests = 0
        var encoderDrops = 0
        var paced = 0
        var scrollSent = 0
        var pictureQP = 24
        var skippedFrames = 0
        var encodedFrames = 0
        var scanned = 0
        var changed = 0
        var copied = 0
        var unchanged = 0
        var hinted = 0
        var audits = 0
        var missed = 0
        var recoveries = 0
        var recovering = false
        var partialScans = 0
        var coalesced = 0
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
    private var demandTask: Task<Void, Never>?
    private var paused = false
    private var resumeStarted: TimeInterval?
    var capturePaused: Bool { lock.withLock { paused } }
    private let overlay = StatsOverlay()
    private var adaptive: AdaptiveBitrate?
    private let initialRate: Int?
    // One replaceable, unencoded frame. Never discard encoded references.
    // Captured buffers are immutable after delivery. A retry can only replace
    // the same capture, never a newer desktop or a resumed session.
    private struct PendingAVC: @unchecked Sendable {
        let buffer: CVPixelBuffer
        let time: CMTime
        let number: Int
        var retry = false
    }
    // Only compressed access units live on the presentation timeline.
    // Retaining SCK surfaces here would exhaust the capture pool at 4K.
    private var presentation: [(frame: EncodedFrame, due: Double)] = []
    private var presentationBytes = 0
    private var presentationToken: UInt64 = 0
    private var nextPresentation = 0.0
    private var interactiveUntil = 0.0
    private var pendingAVC: PendingAVC?
    private var lastDroppedAVC: PendingAVC?
    private var avcScheduled = false
    private var lastBlockedCapture = -1
    private var motionBudget = MotionBudget()
    private let automaticCapture: Bool
    private var cadence: DisplayCadence
    private var compositor = CompositorClock()

    @MainActor func updateCompositor(_ display: VirtualDisplay?, playing: Bool) {
        guard automaticCapture, !isRaw, frameRate == 60, target.isVirtual,
              let owned = display as? CGVirtualDisplayHandle, owned.displayID == target.displayID else { return }
        let next = lock.withLock {
            compositor.update(now: ProcessInfo.processInfo.systemUptime, capture: paused ? 0 : captureClock,
                              demand: paused ? 0 : cadence.desired, current: owned.refreshRate, playing: playing)
        }
        if let next { _ = owned.retune(to: next, width: contentWidth, height: contentHeight) }
    }
    private var captureClock: Int
    private var motionUntil = -Double.infinity
    private var wakeUntil = -Double.infinity
    private var resumeGrace = -Double.infinity
    private var firstAck: (baseline: UInt64, start: Double)?
    private var recentBytes = 0
    private var usefulFrames = 0
    private var recentTime = 0.0

    var currentCaptureRate: Int { lock.withLock { captureClock } }
    private var desktopPacer = DesktopPacer()
    private var lastPacedCapture = -1
    private let avcQueue = DispatchQueue(label: "dev.clawrdp.avc", qos: .userInitiated)
    private let log = Logger(subsystem: "dev.clawrdp.ClawRDP", category: "video")

    let target: DisplayTarget

    /// Negotiated ceilings. Raw pacing stays downstream of the capture stream.
    let frameRate: Int
    let maxFrameRate: Int
    private var motion = FrameMotion()
    private var damageActivity = DamageActivity()
    /// Mean luma (0...255) of the most recent captured frame, guarded by `lock`; 0 until the
    /// first frame. Lets the controller tell a black virtual display from a sending failure.
    private var lastCapturedLuma: Double = 0
    /// Raw path only: capture/submit rate the client can keep up with (30 or 15 fps). When the
    /// client's software decode can't drain near-lossless frames fast enough, acks lag behind,
    /// the core fills up and the server skips most frames — halving the rate halves the client
    /// decode load and bounds the perceived input latency. Guarded by `lock`.
    private var rawFps: Int = 30
    let bitRateFactor: Double
    /// Raw BGRA instead of H.264 (decided by the core from the client's capabilities).
    let isRaw: Bool

    // Raw path state: newest unsent frame (guarded by `lock`), its serial submit queue, the
    // retry timer and the core's byte counter at start (for the stats readout).
    private struct PendingRaw {
        var buffer: CVPixelBuffer
        var damage: RawDamage
        var verify = false
        var merged = 0
    }
    private var pendingRaw: PendingRaw?
    private var rawStopped = false
    private var pacing = RawPacing()
    // Serialized on rawQueue (capture queue for H.264 luma).
    private var retryScheduled = false
    private var nextLuma = 0.0
    private var rawAudit = RawAudit()
    private var hadOverlay = false
    private var finalCheck: PendingRaw?
    private var checkScheduled = false
    private var lastRawSubmit = 0.0
    private var encodeLatencySamples: [Double] = []
    private let rawQueue = DispatchQueue(label: "dev.clawrdp.rawvideo", qos: .userInteractive)
    private var coreBytesAtStart: UInt64 = 0

    /// Raw frames cost CPU and bandwidth per changed pixel; there's no point going faster.
    static let rawMaxFrameRate = 30

    init(server: RdpServer, width: Int, height: Int, target: DisplayTarget, frameRate: Int = 30,
         maxFrameRate: Int? = nil, automaticCapture: Bool = true, bitRateFactor: Double = 1, initialRate: Int? = nil,
         overlayEnabled: @escaping @Sendable () -> Bool) {
        self.server = server
        self.initialRate = initialRate
        self.automaticCapture = automaticCapture
        self.target = target
        let raw = server.videoCodec == .raw
        self.isRaw = raw
        let base = raw ? min(frameRate, server.videoStats.bitmap != 0 ? 5 : Self.rawMaxFrameRate) : frameRate
        let ceiling = raw ? base : max(base, maxFrameRate ?? base)
        // Input-driven stream reconfiguration used to stall 4K sessions.
        // Only CaptureGovernor can retune a running stream, with a cooldown.
        let h264Rate = raw ? base : ceiling
        self.cadence = DisplayCadence(ceiling: h264Rate)
        self.captureClock = base
        self.frameRate = h264Rate
        self.maxFrameRate = h264Rate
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

    /// Current submission ceiling. Capture can lag this during transitions.
    var activeFrameRate: Int { isRaw ? min(activeRawFrameRate, frameRate) : lock.withLock { desktopPacer.ceiling(at: ProcessInfo.processInfo.systemUptime, negotiated: frameRate, network: adaptive?.limit ?? frameRate) } }

    /// Raw path only: adjusts the submission rate to the client's decode speed (30 or 15 fps).
    /// Returns true when the cap changed.
    func setRawFrameRate(_ fps: Int) -> Bool {
        guard isRaw, fps == 15 || fps == 30 else { return false }
        let changed = lock.withLock { () -> Bool in
            if rawFps == fps { return false }
            rawFps = fps
            return true
        }
        if changed {
            log.info("Raw submission cap → \(fps, privacy: .public) (matched to client decode speed)")
        }
        return changed
    }

    /// Current throttled raw frame rate (for the stats readout).
    var activeRawFrameRate: Int { lock.withLock { rawFps } }

    /// Mean luma of the most recent captured frame (0 until the first frame arrives).
    var capturedLuma: Double { lock.withLock { lastCapturedLuma } }

    /// Input bypasses background coalescing, but never bypasses network backpressure.
    func noteInputActivity(scroll: Bool = false, interactive: Bool = false) {
        guard isRaw else {
            if scroll || interactive {
                lock.withLock {
                    if !paused {
                        let now = ProcessInfo.processInfo.systemUptime
                        desktopPacer.input(scroll: scroll, now: now)
                        wakeUntil = now + 0.8
                        interactiveUntil = now + 0.8
                        if scroll { motionUntil = now + 1.25 }
                    }
                }
            }
            return
        }
        let pending = lock.withLock {
            pacing.input(at: ProcessInfo.processInfo.systemUptime)
            return pendingRaw != nil
        }
        if pending { rawQueue.async { [weak self] in self?.drainRaw() } }
    }

    func adapt(_ sample: AdaptiveBitrate.Sample) -> (bitRate: Int, congested: Bool)? {
        let (changed, state) = lock.withLock {
            guard !paused else { return (nil as Int?, nil as AdaptiveBitrate?) }
            let now = ProcessInfo.processInfo.systemUptime
            let tiny = damageActivity.finishInterval()
            if tiny { counters.localUpdates += 1 }
            let useful = usefulFrames
            usefulFrames = 0
            let bytes = counters.sentBytes - recentBytes
            let ms = (counters.encodeSeconds - recentTime) * 1000 / Double(max(1, sample.framesSent))
            recentBytes = counters.sentBytes
            recentTime = counters.encodeSeconds
            // The first partial interval includes the paused time and the IDR.
            // Preserve the last safe rate until the first real ACK sample.
            if now < resumeGrace && !sample.progressed { return (nil, adaptive) }
            let changed = adaptive?.update(sample, sentBytes: bytes)
            if let adaptive {
                cadence.observe(sample, active: captureClock, moving: now < motionUntil,
                                bytes: bytes, encodeMS: ms, budget: adaptive.current, congested: adaptive.congested, useful: useful, tinyDamage: tiny)
            }
            return (changed, adaptive)
        }
        if let changed { encoder?.setBitRate(changed) }
        return state.map { ($0.current, $0.congested) }
    }

    func start() async throws {
        if isRaw {
            try await startRaw()
            return
        }
        let baseRate = H264Encoder.Settings.defaultBitRate(width: codedWidth, height: codedHeight, frameRate: frameRate)
        let baseTarget = max(1_000_000, Int(Double(baseRate) * bitRateFactor))
        let rate = AdaptiveBitrate(target: baseTarget, initial: initialRate ?? 4_000_000)
        let settings = H264Encoder.Settings(
            width: codedWidth, height: codedHeight, frameRate: frameRate,
            averageBitRate: rate.current,
            lowLatencyRateControl: true)  // ADR-016: tighter p95 encode latency
        lock.withLock { adaptive = rate }
        let encoder = try H264Encoder(settings: settings) { [weak self] frame in
            self?.avcQueue.async { [weak self] in self?.schedule(frame) }
        }
        self.encoder = encoder
        log.info("Encoder \(settings.width)x\(settings.height) hw=\(encoder.isHardwareAccelerated, privacy: .public) \(encoder.encoderID, privacy: .public)")

        let capture = ScreenCapture(
            onFrame: { [weak self] buffer, time, rects in self?.handle(buffer, time, rects) },
            onStop: { [weak self] _ in self?.log.notice("Capture ended") })
        try await capture.start(.init(
            contentWidth: contentWidth, contentHeight: contentHeight,
            codedWidth: codedWidth, codedHeight: codedHeight, frameRate: currentCaptureRate,
            displaySize: target.bounds.size), displayID: target.displayID)
        lock.withLock { self.capture = capture }
        watchDemand(capture)
    }

    // Serialized with session stop: cancel and join before destroying the encoder.
    // Read the protocol flag independently of SCK so a stopped stream can always wake.
    private func watchDemand(_ capture: ScreenCapture) {
        demandTask = Task { [weak self] in
            guard let self else { return }
            var policy = CaptureDemand()
            var governor = CaptureGovernor()
            var captureRate = currentCaptureRate
            var established = false
            var attempts = 0
            var watchdogRetries = 0
            while !Task.isCancelled {
                let now = ProcessInfo.processInfo.systemUptime
                if !established {
                    let stats = server.videoStats
                    established = stats.frames_acked > 0 || (stats.bitmap != 0 && stats.frames_sent > 0)
                }
                let suppress = server.outputSuppressed
                let pause = policy.update(suppressed: suppress, established: established, at: now)
                let stalled = lock.withLock {
                    !suppress && watchdogRetries < 2 && resumeStarted.map { now - $0 > 1.5 } == true
                }
                if (pause || stalled) && !capturePaused {
                    lock.withLock {
                        paused = true
                        pendingRaw = nil
                        pendingAVC = nil
                        lastDroppedAVC = nil
                        firstAck = nil
                        resumeStarted = nil
                    }
                    await capture.stop()
                    if isRaw {
                        await withCheckedContinuation { continuation in
                            rawQueue.async {
                                self.finalCheck = nil
                                self.pacing = RawPacing()
                                continuation.resume()
                            }
                        }
                    } else {
                        await drainAVCQueue()
                        encoder?.flush()
                    }
                    if stalled {
                        watchdogRetries += 1
                        log.notice("Retrying foreground capture after missing first submission")
                    } else {
                        watchdogRetries = 0
                        log.notice("Client suppressed output. Video capture paused.")
                    }
                }
                if !pause && capturePaused && !Task.isCancelled {
                    let refresh = attempts > 0 || watchdogRetries > 0
                    server.requestRepaint()
                    let baseline = server.videoStats.frames_acked
                    if let restart = lock.withLock({ adaptive?.resume() }) {
                        encoder?.setBitRate(restart)
                    }
                    lock.withLock {
                        needKeyframe = true
                        desktopPacer = DesktopPacer()
                        motionBudget = MotionBudget()
                        let now = ProcessInfo.processInfo.systemUptime
                        cadence = DisplayCadence(ceiling: frameRate)
                        wakeUntil = now + 2
                        resumeGrace = now + 1.1
                        if !isRaw { firstAck = (baseline, now) }
                        paused = false
                        resumeStarted = now
                    }
                    do {
                        try await capture.resume(refreshFilter: refresh)
                        attempts = 0
                        log.notice("Foreground capture restarted, requesting complete frame")
                    } catch {
                        lock.withLock { paused = true; resumeStarted = nil }
                        attempts += 1
                        log.error("Capture resume failed: \(error.localizedDescription, privacy: .public)")
                        try? await Task.sleep(for: .milliseconds(min(2000, attempts * 200)))
                        continue
                    }
                }
                if !pause && lock.withLock({ resumeStarted == nil }) {
                    watchdogRetries = 0
                    let demand = lock.withLock {
                        guard automaticCapture else { return frameRate }
                        return now < wakeUntil && adaptive?.congested != true ? max(min(frameRate, 30), cadence.desired) : cadence.desired
                    }
                    if !isRaw, !suppress, let rate = governor.update(cap: frameRate, desired: min(activeFrameRate, demand),
                                                                     active: captureRate, now: now) {
                        do {
                            try await capture.updateRate(rate)
                            captureRate = rate
                            lock.withLock { captureClock = rate }
                            log.info("Adjusted capture to \(rate, privacy: .public) fps")
                        } catch {
                            log.error("Capture rate update failed: \(error.localizedDescription, privacy: .public)")
                        }
                    }
                }
                try? await Task.sleep(for: .milliseconds(pause ? 40 : 150))
            }
        }
    }

    // Called under lock, only after the core accepted an actual foreground frame.
    private func didRepaint() {
        guard let start = resumeStarted else { return }
        resumeStarted = nil
        let elapsed = Int((ProcessInfo.processInfo.systemUptime - start) * 1000)
        log.notice("First foreground frame submitted after \(elapsed, privacy: .public) ms")
    }

    func stop() async {
        demandTask?.cancel()
        await demandTask?.value
        demandTask = nil
        lock.withLock { paused = true; pendingRaw = nil; pendingAVC = nil; lastDroppedAVC = nil }
        let capture = lock.withLock { () -> ScreenCapture? in
            defer { self.capture = nil }
            return self.capture
        }
        await capture?.stop()
        if !isRaw { await drainAVCQueue() }
        encoder?.flush()
        encoder = nil
        if isRaw {
            lock.withLock { rawStopped = true; pendingRaw = nil }
            await withCheckedContinuation { continuation in
                rawQueue.async {
                    self.finalCheck = nil
                    continuation.resume()
                }
            }
        }
    }

    private func startRaw() async throws {
        coreBytesAtStart = server.videoStats.bytes_sent
        log.info("Raw video \(self.contentWidth)x\(self.contentHeight)@\(self.frameRate)")
        let capture = ScreenCapture(
            onFrame: { [weak self] buffer, _, rects in self?.handleRaw(buffer, rects: rects) },
            onStop: { [weak self] _ in self?.log.notice("Capture ended") })
        try await capture.start(.init(
            contentWidth: contentWidth, contentHeight: contentHeight,
            codedWidth: codedWidth, codedHeight: codedHeight, frameRate: frameRate,
            displaySize: target.bounds.size, pixelFormat: kCVPixelFormatType_32BGRA),
            displayID: target.displayID)
        lock.withLock { self.capture = capture }
        watchDemand(capture)
    }

    private func handleRaw(_ buffer: CVPixelBuffer, rects: [CGRect]?) {
        var damage = RawDamage(rects, width: contentWidth, height: contentHeight, padEdges: true)
        lock.withLock {
            counters.capturedFrames += 1
            guard !rawStopped, !paused else { return }
            if let previous = pendingRaw {
                damage.include(previous.damage)
                counters.coalesced += 1
            }
            // One or two intentional pacing merges already have a union of all
            // affected tiles. Keep mandatory audits for retries and longer gaps.
            let count = pendingRaw.map { $0.merged + 1 } ?? 0
            let verify = count >= 3 || pendingRaw?.verify == true
            pendingRaw = PendingRaw(buffer: buffer, damage: damage, verify: verify, merged: count)
        }
        rawQueue.async { [weak self] in self?.drainRaw() }
    }

    // A single on-demand retry covers both pacing and backpressure, including a final
    // frame with no future capture callbacks. No periodic wakeups on a static screen.
    private func retryRaw(after delay: TimeInterval) {
        guard !retryScheduled else { return }
        retryScheduled = true
        rawQueue.asyncAfter(deadline: .now() + delay) { [weak self] in
            self?.retryScheduled = false
            self?.drainRaw()
        }
    }

    private func drainRaw() {
        let started = ProcessInfo.processInfo.systemUptime
        var delay = 0.0
        let next = lock.withLock { () -> PendingRaw? in
            guard !paused, let frame = pendingRaw else { return nil }
            delay = pacing.delay(at: started, small: frame.damage.small && !rawAudit.recovering, congested: rawFps == 15)
            guard delay <= 0 else { return nil }
            pendingRaw = nil
            return frame
        }
        guard let frame = next else {
            if delay > 0 { retryRaw(after: delay) }
            return
        }
        finalCheck = nil
        guard server.canAcceptVideo else { restoreRaw(frame); return }

        if started >= nextLuma {
            let luma = Self.meanLumaBGRA(frame.buffer)
            lock.withLock { lastCapturedLuma = luma }
            nextLuma = started + 1
        }
        let enabled = overlayEnabled()
        let drawn = enabled ? overlay.render(lock.withLock { overlayText }, onto: frame.buffer) : nil
        // The overlay changes pixels outside SCK damage. Scan again when removing it.
        let mask = !enabled && !hadOverlay ? frame.damage.mask : []
        let audit = !mask.isEmpty && rawAudit.required(at: started, forced: frame.verify)
        var stats = CtRawStats()
        let result = submitRaw(drawn ?? frame.buffer, mask: mask, audit: audit, stats: &stats)
        let elapsed = ProcessInfo.processInfo.systemUptime - started
        guard case .sent = result else { restoreRaw(frame); return }
        let wasRecovering = rawAudit.recovering
        rawAudit.accepted(at: started, hinted: !mask.isEmpty, audited: audit, missed: stats.missed)
        if stats.missed > 0 && !wasRecovering {
            log.notice("Damage audit repaired \(stats.missed, privacy: .public) tiles. Checking subsequent frames in full.")
        } else if wasRecovering && !rawAudit.recovering {
            log.notice("Damage audit passed. Resuming partial scans.")
        }
        lastRawSubmit = started
        if !audit && !mask.isEmpty {
            finalCheck = frame
            scheduleFinalCheck()
        }
        hadOverlay = drawn != nil
        let coreBytes = server.videoStats.bytes_sent
        lock.withLock {
            pacing.submitted(at: started, changed: stats.changed, total: mask.count)
            counters.encodedFrames += 1
            counters.encodeSeconds += elapsed
            counters.sentBytes = Int(coreBytes - min(coreBytes, coreBytesAtStart))
            counters.scanned += stats.scanned
            counters.changed += stats.changed
            counters.copied += stats.copied
            if stats.copied == 0 { counters.unchanged += 1 } else { didRepaint() }
            if !mask.isEmpty { counters.hinted += 1 }
            if audit { counters.audits += 1 }
            counters.missed += stats.missed
            counters.recovering = rawAudit.recovering
            counters.recoveries = rawAudit.recoveries
            if !mask.isEmpty && stats.scanned < mask.count { counters.partialScans += 1 }
        }
    }

    // An idle desktop may never deliver another complete frame. Audit the last hinted
    // frame after a burst too. Keep at most one surface and release it on the next submit.
    private func scheduleFinalCheck() {
        guard !checkScheduled else { return }
        checkScheduled = true
        rawQueue.asyncAfter(deadline: .now() + 0.15) { [weak self] in
            guard let self else { return }
            self.checkScheduled = false
            guard let frame = self.finalCheck else { return }
            if ProcessInfo.processInfo.systemUptime - self.lastRawSubmit < 0.14 {
                self.scheduleFinalCheck()
                return
            }
            self.finalCheck = nil
            let ready = self.lock.withLock {
                guard !self.rawStopped, !self.paused, self.pendingRaw == nil else { return false }
                self.pendingRaw = frame
                self.pendingRaw?.verify = true
                return true
            }
            if ready {
                self.drainRaw()
            }
        }
    }

    private func restoreRaw(_ frame: PendingRaw) {
        lock.withLock {
            guard !rawStopped, !paused else { return }
            if pendingRaw != nil {
                pendingRaw?.damage.include(frame.damage)
                counters.skippedFrames += 1
            } else {
                pendingRaw = frame
            }
            pendingRaw?.verify = true
        }
        retryRaw(after: 0.025)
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
        return count == 0 ? 0 : Double(total) / Double(count) / 256.0
    }

    private func submitRaw(_ buffer: CVPixelBuffer, mask: [UInt8], audit: Bool, stats: inout CtRawStats) -> RdpServer.SubmitResult {
        guard CVPixelBufferGetPixelFormatType(buffer) == kCVPixelFormatType_32BGRA,
              CVPixelBufferLockBaseAddress(buffer, .readOnly) == kCVReturnSuccess else { return .notReady }
        defer { CVPixelBufferUnlockBaseAddress(buffer, .readOnly) }
        guard let base = CVPixelBufferGetBaseAddress(buffer) else { return .notReady }
        let stride = CVPixelBufferGetBytesPerRow(buffer)
        let rows = CVPixelBufferGetHeight(buffer)
        guard CVPixelBufferGetWidth(buffer) >= contentWidth, rows >= contentHeight else { return .notReady }
        return server.submitBGRA(UnsafeRawPointer(base), length: stride * rows,
                                 width: contentWidth, height: contentHeight, stride: stride,
                                 mask: mask, audit: audit, stats: &stats)
    }

    private func handle(_ buffer: CVPixelBuffer, _ time: CMTime, _ rects: [CGRect]?) {
        let now = ProcessInfo.processInfo.systemUptime
        var moved = false
        if now >= nextLuma {
            moved = motion.changed(buffer)
            nextLuma = now + 0.4
        }
        lock.withLock {
            damageActivity.observe(rects, width: contentWidth, height: contentHeight)
            if moved { motionUntil = now + 1.25 }
            counters.capturedFrames += 1
            lastCapturedLuma = motion.lastMeanLuma
        }
        let schedule = lock.withLock {
            guard !paused else { return false }
            if pendingAVC != nil { counters.coalesced += 1 }
            lastDroppedAVC = nil
            pendingAVC = PendingAVC(buffer: buffer, time: time, number: counters.capturedFrames)
            guard !avcScheduled else { return false }
            avcScheduled = true
            return true
        }
        if schedule { avcQueue.async { [weak self] in self?.drainAVC() } }
    }

    private func drainAVCQueue() async {
        await withCheckedContinuation { continuation in
            avcQueue.async {
                self.clearPresentation()
                self.server.mediaClock.reset()
                continuation.resume()
            }
        }
    }

    private func drainAVC() {
        let now = ProcessInfo.processInfo.systemUptime
        let delay = lock.withLock {
            let fps = desktopPacer.ceiling(at: now, negotiated: frameRate, network: adaptive?.limit ?? frameRate)
            return desktopPacer.delay(now: now, fps: fps, negotiated: frameRate, forced: needKeyframe)
        }
        // Avoid stacking deltas on an unacknowledged refresh. Bound the
        // wait for clients that batch frame acknowledgements.
        var awaiting = false
        if let first = lock.withLock({ resumeStarted == nil ? firstAck : nil }) {
            if server.videoStats.frames_acked != first.baseline {
                lock.withLock { firstAck = nil }
                log.notice("Foreground ACK after \(Int((now - first.start) * 1000), privacy: .public) ms")
            } else if now - first.start < 0.45 {
                awaiting = true
            } else if now - first.start > 3 {
                lock.withLock { firstAck = nil }
            }
        }
        let blocked = delay <= 0 && (awaiting || !server.canAcceptVideo)
        let next = lock.withLock { () -> (PendingAVC, Bool, String, Int)? in
            guard !paused, let pending = pendingAVC else { avcScheduled = false; return nil }
            if delay > 0 || blocked {
                if blocked && lastBlockedCapture != pending.number {
                    lastBlockedCapture = pending.number
                    counters.skippedFrames += 1
                }
                if !blocked && lastPacedCapture != pending.number {
                    lastPacedCapture = pending.number
                    counters.paced += 1
                }
                // Revisit a pending capture promptly so a keystroke never
                // waits behind a whole frame interval from an old scroll.
                let retry = blocked ? (adaptive?.congested == true ? 0.020 : 0.006) : min(0.012, delay)
                avcQueue.asyncAfter(deadline: .now() + retry) { [weak self] in self?.drainAVC() }
                return nil
            }
            pendingAVC = nil
            // Keep the slot reserved until the encoder completes. Charge
            // actual bytes before admitting the next latest-only capture.
            desktopPacer.begin(now: now)
            counters.encodeRequests += 1
            // First frame, resume, explicit refresh, or broken reference chain.
            // Switch to an independent access unit before leaving playback.
            // This preserves the last change even if the screen goes static.
            let delayed = (presentation.last?.due ?? 0) - MediaClock.now
            let cutToInput = now < interactiveUntil && delayed > 1.0 / Double(max(1, captureClock))
            let force = needKeyframe || (!presentation.isEmpty && (cutToInput ||
                presentation.count >= 39 || presentationBytes >= 4_000_000))
            needKeyframe = false
            let quality = motionBudget.begin(now: now)
            counters.pictureQP = force ? MotionBudget.refreshQP(width: codedWidth, height: codedHeight,
                budget: adaptive?.current ?? 4_000_000) : quality
            return (pending, force, overlayText, counters.pictureQP)
        }
        guard let (pending, forceKeyframe, text, qp) = next, let encoder else { return }
        let buffer = pending.buffer
        var frame = buffer
        if overlayEnabled(), let drawn = overlay.render(text, onto: buffer) {
            frame = drawn
        }
        encoder.encode(frame, presentationTime: pending.time, forceKeyframe: forceKeyframe, pictureQP: qp) { [weak self] in
            self?.retryDroppedFrame(pending, forced: forceKeyframe)
        }
    }

    private func completeAVC() {
        let more = lock.withLock {
            avcScheduled = !paused && pendingAVC != nil
            return avcScheduled
        }
        if more { avcQueue.async { [weak self] in self?.drainAVC() } }
    }

    private func retryDroppedFrame(_ dropped: PendingAVC, forced: Bool) {
        defer { completeAVC() }
        let retry = lock.withLock {
            counters.encoderDrops += 1
            guard !paused else { return false }
            if forced { needKeyframe = true }
            guard !dropped.retry, pendingAVC == nil, counters.capturedFrames == dropped.number else { return false }
            lastDroppedAVC = dropped
            return true
        }
        guard retry else { return }
        // VT may discard a frame to respect the QP bound. If the desktop
        // went static, retry once with a later timestamp after the burst.
        // Capture only the number so a burst of drops never pins the SCK pool.
        let number = dropped.number
        avcQueue.asyncAfter(deadline: .now() + 0.2) { [weak self] in
            guard let self else { return }
            let ready = self.lock.withLock {
                guard !self.paused, self.pendingAVC == nil, !self.avcScheduled,
                      let dropped = self.lastDroppedAVC, dropped.number == number,
                      self.counters.capturedFrames == number else { return false }
                self.lastDroppedAVC = nil
                let time = CMTimeAdd(dropped.time, CMTime(value: 1, timescale: 5))
                self.pendingAVC = PendingAVC(buffer: dropped.buffer, time: time, number: dropped.number, retry: true)
                self.avcScheduled = true
                return true
            }
            if ready { self.drainAVC() }
        }
    }

    // Runs exclusively on avcQueue. Only an IDR may supersede older
    // encoded references. A rejected reference invalidates all its deltas.
    private func clearPresentation() {
        presentationToken &+= 1
        presentation.removeAll(keepingCapacity: true)
        presentationBytes = 0
        nextPresentation = 0
    }

    private func schedule(_ frame: EncodedFrame) {
        defer { completeAVC() }
        let state = lock.withLock { () -> (Bool, Bool) in
            let interactive = ProcessInfo.processInfo.systemUptime < interactiveUntil
            if !paused && (resumeStarted == nil || !frame.isKeyframe) {
                desktopPacer.sent(bytes: frame.data.count, bitsPerSecond: adaptive?.current ?? 4_000_000)
            }
            return (paused, !interactive && resumeStarted == nil && !frame.isKeyframe)
        }
        guard !state.0 else { return }
        let now = MediaClock.now
        let hold = server.mediaClock.video(pts: frame.capturePTS, now: now,
            ack: Double(server.videoStats.ack_latency_us) / 1e6, eligible: state.1)
        if frame.isKeyframe { clearPresentation() }
        if !presentation.isEmpty && (presentation.count >= 40 || presentationBytes + frame.data.count > 6_000_000) && lock.withLock({ pendingAVC != nil }) {
            // Reset only when a fresh capture is already waiting.
            clearPresentation()
            lock.withLock { needKeyframe = true }
            server.requestRepaint()
            return
        }
        let start = presentation.isEmpty
        presentation.append((frame, now + hold))
        presentationBytes += frame.data.count
        if start { drainPresentation() }
    }

    private func drainPresentation() {
        guard let first = presentation.first else { return }
        if lock.withLock({ paused }) { clearPresentation(); return }
        let now = MediaClock.now
        let delay = max(first.due, nextPresentation) - now
        if delay > 0.0005 || !server.canAcceptVideo {
            let token = presentationToken
            avcQueue.asyncAfter(deadline: .now() + (delay > 0.0005 ? delay : 0.012)) { [weak self] in
                guard let self, token == self.presentationToken else { return }
                self.drainPresentation()
            }
            return
        }
        presentation.removeFirst()
        presentationBytes -= first.frame.data.count
        deliver(first.frame)
        if lock.withLock({ needKeyframe }) {
            clearPresentation()
            return
        }
        // Preserve order while catching up after a short ACK stall.
        if let next = presentation.first {
            let period = max(0, next.frame.capturePTS - first.frame.capturePTS)
            nextPresentation = now + min(0.04, period * 0.75)
            drainPresentation()
        } else { nextPresentation = 0 }
    }

    private func deliver(_ frame: EncodedFrame) {
        let baseline = frame.isKeyframe ? server.videoStats.frames_acked : nil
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
                let summary = String(format: "VT encode: avg %.1fms p95 %.1fms max %.1fms (n=%d, %dx%d@%dfps)", avg * 1000, p95 * 1000, sorted.last! * 1000, sorted.count, contentWidth, contentHeight, frameRate)
                log.info("\(summary, privacy: .public)")
            }
            switch result {
            case .sent:
                counters.sentBytes += frame.data.count
                if frame.data.count >= 1024 { usefulFrames += 1 }
                if encoder?.desktopQP != nil, let adaptive, !paused {
                    motionBudget.observe(bytes: frame.data.count, key: frame.isKeyframe,
                                         rate: adaptive.current, fps: min(captureClock, adaptive.limit))
                }
                if desktopPacer.scrolling(at: ProcessInfo.processInfo.systemUptime) { counters.scrollSent += 1 }
                if let baseline {
                    if counters.keyframes == 0 || resumeStarted != nil {
                        firstAck = (baseline, ProcessInfo.processInfo.systemUptime)
                    }
                    counters.keyframes += 1
                    didRepaint()
                }
            case .needKeyframe:
                needKeyframe = true
            case .notReady:
                needKeyframe = true
            }
        }
    }
}
