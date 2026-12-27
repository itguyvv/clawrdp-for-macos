// Captures the Mac's system audio (not ClawRDP's own) with ScreenCaptureKit while a client has
// audio on, converts it to 16-bit PCM and hands ~10 ms chunks to the core. The stream is
// audio-only and bound to the display the session is showing, so it must start after that
// display exists and be replaced when the display topology changes.

import CoreMedia
import CoreGraphics
import Foundation
import os
import ScreenCaptureKit

/// One ScreenCaptureKit audio-only capture. Single use: if the stream stops, `onStop` fires and
/// the owner (SessionMedia) creates a new capture for the current display.
final class AudioCapture: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    enum CaptureError: Error {
        case noDisplay
    }

    private let queue = DispatchQueue(label: "dev.clawrdp.audio", qos: .userInteractive)
    /// The 2x2 dummy video frames of the audio stream are discarded here; kept off `queue`
    /// so video delivery can never delay audio PCM.
    private let discardQueue = DispatchQueue(label: "dev.clawrdp.audio.video-discard", qos: .utility)
    private let onPCM: @Sendable (Data) -> Void
    private let onStop: @Sendable (Error) -> Void
    private let sampleRate: Int
    private let channels: Int
    /// Display the session is showing. nil picks the first shareable display (before the
    /// video pipeline has reported one).
    private let displayID: CGDirectDisplayID?
    private let log = Logger(subsystem: "dev.clawrdp.ClawRDP", category: "audio")
    private let lock = NSLock()
    private var stream: SCStream?
    private var stopped = false

    init(sampleRate: Int, channels: Int, displayID: CGDirectDisplayID?,
         onPCM: @escaping @Sendable (Data) -> Void,
         onStop: @escaping @Sendable (Error) -> Void = { _ in }) {
        self.sampleRate = sampleRate
        self.channels = channels
        self.displayID = displayID
        self.onPCM = onPCM
        self.onStop = onStop
        super.init()
    }

    func start() async throws {
        let display = try await findDisplay()
        try Task.checkCancellation()
        let config = SCStreamConfiguration()
        config.capturesAudio = true
        config.excludesCurrentProcessAudio = true
        config.sampleRate = sampleRate
        config.channelCount = channels
        // ScreenCaptureKit has no public audio-only switch (`capturesVideo` does not
        // exist) and a 0x0 configuration is rejected as an invalid parameter
        // ("serializeStreamProperties: invalid width 0 and height 0" on macOS 26.5).
        // The smallest valid video pipeline is 2x2 at 1 fps. It MUST also have a
        // .screen output attached: without one, replayd logs "stream output NOT
        // found. Dropping frame" for every frame and the second display capture
        // competes with the session's video stream. The .screen output below throws
        // its frames away on its own queue, so video can never delay audio.
        config.width = 2
        config.height = 2
        config.minimumFrameInterval = CMTime(value: 1, timescale: 1)
        let stream = SCStream(filter: SCContentFilter(display: display, excludingWindows: []),
                              configuration: config, delegate: self)
        try stream.addStreamOutput(self, type: .audio, sampleHandlerQueue: queue)
        try stream.addStreamOutput(self, type: .screen, sampleHandlerQueue: discardQueue)
        let cancelled: Bool = lock.withLock {
            if stopped { return true }
            self.stream = stream
            return false
        }
        if cancelled { throw CancellationError() }
        do {
            try await stream.startCapture()
        } catch {
            clear(stream)
            throw error
        }
        // `stop()` may have raced the start, or the stream may already have failed (e.g. the
        // display was reconfigured while starting) and the delegate cleared it.
        let active: Bool = lock.withLock { !stopped && self.stream === stream }
        guard active else {
            clear(stream)
            try? await stream.stopCapture()
            throw CancellationError()
        }
        log.info("Audio capture \(self.sampleRate) Hz × \(self.channels) on display \(display.displayID)")
    }

    func stop() async {
        let current: SCStream? = lock.withLock {
            stopped = true
            let stream = self.stream
            self.stream = nil
            return stream
        }
        guard let current else { return }
        do {
            try await current.stopCapture()
        } catch {
            log.notice("stopCapture: \(error.localizedDescription, privacy: .public)")
        }
    }

    /// Waits briefly for the session's display to show up in ScreenCaptureKit; a freshly
    /// created virtual display can take a moment after the window server reports it online.
    private func findDisplay() async throws -> SCDisplay {
        for attempt in 0..<20 {
            try Task.checkCancellation()
            let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
            if let displayID {
                if let found = content.displays.first(where: { $0.displayID == displayID }) {
                    return found
                }
            } else if let first = content.displays.first {
                return first
            }
            if attempt < 19 {
                try await Task.sleep(nanoseconds: 100_000_000)
            }
        }
        throw CaptureError.noDisplay
    }

    private func clear(_ stream: SCStream) {
        lock.withLock {
            if self.stream === stream { self.stream = nil }
        }
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .audio, sampleBuffer.isValid else { return }
        let current: Bool = lock.withLock { self.stream === stream }
        guard current,
              let pcm = PCMConverter.int16Interleaved(sampleBuffer, channels: channels) else { return }
        // ScreenCaptureKit delivers buffers even when nothing is playing; don't spend 1.5 Mbit/s
        // streaming pure digital silence (clients handle gaps).
        guard !PCMConverter.isSilent(pcm) else { return }
        onPCM(pcm)
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        let current: Bool = lock.withLock {
            guard self.stream === stream else { return false }
            self.stream = nil
            return !stopped
        }
        guard current else { return }
        log.error("Audio capture stopped: \(error.localizedDescription, privacy: .public)")
        onStop(error)
    }
}
