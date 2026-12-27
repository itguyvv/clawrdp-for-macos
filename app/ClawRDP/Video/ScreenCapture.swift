// Captures the main display with ScreenCaptureKit as IOSurface-backed NV12 pixel buffers,
// ready for VideoToolbox without any CPU copy. Frames are delivered only when the screen
// changed (`SCFrameStatus.complete`), so a static screen costs nothing downstream.
// Clients without H.264 get BGRA buffers instead (`Configuration.pixelFormat`).

import CoreMedia
import CoreVideo
import Foundation
import os
import ScreenCaptureKit

final class ScreenCapture: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    struct Configuration: Equatable {
        /// Size of the desktop the client sees (content is scaled into this, aspect preserved).
        var contentWidth: Int
        var contentHeight: Int
        /// Size of the delivered buffers (16-aligned for H.264); content sits at the top-left.
        var codedWidth: Int
        var codedHeight: Int
        var frameRate: Int = 60
        /// Off when the client draws the cursor itself from shapes we send (Phase 3).
        var showsCursor = false
        /// Display size in points; content is fitted (aspect preserved, centred) into the session.
        var displaySize = CGSize(width: 1, height: 1)
        /// NV12 for the H.264 encoder; 32BGRA for the raw path (clients without H.264).
        var pixelFormat: OSType = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange

        /// Where the display lands inside the session rectangle. Matches `CoordinateMapper`.
        var contentRect: CGRect {
            let scale = min(Double(contentWidth) / displaySize.width, Double(contentHeight) / displaySize.height)
            let size = CGSize(width: displaySize.width * scale, height: displaySize.height * scale)
            return CGRect(x: (Double(contentWidth) - size.width) / 2, y: (Double(contentHeight) - size.height) / 2,
                          width: size.width, height: size.height)
        }
    }

    enum CaptureError: Error {
        case noDisplay
    }

    private let queue = DispatchQueue(label: "dev.clawrdp.capture", qos: .userInteractive)
    private let onFrame: @Sendable (CVPixelBuffer, CMTime) -> Void
    private let onStop: @Sendable (Error?) -> Void
    private var stream: SCStream?
    /// Current configuration; `setFrameRate` updates it on `queue` and pushes a new
    /// `SCStreamConfiguration` so capture only produces frames at the active rate.
    private var configuration: Configuration?
    /// Callback accounting for black-box diagnosis of "picture froze" reports. ScreenCaptureKit
    /// keeps calling the stream output every frame interval even for a static screen, with
    /// `.idle` status; only `.complete` buffers are forwarded. If the counters stop moving,
    /// SCK itself stopped calling us; if idle climbs while complete stays flat, the display is
    /// simply static (no new content to send). Guarded by `statsLock`.
    struct Stats: Equatable {
        var complete = 0
        var idle = 0
        var otherStatus = 0
        var invalid = 0
        var noStatus = 0
        var noImage = 0
    }
    private let statsLock = NSLock()
    private var _stats = Stats()
    private let log = Logger(subsystem: "dev.clawrdp.ClawRDP", category: "capture")
    private static let log2 = Logger(subsystem: "dev.clawrdp.ClawRDP", category: "capture")

    init(onFrame: @escaping @Sendable (CVPixelBuffer, CMTime) -> Void,
         onStop: @escaping @Sendable (Error?) -> Void) {
        self.onFrame = onFrame
        self.onStop = onStop
    }

    /// Triggers the modern macOS permission flow. On macOS 15+,
    /// `CGRequestScreenCaptureAccess` alone no longer registers the app in the
    /// Screen Recording list — a ScreenCaptureKit content query is what makes the
    /// system add the app and show the alert. Call this (not the legacy API) from
    /// onboarding; safe to call repeatedly.
    static func requestPermission() {
        let preflight = CGPreflightScreenCaptureAccess()
        Self.debugLog("requestPermission: preflight=\(preflight)")
        _ = CGRequestScreenCaptureAccess() // macOS ≤ 14 prompt
        Task {
            do {
                let content = try await SCShareableContent.excludingDesktopWindows(
                    false, onScreenWindowsOnly: false
                )
                Self.debugLog("SCShareableContent OK: \(content.displays.count) displays, \(content.windows.count) windows")
            } catch {
                Self.debugLog("SCShareableContent FAILED: \(String(describing: error))\nns=\((error as NSError))")
            }
        }
    }

    /// Append-only debug log for permission-flow forensics (os_log info is not
    /// persisted and --private hides error details; a file has neither problem).
    static func debugLog(_ line: String) {
        Self.log2.info("\(line, privacy: .public)")
        let url = URL(fileURLWithPath: "~/Library/Application Support/ClawRDP/capture-debug.log")
            .resolvingSymlinksInPath()
        let stamped = "[\(Date())] \(line)\n"
        if let handle = try? FileHandle(forWritingTo: url) {
            handle.seekToEndOfFile()
            handle.write(stamped.data(using: .utf8)!)
            try? handle.close()
        } else {
            try? stamped.data(using: .utf8)?.write(to: url)
        }
    }

    static func streamConfiguration(_ config: Configuration) -> SCStreamConfiguration {
        let cfg = SCStreamConfiguration()
        cfg.width = config.codedWidth
        cfg.height = config.codedHeight
        // We compute the aspect-fit rect ourselves so input mapping matches it exactly.
        cfg.destinationRect = config.contentRect
        cfg.scalesToFit = true
        cfg.preservesAspectRatio = false
        cfg.pixelFormat = config.pixelFormat
        if config.pixelFormat == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange {
            cfg.colorMatrix = kCVImageBufferYCbCrMatrix_ITU_R_709_2
        }
        cfg.colorSpaceName = CGColorSpace.sRGB
        cfg.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(config.frameRate))
        // ScreenCaptureKit supports 3...8 surfaces. The async H.264 encoder can keep
        // several IOSurfaces in use, especially at 4K. Give it room without growing
        // the RDP send queue. Raw frames use the minimum since they aren't held by VT.
        cfg.queueDepth = config.pixelFormat == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ? 5 : 3
        cfg.showsCursor = config.showsCursor
        cfg.capturesAudio = false
        return cfg
    }

    /// Captures `displayID`. A just-created virtual display can take a moment to show up in
    /// ScreenCaptureKit, so look for it for up to two seconds.
    func start(_ config: Configuration, displayID: CGDirectDisplayID) async throws {
        var found: SCDisplay?
        for _ in 0..<20 {
            let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
            found = content.displays.first { $0.displayID == displayID }
            if found != nil { break }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        guard let display = found else { throw CaptureError.noDisplay }
        let filter = SCContentFilter(display: display, excludingWindows: [])
        let properties = Self.streamConfiguration(config)
        let stream = SCStream(filter: filter, configuration: properties, delegate: self)
        try stream.addStreamOutput(self, type: .screen, sampleHandlerQueue: queue)
        self.configuration = config
        try await stream.startCapture()
        self.stream = stream
        log.info("Capturing display \(display.displayID) → \(config.codedWidth)x\(config.codedHeight) at \(config.frameRate) fps, queue depth \(properties.queueDepth)")
    }

    /// Switches capture between 30 and 60 fps (adaptive frame rate). Runs on the capture queue;
    /// the stream keeps delivering frames at the old rate until ScreenCaptureKit applies it.
    func setFrameRate(_ frameRate: Int) {
        queue.async { [weak self] in
            guard let self, var config = self.configuration, config.frameRate != frameRate,
                  let stream = self.stream else { return }
            config.frameRate = frameRate
            self.configuration = config
            stream.updateConfiguration(Self.streamConfiguration(config)) { [weak self] error in
                if let error {
                    self?.log.notice("updateConfiguration(\(frameRate) fps): \(error.localizedDescription, privacy: .public)")
                } else {
                    self?.log.info("Capture frame rate → \(frameRate) fps")
                }
            }
        }
    }

    func stop() async {
        guard let stream else { return }
        self.stream = nil
        do {
            try await stream.stopCapture()
        } catch {
            log.notice("stopCapture: \(error.localizedDescription, privacy: .public)")
        }
    }

    var stats: Stats { statsLock.withLock { _stats } }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer,
                of type: SCStreamOutputType) {
        guard type == .screen else { return }
        let status = Self.frameStatus(sampleBuffer)
        let valid = sampleBuffer.isValid
        let image = valid && status == .complete ? sampleBuffer.imageBuffer : nil
        statsLock.withLock {
            if !valid { _stats.invalid += 1; return }
            switch status {
            case .none: _stats.noStatus += 1
            case .some(.complete):
                if image != nil { _stats.complete += 1 } else { _stats.complete += 1; _stats.noImage += 1 }
            case .some(.idle): _stats.idle += 1
            case .some: _stats.otherStatus += 1
            }
        }
        guard let pixelBuffer = image else { return }
        onFrame(pixelBuffer, sampleBuffer.presentationTimeStamp)
    }

    private static func frameStatus(_ sampleBuffer: CMSampleBuffer) -> SCFrameStatus? {
        guard let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false)
                as? [[SCStreamFrameInfo: Any]],
              let raw = attachments.first?[.status] as? Int,
              let status = SCFrameStatus(rawValue: raw) else { return nil }
        return status
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        log.error("Capture stopped: \(error.localizedDescription, privacy: .public)")
        onStop(error)
    }

    /// Only `.complete` frames carry new content; `.idle` means nothing changed.
    static func isComplete(_ sampleBuffer: CMSampleBuffer) -> Bool {
        frameStatus(sampleBuffer) == .complete
    }
}
