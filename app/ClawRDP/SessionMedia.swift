// Per-session audio and clipboard: created when a client connects (honouring the audio and
// clipboard settings at that moment) and stopped when it leaves.
//
// Audio is tied to the session's display. Creating or resizing ClawRDP's virtual display
// reconfigures the display topology and makes ScreenCaptureKit stop an audio stream started
// before (or during) that reconfiguration. So audio starts after the video pipeline reports
// the prepared display, follows display ID changes, and is recreated
// automatically if ScreenCaptureKit stops it.

import CoreGraphics
import Foundation
import os

@MainActor
final class SessionMedia {
    private let server: RdpServer
    private let settings: AppSettings
    private var clipboard: ClipboardService?
    private var audio: AudioCapture?
    private var audioFormat: (rate: Int, channels: Int)?
    private var audioDisplayID: CGDirectDisplayID?
    private var audioTask: Task<Void, Never>?
    private var audioGeneration = 0
    private var audioAttempt = 0
    private let localMute = LocalMute()
    private let log = Logger(subsystem: "dev.clawrdp.ClawRDP", category: "media")

    init(server: RdpServer, settings: AppSettings, fileServer: FileServer? = nil,
         onTransferStatus: @escaping (String?) -> Void = { _ in }) {
        self.server = server
        self.settings = settings
        if settings.clipboardEnabled {
            let service = ClipboardService(server: server, fileServer: fileServer)
            service.onTransferStatus = onTransferStatus
            service.start()
            clipboard = service
        }
    }

    func handle(_ event: RdpServer.Event) {
        switch event {
        case .audioStart(let rate, let channels): startAudio(rate: rate, channels: channels)
        case .audioStop: stopAudio()
        default: handleClipboard(event)
        }
    }

    private func handleClipboard(_ event: RdpServer.Event) {
        switch event {
        case .clipboardReady: clipboard?.channelReady()
        case .clipboardRemoteFormats(let formats): clipboard?.remoteCopied(formats)
        case .clipboardDataRequested(let format):
            if let clipboard { clipboard.dataRequested(format) } else { server.clipboardProvide(nil) }
        case .clipboardData: clipboard?.remoteDataArrived()
        case .clipboardRemoteFiles(let files): clipboard?.remoteFilesListed(files)
        case .clipboardFileContents(let stream): clipboard?.fileContentsArrived(stream: stream)
        case .clipboardFileRequested(let stream, let index, let query):
            if let clipboard {
                clipboard.fileRequested(stream: stream, index: index, query: query)
            } else {
                server.clipboardAnswerFile(stream: stream, .error)
            }
        default: break
        }
    }

    /// Called by the video pipeline after `DisplayService.prepare` created, resized or selected
    /// the display for this session. Audio captures that display and is restarted after the
    /// topology change settles (ScreenCaptureKit may have just stopped the old stream).
    func displayPrepared(displayID: CGDirectDisplayID) {
        // A graphics-only UDP/TCP handoff can report the same display.
        // Keep the live sound stream; its delegate handles topology failures.
        if audioDisplayID == displayID, audio != nil { return }
        audioDisplayID = displayID
        guard audioFormat != nil else { return }
        restartAudio(afterMilliseconds: 150)
    }

    func stop() {
        clipboard?.stop()
        clipboard = nil
        stopAudio()
    }

    private func startAudio(rate: Int, channels: Int) {
        guard settings.audioEnabled else { return }
        if let current = audioFormat, current.rate == rate, current.channels == channels, audioTask != nil {
            return
        }
        audioFormat = (rate: rate, channels: channels)
        // RDPSND may negotiate while the temporary display is disappearing.
        guard audioDisplayID != nil else { return }
        restartAudio()
    }

    /// Replaces the current capture (if any) with a fresh one. `audioGeneration` makes every
    /// callback from an older capture or a cancelled task a no-op.
    private func restartAudio(afterMilliseconds delayMilliseconds: Int = 0) {
        guard let format = audioFormat else { return }
        audioGeneration &+= 1
        let generation = audioGeneration
        audioTask?.cancel()
        let previous = audio
        audio = nil
        if let previous {
            Task { await previous.stop() }
        }
        audioTask = Task { @MainActor [weak self] in
            if delayMilliseconds > 0 {
                try? await Task.sleep(nanoseconds: UInt64(delayMilliseconds) * 1_000_000)
            }
            guard let self, !Task.isCancelled, self.audioGeneration == generation else { return }
            await self.runAudio(generation: generation, rate: format.rate, channels: format.channels)
        }
    }

    /// Starts a capture for `generation`, retrying with backoff until it runs or is replaced.
    private func runAudio(generation: Int, rate: Int, channels: Int) async {
        let server = self.server
        var attempt = 0
        while !Task.isCancelled, audioGeneration == generation, audioFormat != nil {
            audioAttempt &+= 1
            let attemptID = audioAttempt
            let capture = AudioCapture(
                sampleRate: rate, channels: channels, displayID: audioDisplayID,
                clock: server.mediaClock, feedback: { server.audioFeedback },
                onPCM: { server.submitAudio($0, pts: $1) },
                onStop: { [weak self] error in
                    Task { @MainActor in
                        self?.audioStopped(generation: generation, attempt: attemptID, error: error)
                    }
                })
            audio = capture
            do {
                try await capture.start()
                guard audioGeneration == generation, audio === capture else {
                    await capture.stop()
                    return
                }
                if settings.muteLocalAudio { localMute.mute() }
                return
            } catch is CancellationError {
                if audio === capture { audio = nil }
                await capture.stop()
                return
            } catch {
                if audio === capture { audio = nil }
                await capture.stop()
                guard audioGeneration == generation, !Task.isCancelled, audioFormat != nil else { return }
                attempt += 1
                // 250 ms, 500 ms, 1 s, then 2 s between attempts.
                let delay = min(2_000, 250 << min(attempt - 1, 3))
                log.error("Audio capture failed (attempt \(attempt)): \(error.localizedDescription, privacy: .public); retry in \(delay) ms")
                try? await Task.sleep(nanoseconds: UInt64(delay) * 1_000_000)
            }
        }
    }

    /// ScreenCaptureKit stopped the stream on its own (typically a display reconfiguration).
    private func audioStopped(generation: Int, attempt: Int, error: Error) {
        guard audioGeneration == generation, audioAttempt == attempt, audioFormat != nil else { return }
        audio = nil
        log.notice("Restarting audio capture after stream stop: \(error.localizedDescription, privacy: .public)")
        restartAudio(afterMilliseconds: 300)
    }

    private func stopAudio() {
        localMute.restore()
        audioGeneration &+= 1
        audioFormat = nil
        audioTask?.cancel()
        audioTask = nil
        guard let capture = audio else { return }
        audio = nil
        Task { await capture.stop() }
    }
}
