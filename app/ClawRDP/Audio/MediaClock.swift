import CoreMedia
import Foundation
import os

/// A delayed RDPSND confirmation estimates client residence, not actual
/// speaker presentation. Track only stable samples; never retime PCM.
struct PresentationClock {
    private var offset = 0.0
    private var last = -Double.infinity
    private var validSince: Double?

    mutating func update(now: Double, audioAge: Double, videoAge: Double, residence: Double,
                         ack: Double, eligible: Bool) -> Double {
        guard eligible, residence.isFinite, residence > 0, residence < 0.75,
              ack > 0, ack < 0.2, audioAge.isFinite, videoAge.isFinite else {
            self = PresentationClock()
            return 0
        }
        if now - last > 0.25 || now < last { self = PresentationClock() }
        let dt = min(0.08, max(0, now - last))
        last = now
        if validSince == nil { validSince = now }
        guard now - (validSince ?? now) >= 0.18 else { return 0 }
        // The two estimates share host time and include their return paths.
        // Slew the presentation clock without freezing or reversing frames.
        let target = min(0.6, max(0, audioAge + residence - videoAge - ack))
        if abs(target - offset) > 0.012 {
            offset += min(dt * 0.20, max(-dt * 0.20, target - offset))
        }
        return offset
    }
}

final class MediaClock: @unchecked Sendable {
    static var now: Double { CMClockGetTime(CMClockGetHostTimeClock()).seconds }
    private let lock = NSLock()
    private let log = Logger(subsystem: "dev.clawrdp.ClawRDP", category: "avsync")
    private var audioAge = 0.0, videoAge = 0.0
    private var lastAudio = -1.0, lastVideo = -1.0, lastReport = -1.0
    private var wave = 0.0
    private var timeline = PresentationClock()

    func reset() {
        lock.withLock {
            lastAudio = -1
            lastVideo = -1
            timeline = PresentationClock()
            wave = 0
        }
    }

    // Audio is never rescheduled to chase changes in video ACK latency.
    func audio(pts: Double, now: Double, feedback: Double) {
        lock.withLock {
            guard (0...0.5).contains(now - pts) else { return }
            if now - lastAudio > 0.25 { audioAge = now - pts }
            audioAge += 0.1 * (now - pts - audioAge)
            lastAudio = now
            wave = feedback
        }
    }

    func video(pts: Double, now: Double, ack: Double, eligible: Bool) -> Double {
        lock.withLock {
            guard (0...0.5).contains(now - pts), now - lastAudio < 0.25 else {
                timeline = PresentationClock()
                return 0
            }
            if now - lastVideo > 0.5 { videoAge = now - pts }
            videoAge += 0.12 * (now - pts - videoAge)
            lastVideo = now
            let hold = timeline.update(now: now, audioAge: audioAge, videoAge: videoAge,
                                       residence: wave, ack: ack, eligible: eligible)
            if now - lastReport >= 5 {
                lastReport = now
                let summary = String(format: "AV timing ms audioAge=%.1f videoAge=%.1f wave=%.1f ack=%.1f videoHold=%.1f",
                                     audioAge*1000, videoAge*1000, wave*1000, ack*1000, hold*1000)
                log.notice("\(summary, privacy: .public)")
            }
            return hold
        }
    }
}
