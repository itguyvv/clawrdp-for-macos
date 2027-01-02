import Foundation

/// Preserve native 20 ms SCK buffers. Fragmenting a WAVE2 message is
/// the virtual channel's job. Only split oversized capture callbacks.
enum PCMFramer {
    struct Wave: Sendable {
        let data: Data
        let pts: Double
    }

    static func split(_ data: Data, rate: Int, channels: Int, pts: Double) -> [Wave] {
        guard [32000, 44100, 48000].contains(rate), channels == 2, data.count.isMultiple(of: 4), !data.isEmpty else { return [] }
        let frames = data.count / 4
        // Keep 32 kHz fallback PCM within one 1600-byte channel fragment.
        let limit = rate == 32000 ? 320 : rate / 50
        if frames <= limit { return [Wave(data: data, pts: pts)] }
        return stride(from: 0, to: frames, by: limit).map { first in
            let end = min(frames, first + limit)
            let base = data.startIndex
            return Wave(data: data.subdata(in: (base + 4 * first)..<(base + 4 * end)),
                        pts: pts + Double(first) / Double(rate))
        }
    }
}

/// Stop sending digital silence only after the source has been quiet for
/// longer than a normal pause. Never defer the first non-silent packet.
struct AudioContinuity {
    private var lastSignal: Double?

    mutating func shouldSend(silent: Bool, pts: Double) -> Bool {
        if !silent {
            lastSignal = pts
            return true
        }
        guard let lastSignal, pts >= lastSignal, pts - lastSignal <= 2.5 else {
            self.lastSignal = nil
            return false
        }
        return true
    }
}
