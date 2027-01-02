import CoreGraphics
import Foundation

/// Empty mask means a full scan. This also covers unavailable or ambiguous metadata.
struct RawDamage {
    private(set) var mask: [UInt8] = []
    private(set) var marked = 0
    var small: Bool { marked > 0 && marked * 20 <= mask.count }

    /// ScreenCaptureKit can supply either boxed CGRects or CGRect dictionaries.
    /// Never apply a partial list if a single element fails to decode.
    static func rectangles(_ attachment: Any?) -> [CGRect]? {
        guard let items = attachment as? [Any], !items.isEmpty, items.count <= 256 else { return nil }
        var result: [CGRect] = []
        result.reserveCapacity(items.count)
        for item in items {
            if let dict = item as? NSDictionary,
               let rect = CGRect(dictionaryRepresentation: dict as CFDictionary) {
                result.append(rect)
            } else if let rect = item as? CGRect {
                result.append(rect)
            } else {
                return nil
            }
        }
        return result
    }

    init(_ rects: [CGRect]?, width: Int, height: Int, padEdges: Bool = false) {
        guard let rects, !rects.isEmpty, rects.count <= 256, width > 0, height > 0 else { return }
        let columns = (width + 63) / 64
        var bits = [UInt8](repeating: 0, count: columns * ((height + 63) / 64))
        var count = 0
        for rect in rects {
            guard rect.width > 0, rect.height > 0, rect.minX >= 0, rect.minY >= 0,
                  rect.maxX <= CGFloat(width), rect.maxY <= CGFloat(height),
                  rect.maxX > rect.minX, rect.maxY > rect.minY else { return }
            // Include adjacent tiles only when the edge nearly touches a tile boundary.
            let pad = padEdges ? 2 : 0
            let firstX = max(0, Int(rect.minX) - pad) / 64
            let firstY = max(0, Int(rect.minY) - pad) / 64
            let lastX = (min(width, Int(ceil(rect.maxX)) + pad) - 1) / 64
            let lastY = (min(height, Int(ceil(rect.maxY)) + pad) - 1) / 64
            for y in firstY...lastY {
                for x in firstX...lastX {
                    let index = y * columns + x
                    if bits[index] == 0 { count += 1; bits[index] = 1 }
                }
            }
        }
        mask = bits
        marked = count
    }

    mutating func include(_ earlier: RawDamage) {
        guard mask.count == earlier.mask.count else { mask = []; marked = 0; return }
        for i in mask.indices where earlier.mask[i] != 0 && mask[i] == 0 {
            mask[i] = 1
            marked += 1
        }
    }
}

/// Pace only sustained, tiny background updates. Never reconfigure the capture stream.
struct RawPacing {
    private var smallSince: TimeInterval?
    private var activeUntil: TimeInterval = 0
    private var lastSubmit: TimeInterval = 0
    private var sparse = false

    mutating func input(at now: TimeInterval) { activeUntil = now + 1.5 }

    mutating func delay(at now: TimeInterval, small: Bool, congested: Bool) -> TimeInterval {
        // WindowServer often invalidates most of a window for a tiny animation.
        // Consult the last exact diff too, but never carry it across a pause.
        let light = small || (sparse && now - lastSubmit < 0.15)
        if !light { smallSince = nil }
        else if smallSince == nil { smallSince = now }
        let background = light && now >= activeUntil && now - (smallSince ?? now) >= 2
        guard congested || background else { return 0 }
        return max(0, lastSubmit + 1.0 / 15 - now)
    }

    mutating func submitted(at now: TimeInterval, changed: Int = 0, total: Int = 0) {
        lastSubmit = now
        sparse = total > 0 && changed * 100 <= total * 3
    }
}

/// A failed audit repairs the current frame and starts a probation period. Keep
/// checking hints against the entire image, so they can recover without reconnecting.
struct RawAudit {
    private(set) var recovering = false
    private(set) var recoveries = 0
    private var cleanAudits = 0
    private var remaining = 12
    private var deadline = 0.0
    private var lastAccepted: TimeInterval?
    private var cleanSince: TimeInterval?

    func required(at now: TimeInterval, forced: Bool) -> Bool {
        forced || remaining > 0 || now >= deadline || now - (lastAccepted ?? now) >= 0.1
    }

    mutating func accepted(at now: TimeInterval, hinted: Bool, audited: Bool, missed: Int) {
        lastAccepted = now
        guard hinted else {
            // No evidence that the next hint is reliable after a geometry/metadata gap.
            deadline = 0
            cleanAudits = 0
            if recovering { remaining = 12; cleanSince = nil }
            return
        }
        guard audited else { return }
        if missed > 0 {
            cleanAudits = 0
            recovering = true
            remaining = 12
            cleanSince = nil
        } else if remaining > 0 {
            if cleanSince == nil { cleanSince = now }
            remaining -= 1
            if recovering && remaining == 0 {
                if now - (cleanSince ?? now) < 0.5 {
                    remaining = 1
                } else {
                    recovering = false
                    recoveries += 1
                }
            }
        }
        // Ramp down periodic checks on stable streams. Gap, retry and
        // end-of-burst checks remain mandatory regardless of this interval.
        if missed == 0 && !recovering { cleanAudits = min(20, cleanAudits + 1) }
        let interval = cleanAudits >= 20 ? 2.0 : (cleanAudits >= 12 ? 1.0 : 0.5)
        deadline = now + interval
    }
}
