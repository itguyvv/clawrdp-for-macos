// Lightweight content-motion detector for the adaptive frame rate.
//
// Samples the NV12 luma plane on a fixed 16-pixel grid and compares each frame with the
// previous one. It distinguishes real motion (scrolling, dragging, video playback) from a
// ticking clock, a blinking caret or an isolated status-bar update, so office/static screens
// stay at the 30 fps base rate and only genuinely moving content asks for 60 fps.

import CoreVideo

struct FrameMotion {
    private var previous: [UInt8] = []
    private let step = 16
    /// Mean luma (0...255) of the most recent sampled frame; 0 until the first frame.
    private(set) var lastMeanLuma: Double = 0

    /// Returns true when this frame differs from the previous one enough to count as motion.
    mutating func changed(_ buffer: CVPixelBuffer) -> Bool {
        guard CVPixelBufferLockBaseAddress(buffer, .readOnly) == kCVReturnSuccess else { return false }
        defer { CVPixelBufferUnlockBaseAddress(buffer, .readOnly) }
        guard CVPixelBufferGetPlaneCount(buffer) > 0,
              let base = CVPixelBufferGetBaseAddressOfPlane(buffer, 0) else { return false }
        let width = CVPixelBufferGetWidth(buffer)
        let height = CVPixelBufferGetHeight(buffer)
        let stride = CVPixelBufferGetBytesPerRowOfPlane(buffer, 0)
        let cols = width / step
        let rows = height / step
        let count = cols * rows
        guard count > 0 else { return false }
        let pixels = base.assumingMemoryBound(to: UInt8.self)
        let haveHistory = previous.count == count
        if !haveHistory { previous = [UInt8](repeating: 0, count: count) }
        var luma = 0
        var sum = 0
        var changedSamples = 0
        var index = 0
        for row in 0..<rows {
            let line = pixels + row * step * stride
            for col in 0..<cols {
                let sample = line[col * step]
                let delta = abs(Int(sample) - Int(previous[index]))
                luma += Int(sample)
                sum += delta
                if delta >= 12 { changedSamples += 1 }
                previous[index] = sample
                index += 1
            }
        }
        lastMeanLuma = Double(luma) / Double(count)
        guard haveHistory else { return false }
        // Real motion either touches a meaningful share of the grid (≥0.25%, e.g. a small
        // video window) or changes a larger area softly (mean luma change ≥1 of 255).
        return changedSamples >= max(8, count / 400) || sum >= count
    }
}
