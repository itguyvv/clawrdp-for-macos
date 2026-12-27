// Adapts the encoder bit rate to the network, once per second, from signals the core measures:
// frames skipped or refused for backpressure, frames sent but not yet acknowledged, and the
// smoothed send→ack time (EGFX frame acknowledgements, which include the client's decode time).
//
// Policy: back off immediately on any dropped frame (×0.7, or ×0.5 on heavy loss or a deep ack
// queue). A single second of high latency alone does NOT back off — client decode hiccups and
// momentary stalls show up as latency spikes, and cutting the bit rate for them only degrades
// colour fidelity — but two consecutive seconds past the latency baseline do, gently (×0.85;
// ×0.5 when far past it). Recover after 2 healthy seconds (×1.15), never below the floor or
// above the target. The floor is deliberately high (target/4, ≥2.5 Mbit/s): below that the
// encoder starts crushing chroma and large grey/white areas visibly drift warm and cold.
// Latency is judged relative to the best latency seen this session, so a slow-but-steady link
// isn't mistaken for congestion. The target itself can move: the adaptive frame rate raises it
// when motion switches the session from the 30 fps base to 60 fps and lowers it again after.

import Foundation

struct AdaptiveBitrate: Equatable {
    struct Sample: Equatable {
        var skippedFrames: Int
        var framesInFlight: Int
        var ackLatencyMs: Double
        var framesSent: Int
    }

    private(set) var target: Int
    let floor: Int
    private(set) var current: Int
    private var healthySeconds = 0
    private var bestLatencyMs = Double.infinity
    private var previousLatencyBad = false
    /// Samples seen since the session started; the first two are a warm-up.
    private var samples = 0

    init(target: Int) {
        self.target = target
        self.floor = max(2_500_000, target / 4)
        self.current = target
    }

    /// True when the last sample showed congestion (for the stats readout).
    private(set) var congested = false

    /// Moves the bit rate ceiling (e.g. when the frame rate switches between 30 and 60 fps).
    /// Raising it is applied immediately; lowering it clamps the current rate. Returns the new
    /// bit rate if it changed.
    mutating func setTarget(_ newTarget: Int) -> Int? {
        let clamped = max(floor, newTarget)
        guard clamped != target else { return nil }
        let previous = current
        let previousTarget = target
        target = clamped
        // Raising the ceiling (motion switched to 60 fps) is used right away; lowering it
        // clamps the current rate but never lifts a congestion-reduced rate back up.
        current = clamped > previousTarget ? clamped : min(current, clamped)
        healthySeconds = 0
        return current == previous ? nil : current
    }

    /// Feeds one second of measurements; returns the new bit rate if it changed.
    mutating func update(_ sample: Sample) -> Int? {
        samples += 1
        // Warm-up: the client's first decodes are slow (cold decoder, first IDR) and a
        // couple of frames get refused while the pipeline fills. Treating that as
        // congestion kicks off a back-off spiral at the very start of every session.
        if samples <= 2 {
            if sample.ackLatencyMs > 0 { bestLatencyMs = min(bestLatencyMs, sample.ackLatencyMs) }
            congested = false
            return nil
        }
        if sample.ackLatencyMs > 0 { bestLatencyMs = min(bestLatencyMs, sample.ackLatencyMs) }
        let latencyLimit = max(80, (bestLatencyMs.isFinite ? bestLatencyMs : 0) * 3)
        let latencyBad = sample.ackLatencyMs > 0 && sample.ackLatencyMs > latencyLimit
        let backlog = sample.framesInFlight > 6
        // Any refused/skipped frame is real loss; a deep ack queue or latency far past the
        // healthy baseline means the link is saturated even before frames start dropping.
        let severe = sample.skippedFrames >= 4 || sample.framesInFlight > 9
            || (sample.ackLatencyMs > 0 && sample.ackLatencyMs > latencyLimit * 3)
        // One bad-latency second alone is not congestion (could be a client decode hiccup);
        // two in a row are.
        // A single refused frame is not congestion either (a momentary full in-flight
        // window while the client presents); two or more per second is.
        congested = sample.skippedFrames >= 2 || backlog || (latencyBad && previousLatencyBad)
        previousLatencyBad = latencyBad
        let previous = current
        if congested {
            healthySeconds = 0
            let factor: Double = severe ? 0.5 : (sample.skippedFrames == 0 && !backlog ? 0.85 : 0.7)
            current = max(floor, Int((Double(current) * factor).rounded()))
        } else if sample.framesSent > 0 {
            healthySeconds += 1
            if healthySeconds >= 2, current < target {
                current = min(target, Int((Double(current) * 1.15).rounded()))
                healthySeconds = 0
            }
        }
        return current == previous ? nil : current
    }
}
