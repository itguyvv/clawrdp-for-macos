// One sample per second. EGFX ACKs include decode time, and may stop
// entirely on a static desktop. Only new confirmations count as recovery.
import Foundation

struct AdaptiveBitrate: Equatable {
    struct Sample: Equatable {
        var skippedFrames: Int
        var framesInFlight: Int
        var ackLatencyMs: Double
        var framesSent: Int
        var progressed = true
        var pressure = 0
        var audioActive = false
    }

    private(set) var target: Int
    private(set) var current: Int
    private(set) var congested = false
    private var recoverySamples = 0
    private var healthy = 0
    private var previousSlow = false
    private var previousFull = false
    private var best = Double.infinity
    private(set) var limit = Int.max
    let floor = 500_000

    init(target: Int, initial: Int? = nil) {
        self.target = max(500_000, target)
        current = min(self.target, max(500_000, initial ?? target))
        if current < self.target { limit = current <= 1_500_000 ? 10 : 20 }
    }

    // Reuse a bounded portion of proven capacity. A paused stream hasn't
    // lost packets merely because there were no frames to acknowledge.
    mutating func resume() -> Int {
        guard !congested, best <= 80, current >= 4_000_000 else { return restart() }
        current = min(current, 8_000_000)
        limit = 30
        healthy = 0
        previousSlow = false
        previousFull = false
        return current
    }

    mutating func restart() -> Int {
        current = min(current, 1_500_000)
        limit = min(limit, 10)
        healthy = 0
        previousSlow = false
        previousFull = false
        return current
    }

    mutating func setTarget(_ newTarget: Int) -> Int? {
        let old = current
        target = max(floor, newTarget)
        current = min(target, current)
        return old == current ? nil : current
    }

    mutating func update(_ sample: Sample, sentBytes: Int = 0) -> Int? {
        let pending = sample.framesInFlight
        guard pending > 0 || sample.framesSent > 0 || sample.progressed && sample.ackLatencyMs > 0 else {
            return nil
        }
        let delay = sample.ackLatencyMs
        if sample.progressed && delay > 0 { best = min(best, delay) }
        // Filling the three-frame window briefly is normal at 30 fps.
        // Coalesced captures and encoder drops do not prove packet loss.
        let slow = delay > min(220, max(120, best * 3))
        let stalled = pending > 0 && !sample.progressed
        let full = pending >= 3
        let severe = stalled || delay >= 450
        let persistent = slow && previousSlow && (full || previousFull || delay >= 180)
        // UDP retries and queued fragments can precede an EGFX timeout by
        // several seconds. Never raise the budget on a congested interval.
        let stressed = sample.pressure >= 2 || (sample.pressure > 0 && (delay >= 80 || full))
        congested = severe || persistent || stressed
        previousFull = full
        previousSlow = slow
        let old = current
        if congested {
            healthy = 0
            current = max(floor, current * (severe ? 50 : 80) / 100)
            // The configured peak can be much higher than the current
            // useful rate. Only rebase on a sustained, ACK-limited interval.
            if persistent && sample.progressed && sample.framesSent >= 4 &&
                sample.skippedFrames > 0 && sentBytes >= 125_000 {
                current = min(current, max(floor, sentBytes * 9))
            }
            if stressed || persistent {
                recoverySamples = 2
                if sample.progressed && sample.framesSent >= 4 && sentBytes >= 100_000 {
                    // Preserve space for active stereo PCM, including TCP
                    // framing, when estimating a sustainable aggregate rate.
                    let sound = sample.audioActive ? 1_600_000 : 0
                    let total = sentBytes * 8 + sound
                    let headroom = sample.pressure >= 2 ? 15 : 8
                    let safe = max(floor, total - total * headroom / 100 - sound)
                    if sample.pressure > 0 || sample.audioActive { current = min(current, safe) }
                }
            }
            if severe { current = min(current, 1_500_000) }
            limit = stalled ? 5 : delay >= 450 ? 10 : delay >= 250 ? 15 : 20
        } else if sample.pressure > 0 {
            healthy = 0
            limit = min(limit, 30)
        } else if sample.progressed && sample.framesSent > 0 && !slow {
            healthy += 1
            // Lift the frame ceiling immediately when ACKs drain. Increase
            // byte budget more slowly so a new burst cannot flood the link.
            if !full { limit = delay <= 80 ? Int.max : 24 }
            let fast = delay > 0 && delay <= 55 && !full && sample.framesSent >= 4
            if recoverySamples > 0 {
                recoverySamples -= 1
                healthy = 0
            } else if fast || healthy >= 2 {
                healthy = 0
                current = min(target, max(current + (fast ? 500_000 : 250_000), current * 130 / 100))
            }
        } else {
            healthy = 0
        }
        return current == old ? nil : current
    }
}

// One observation per statistics interval. Distinguish a changing desktop
// from a stationary screen that still supplies SCK callbacks. Avoid continuous
// high-rate capture when the source, encoder or ACK window can't sustain it.
struct DamageActivity {
    private var frames = 0
    private var tiny = 0
    mutating func observe(_ rects: [CGRect]?, width: Int, height: Int) {
        frames += 1
        guard let rects, !rects.isEmpty, width > 0, height > 0 else { return }
        let bounds = CGRect(x: 0, y: 0, width: width, height: height)
        // Overlapping bounds overestimate work, which is safe for a hint.
        let budget = bounds.width * bounds.height / 100
        var area: CGFloat = 0
        for r in rects {
            guard !r.isEmpty, bounds.contains(r) else { return }
            area += r.width * r.height
            if area > budget { return }
        }
        tiny += 1
    }

    mutating func finishInterval() -> Bool {
        defer { self = DamageActivity() }
        return frames > 0 && tiny * 10 >= frames * 9
    }
}

struct DisplayCadence {
    let ceiling: Int
    private(set) var desired: Int
    private var healthy = 0
    private var quiet = 0
    private var starved = 0
    private var slow = 0
    private var cooldown = 0

    init(ceiling: Int) {
        self.ceiling = ceiling
        desired = min(30, ceiling)
    }

    mutating func observe(_ sample: AdaptiveBitrate.Sample, active: Int, moving: Bool,
                          bytes: Int, encodeMS: Double, budget: Int, congested: Bool, useful: Int? = nil, tinyDamage: Bool = false) {
        let base = min(ceiling, 30)
        cooldown = max(0, cooldown - 1)
        // A small region may still be a playing video or active input.
        // Use actual motion and coded bytes as independent vetoes.
        let localChange = tinyDamage && bytes < 48_000 && !sample.audioActive
        let lowWork = !moving && bytes < 48_000 && !sample.audioActive
        quiet = lowWork ? quiet + 1 : 0
        // Lower capture itself when encoding/transport is discarding most
        // frames. Do not mistake a static, event-driven desktop for loss.
        let blocked = congested || sample.pressure >= 2 || sample.skippedFrames >= 5
        starved = blocked && sample.framesSent < 15 ? starved + 1 : 0
        if starved >= 2 {
            desired = min(base, sample.framesSent < 8 ? 10 : 15)
            healthy = 0
            cooldown = 3
            return
        }
        if quiet >= 4 || (localChange && quiet >= 2) {
            desired = min(localChange || (quiet >= 6 && (useful ?? sample.framesSent) < 4) ? 10 : 15, base)
            healthy = 0
            slow = 0
            return
        }
        if moving || bytes >= 48_000 || sample.audioActive && sample.framesSent >= max(1, active - 2) {
            desired = max(base, desired)
        }
        let responsive = sample.progressed && sample.ackLatencyMs > 0 && sample.ackLatencyMs <= 42
        // At 60 Hz a 24/30 fps source often produces tiny repeat frames.
        // Use encoded size as a cheap activity hint; never drop references.
        let updates = useful ?? sample.framesSent
        let ready = moving && responsive && updates >= 24 && encodeMS > 0 && encodeMS <= 16.5
            && !congested && sample.framesInFlight < 3 && bytes * 12 <= budget
        healthy = ready ? healthy + 1 : 0
        if active > base {
            slow = updates < 42 || sample.ackLatencyMs > 65 || encodeMS > 19 ? slow + 1 : 0
        } else { slow = 0 }
        if congested || slow >= 2 {
            desired = base
            cooldown = 8
            healthy = 0
        } else if cooldown == 0 && healthy >= 2 {
            desired = ceiling
        }
    }
}

// Only change ScreenCaptureKit itself after sustained pressure. Fast changes
// stay in the submission queue so reconfiguration cannot oscillate with input.
struct CaptureGovernor {
    private var candidate: Int?
    private var since = 0.0
    private var lastChange = -Double.infinity

    mutating func update(cap: Int, desired: Int, active: Int, now: Double) -> Int? {
        let next = min(cap, desired <= 10 ? 10 : desired <= 15 ? 15 : desired <= 20 ? 20 : desired <= 30 ? 30 : cap)
        if candidate != next { candidate = next; since = now }
        let wake = active < 30 && next >= 30
        let settle: Double = next == 20 && active == 30 ? 1.5 : next < active ? 0.8 : 1.5
        guard active != next, wake || (now - since >= settle && now - lastChange >= (next < active ? 2 : 3)) else { return nil }
        lastChange = now
        return next
    }
}

// Meter encoded bytes before admitting another capture. Use a short burst
// allowance for small deltas; do not accumulate credit while the desktop is
// idle. The EGFX window remains the hard bound on outstanding frames.
struct DesktopPacer {
    private var due = -Double.infinity
    private var last = -Double.infinity
    private var scrollingUntil = -Double.infinity
    private var interactionUntil = -Double.infinity
    private var lastInteractive = -Double.infinity

    mutating func input(scroll: Bool, now: Double) {
        if scroll { scrollingUntil = now + 0.45 }
        else { interactionUntil = now + 0.10 }
    }

    func scrolling(at now: Double) -> Bool { now < scrollingUntil }

    func ceiling(at now: Double, negotiated: Int, network: Int) -> Int {
        // Allow the next wheel delta to probe recovery, never override
        // backpressure or byte debt. Don't reconfigure SCK per wheel event.
        min(negotiated, scrolling(at: now) ? max(20, network) : network)
    }

    func delay(now: Double, fps: Int, negotiated: Int, forced: Bool) -> Double {
        if forced || (now < interactionUntil && now - lastInteractive >= 0.08) { return 0 }
        let interval = fps < negotiated ? 1.0 / Double(fps) : 0
        return max(0, max(last + interval, due - 0.012) - now)
    }

    mutating func begin(now: Double) {
        last = now
        if now < interactionUntil { lastInteractive = now; interactionUntil = -.infinity }
    }

    mutating func sent(bytes: Int, bitsPerSecond: Int) {
        // One large IDR must not freeze the next interaction for seconds.
        let cost = Double(bytes) * 8 / Double(max(1, bitsPerSecond))
        due = min(last + 0.25, max(last, due) + cost)
    }
}

// Close the loop on bytes per picture, before the pacer has to discard
// captures. Ignore IDRs and isolated bursts. Use asymmetric hysteresis so
// small deltas do not change quality from one picture to the next.
struct MotionBudget {
    static func refreshQP(width: Int, height: Int, budget: Int) -> Int {
        // Constrain the first reliable frame before we have an ACK estimate.
        let bitsPerPixel = Double(budget) / Double(max(1, width * height))
        return bitsPerPixel < 0.25 ? 37 : bitsPerPixel < 0.65 ? 33 : bitsPerPixel < 1.5 ? 29 : 24
    }

    private(set) var qp = 24
    private var pressure = 0
    private var spare = 0
    private var last = -Double.infinity

    mutating func begin(now: Double) -> Int {
        if now - last > 0.45 { self = MotionBudget() }
        last = now
        return qp
    }

    mutating func observe(bytes: Int, key: Bool, rate: Int, fps: Int) {
        guard !key, fps > 0, rate > 0 else { return }
        let ratio = Double(bytes) * 8 * Double(fps) / Double(rate)
        if ratio > 1.15 {
            spare = 0
            pressure += 1
            if pressure >= 2 {
                qp = min(32, qp + min(5, max(1, Int(4 * log2(ratio)))))
                pressure = 0
            }
        } else {
            pressure = 0
            spare = ratio < 0.65 ? spare + 1 : 0
            if spare >= 8 {
                qp = max(24, qp - 2)
                spare = 0
            }
        }
    }
}

/// The virtual display and SCK run on different clocks. Compose at 30 Hz
/// after sustained low demand, but retain a 60 Hz mode for real motion.
struct CompositorClock {
    private var lowSince: Double?
    mutating func update(now: Double, capture: Int, demand: Int, current: Int,
                         playing: Bool) -> Int? {
        if capture > 30 || demand > 30 {
            lowSince = nil
            return current < 60 ? 60 : nil
        }
        // No downshift in the middle of audio playback. Avoid changing the
        // virtual display for a brief pause between scrolling gestures.
        guard current == 60, !playing else { lowSince = nil; return nil }
        if lowSince == nil { lowSince = now }
        guard let since = lowSince, now - since >= 5 else { return nil }
        lowSince = nil
        return 30
    }
}
