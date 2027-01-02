import XCTest
@testable import ClawRDP

final class AdaptiveBitrateTests: XCTestCase {
    private func sample(_ ms: Double, pending: Int = 0, sent: Int = 20, progress: Bool = true) -> AdaptiveBitrate.Sample {
        .init(skippedFrames: 0, framesInFlight: pending, ackLatencyMs: ms, framesSent: sent, progressed: progress)
    }

    func testFullWindowDuringStartup() {
        var r = AdaptiveBitrate(target: 20_000_000, initial: 4_000_000)
        XCTAssertEqual(r.current, 4_000_000)
        for _ in 0..<4 { _ = r.update(sample(0, pending: 3, progress: false)) }
        XCTAssertEqual(r.current, 500_000)
        XCTAssertEqual(r.limit, 5)
        XCTAssertEqual(r.restart(), 500_000)
        for _ in 0..<30 { _ = r.update(sample(35)) }
        XCTAssertEqual(r.current, 20_000_000)
        XCTAssertEqual(r.limit, Int.max)
    }

    func testNoRecoveryOnStaleOrSlowAck() {
        var r = AdaptiveBitrate(target: 20_000_000)
        for ms in [3799.0,1733,1660,1478,1297] { _ = r.update(sample(ms)) }
        XCTAssertEqual(r.current, 500_000)
        for _ in 0..<10 { _ = r.update(sample(40, sent: 0, progress: false)) }
        XCTAssertEqual(r.current, 500_000)
        _ = r.setTarget(30_000_000)
        XCTAssertEqual(r.current, 500_000)
    }

    func testResumeAndSingleSpike() {
        var r = AdaptiveBitrate(target: 20_000_000)
        _ = r.update(sample(35))
        _ = r.update(sample(190))
        XCTAssertEqual(r.current, 20_000_000)
        _ = r.update(sample(190))
        XCTAssertTrue(r.congested)
        XCTAssertEqual(r.restart(), 1_500_000)
        XCTAssertEqual(r.limit, 10)
    }

    func testCaptureHysteresis() {
        var g = CaptureGovernor()
        XCTAssertTrue(g.update(cap: 30, desired: 5, active: 30, now: 0) == nil)
        XCTAssertTrue(g.update(cap: 30, desired: 5, active: 30, now: 0.4) == nil)
        XCTAssertEqual(g.update(cap: 30, desired: 5, active: 30, now: 1), 10)
        XCTAssertEqual(g.update(cap: 30, desired: 30, active: 10, now: 1.2), 30)
    }

    func testHealthyFullWindowDoesNotCollapseScrollRate() {
        var r = AdaptiveBitrate(target: 20_000_000, initial: 4_000_000)
        for _ in 0..<12 {
            _ = r.update(.init(skippedFrames: 9, framesInFlight: 3, ackLatencyMs: 65, framesSent: 26))
        }
        XCTAssertTrue(!r.congested)
        XCTAssertGreaterThan(Double(r.current), 4_000_000)
    }

    func testScrollPacingAndKeyboardPriority() {
        var p = DesktopPacer()
        p.input(scroll: true, now: 1)
        XCTAssertEqual(p.ceiling(at: 1.1, negotiated: 30, network: 5), 20)
        XCTAssertEqual(p.ceiling(at: 1.1, negotiated: 15, network: 5), 15)
        XCTAssertEqual(p.ceiling(at: 1.6, negotiated: 30, network: 5), 5)
        p.begin(now: 1)
        p.sent(bytes: 100_000, bitsPerSecond: 1_000_000)
        XCTAssertGreaterThan(p.delay(now: 1.02, fps: 20, negotiated: 30, forced: false), 0)
        p.input(scroll: false, now: 1.03)
        XCTAssertEqual(p.delay(now: 1.04, fps: 20, negotiated: 30, forced: false), 0)
        p.begin(now: 1.04)
        XCTAssertGreaterThan(p.delay(now: 1.05, fps: 20, negotiated: 30, forced: false), 0)
        XCTAssertEqual(p.delay(now: 1.05, fps: 20, negotiated: 30, forced: true), 0)
        XCTAssertEqual(p.delay(now: 2, fps: 5, negotiated: 30, forced: false), 0)
    }

    func testBudgetChargesBytesNotJustFrameCount() {
        var p = DesktopPacer()
        p.begin(now: 5)
        p.sent(bytes: 2_000, bitsPerSecond: 4_000_000)
        XCTAssertEqual(p.delay(now: 5.033, fps: 30, negotiated: 30, forced: false), 0)
        p.begin(now: 5.033)
        p.sent(bytes: 45_000, bitsPerSecond: 4_000_000)
        XCTAssertGreaterThan(p.delay(now: 5.066, fps: 30, negotiated: 30, forced: false), 0)
        XCTAssertEqual(p.delay(now: 5.14, fps: 30, negotiated: 30, forced: false), 0)
    }

    func testMotionIgnoresKeyframesAndRecoversOnIdle() {
        var m = MotionBudget()
        XCTAssertEqual(m.begin(now: 0), 24)
        for _ in 0..<10 { m.observe(bytes: 500_000, key: true, rate: 4_000_000, fps: 30) }
        m.observe(bytes: 100_000, key: false, rate: 4_000_000, fps: 30)
        XCTAssertEqual(m.begin(now: 0.1), 24)
        for _ in 0..<30 { m.observe(bytes: 100_000, key: false, rate: 4_000_000, fps: 30) }
        XCTAssertEqual(m.qp, 32)
        for _ in 0..<8 { m.observe(bytes: 1000, key: false, rate: 4_000_000, fps: 30) }
        XCTAssertEqual(m.qp, 30)
        XCTAssertEqual(m.begin(now: 1), 24)
    }

    func testFastRampRequiresDrainedWindow() {
        var r = AdaptiveBitrate(target: 20_000_000, initial: 4_000_000)
        _ = r.update(sample(40, pending: 3))
        XCTAssertEqual(r.current, 4_000_000)
        _ = r.update(sample(40, pending: 0, sent: 0, progress: false))
        XCTAssertEqual(r.current, 4_000_000)
        _ = r.update(sample(40))
        XCTAssertEqual(r.current, 5_200_000)
    }

    func testBoostAndIdleUseRealWorkAndFeedback() {
        var c = DisplayCadence(ceiling: 60)
        func tick(_ motion: Bool, _ active: Int, _ delay: Double, _ fps: Int, _ enc: Double = 15) {
            c.observe(sample(delay, sent: fps), active: active, moving: motion, bytes: motion ? 250_000 : 1200,
                      encodeMS: enc, budget: 10_000_000, congested: delay > 150)
        }
        for _ in 0..<4 { tick(true, 30, 30, 30, 20) }
        XCTAssertEqual(c.desired, 30)
        tick(true, 30, 30, 30)
        XCTAssertEqual(c.desired, 30)
        tick(true, 30, 30, 30)
        XCTAssertEqual(c.desired, 60)
        tick(true, 60, 90, 25)
        tick(true, 60, 90, 25)
        XCTAssertEqual(c.desired, 30)
        for _ in 0..<4 { tick(false, 30, 20, 30) }
        XCTAssertEqual(c.desired, 15)
        tick(true, 15, 30, 15)
        XCTAssertEqual(c.desired, 30)
        tick(true, 30, 270, 7)
        XCTAssertEqual(c.desired, 30)
    }

    func testResumeUsesOnlyValidatedBudget() {
        var r = AdaptiveBitrate(target: 40_000_000)
        _ = r.update(sample(32))
        XCTAssertEqual(r.resume(), 8_000_000)
        XCTAssertEqual(r.limit, 30)
        _ = r.update(sample(650))
        XCTAssertEqual(r.resume(), 1_500_000)
        XCTAssertEqual(r.limit, 10)
    }

    func testRepeatedPicturesDoNotTriggerBoost() {
        var c = DisplayCadence(ceiling: 60)
        for _ in 0..<6 {
            c.observe(sample(27, sent: 30), active: 30, moving: true, bytes: 100_000,
                      encodeMS: 12, budget: 8_000_000, congested: false, useful: 12)
        }
        XCTAssertEqual(c.desired, 30)
        var g = CaptureGovernor()
        XCTAssertEqual(g.update(cap: 60, desired: 30, active: 15, now: 1), 30)
    }

    func testSustainedBackpressureRebasesPeakBudget() {
        var r = AdaptiveBitrate(target: 40_000_000)
        var busy = sample(300, pending: 3, sent: 8)
        busy.skippedFrames = 10
        _ = r.update(busy, sentBytes: 250_000)
        XCTAssertEqual(r.current, 40_000_000)
        _ = r.update(busy, sentBytes: 250_000)
        XCTAssertEqual(r.current, 2_250_000)
        XCTAssertTrue(r.congested)
    }

    func testUDPFeedbackPreventsGrowthOnFastAckAndReservesSound() {
        var audio = AdaptiveBitrate(target: 20_000_000)
        var silent = audio
        var s = sample(35, pending: 1, sent: 20)
        s.pressure = 2
        _ = silent.update(s, sentBytes: 300_000)
        s.audioActive = true
        _ = audio.update(s, sentBytes: 300_000)
        XCTAssertTrue(audio.congested)
        XCTAssertEqual(audio.current, 1_800_000)
        XCTAssertEqual(silent.current, 2_040_000)
        s.pressure = 0
        for _ in 0..<2 { _ = audio.update(s, sentBytes: 150_000) }
        XCTAssertEqual(audio.current, 1_800_000)
        _ = audio.update(s, sentBytes: 150_000)
        XCTAssertGreaterThan(Double(audio.current), 1_800_000)
    }

    func testModerateLossFreezesGrowthUntilHealthy() {
        var r = AdaptiveBitrate(target: 20_000_000, initial: 4_000_000)
        var s = sample(45)
        s.pressure = 1
        for _ in 0..<5 { _ = r.update(s, sentBytes: 280_000) }
        XCTAssertEqual(r.current, 4_000_000)
        s.ackLatencyMs = 95
        _ = r.update(s, sentBytes: 280_000)
        XCTAssertTrue(r.congested)
    }
}

extension AdaptiveBitrateTests {
    func testCaptureFollowsThroughputThenRestoresFastPath() {
        var c = DisplayCadence(ceiling: 60)
        for _ in 0..<3 {
            c.observe(sample(420, pending: 3, sent: 2), active: 30, moving: true,
                      bytes: 90000, encodeMS: 15, budget: 500000, congested: true)
        }
        XCTAssertEqual(c.desired, 10)
        for _ in 0..<6 {
            c.observe(sample(20, pending: 1, sent: 30), active: 30, moving: true,
                      bytes: 100000, encodeMS: 15, budget: 8000000, congested: false)
        }
        XCTAssertEqual(c.desired, 60)
        XCTAssertGreaterThan(MotionBudget.refreshQP(width: 3840, height: 2160, budget: 1500000),
                             MotionBudget.refreshQP(width: 3840, height: 2160, budget: 40000000))
    }
}

extension AdaptiveBitrateTests {
    func testSmallDamageIsAHintAndScrollWakesCapture() {
        var activity = DamageActivity()
        for _ in 0..<10 {
            activity.observe([CGRect(x: 0, y: 0, width: 100, height: 80)], width: 3840, height: 2160)
        }
        XCTAssertTrue(activity.finishInterval())
        XCTAssertTrue(!activity.finishInterval())
        for rect in [CGRect(x: -1, y: 0, width: 30, height: 40), CGRect(x: 0, y: 0, width: 3840, height: 2160)] {
            activity.observe([rect], width: 3840, height: 2160)
            XCTAssertTrue(!activity.finishInterval())
        }
        var c = DisplayCadence(ceiling: 60)
        for _ in 0..<2 {
            c.observe(sample(15, sent: 30), active: 30, moving: false, bytes: 19000,
                      encodeMS: 15, budget: 8000000, congested: false, useful: 18, tinyDamage: true)
        }
        XCTAssertEqual(c.desired, 10)
        c.observe(sample(15, sent: 10), active: 10, moving: true, bytes: 20000,
                  encodeMS: 15, budget: 8000000, congested: false, tinyDamage: true)
        XCTAssertEqual(c.desired, 30)
        for _ in 0..<3 {
            c.observe(sample(15, sent: 30), active: 30, moving: true, bytes: 200000,
                      encodeMS: 15, budget: 8000000, congested: false)
        }
        XCTAssertEqual(c.desired, 60)
    }
}

extension AdaptiveBitrateTests {
    func testCompositorWaitsForSustainedDemandAndRestores60() {
        var clock = CompositorClock()
        func tick(_ t: Double, _ capture: Int, _ demand: Int, _ current: Int, playing: Bool = false) -> Int? {
            clock.update(now: t, capture: capture, demand: demand, current: current, playing: playing)
        }
        XCTAssertTrue(tick(0, 30, 30, 60) == nil)
        XCTAssertTrue(tick(4, 15, 15, 60) == nil)
        XCTAssertTrue(tick(5, 30, 30, 60, playing: true) == nil)
        XCTAssertTrue(tick(6, 30, 30, 60) == nil)
        XCTAssertEqual(tick(11, 30, 30, 60), 30)
        XCTAssertTrue(tick(12, 30, 30, 30) == nil)
        XCTAssertEqual(tick(13, 30, 60, 30, playing: true), 60)
        XCTAssertTrue(tick(20, 60, 30, 60) == nil)
    }
}
