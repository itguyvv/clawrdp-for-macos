import XCTest
@testable import ClawTank

final class AdaptiveBitrateTests: XCTestCase {
    private func sample(skipped: Int = 0, inFlight: Int = 1, latency: Double = 10, sent: Int = 60)
        -> AdaptiveBitrate.Sample {
        .init(skippedFrames: skipped, framesInFlight: inFlight, ackLatencyMs: latency, framesSent: sent)
    }

    func testBacksOffOnCongestionAndRecoversSlowly() {
        var rate = AdaptiveBitrate(target: 20_000_000)
        XCTAssertNil(rate.update(sample()), "healthy at target: no change")
        XCTAssertEqual(rate.update(sample(skipped: 1)), 14_000_000, "×0.7 on any dropped frame")
        XCTAssertEqual(rate.update(sample(skipped: 10)), 7_000_000, "×0.5 on heavy loss")
        XCTAssertEqual(rate.update(sample(inFlight: 12)), 3_500_000, "×0.5 on a deep ack backlog")
        XCTAssertNil(rate.update(sample()))
        XCTAssertEqual(rate.update(sample()), 4_025_000, "×1.15 after 2 healthy seconds")
    }

    func testLatencyIsJudgedAgainstTheBestSeen() {
        var rate = AdaptiveBitrate(target: 10_000_000)
        _ = rate.update(sample(latency: 40))          // steady 40 ms link: fine
        XCTAssertNil(rate.update(sample(latency: 60)), "under 3× best and under 80 ms floor")
        XCTAssertNotNil(rate.update(sample(latency: 200)), "5× best: congested")
        XCTAssertTrue(rate.congested)
    }

    func testTargetFollowsFrameRateBoost() {
        var rate = AdaptiveBitrate(target: 10_000_000)
        XCTAssertEqual(rate.setTarget(20_000_000), 20_000_000, "boost raises target and rate at once")
        XCTAssertEqual(rate.target, 20_000_000)
        XCTAssertEqual(rate.update(sample(skipped: 4)), 10_000_000, "×0.5 severe at the boosted target")
        XCTAssertNil(rate.setTarget(10_000_000), "lowering target clamps the current rate")
        XCTAssertEqual(rate.current, 10_000_000)
        _ = rate.update(sample(skipped: 4))
        XCTAssertEqual(rate.current, 5_000_000)
        XCTAssertNil(rate.setTarget(10_000_000), "lowering never lifts a congestion-reduced rate")
        XCTAssertEqual(rate.current, 5_000_000)
        XCTAssertEqual(rate.setTarget(20_000_000), 20_000_000)
        XCTAssertNil(rate.setTarget(20_000_000), "unchanged target: no change")
    }

    func testFloorAndCeiling() {
        var rate = AdaptiveBitrate(target: 12_000_000)
        for _ in 0..<20 { _ = rate.update(sample(skipped: 10)) }
        XCTAssertEqual(rate.current, 2_000_000, "never below target/6")
        for _ in 0..<60 { _ = rate.update(sample()) }
        XCTAssertEqual(rate.current, 12_000_000, "recovers to, not past, the target")
        XCTAssertNil(rate.update(sample(sent: 0)), "idle seconds don't count as healthy or congested")
    }
}
