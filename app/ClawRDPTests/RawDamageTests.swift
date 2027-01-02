import XCTest
@testable import ClawRDP

final class RawDamageTests: XCTestCase {
    func testScreenCaptureMetadata() {
        let rect = CGRect(x: 389, y: 0, width: 691, height: 30)
        let dictionary = ["X": 389, "Y": 0, "Width": 691, "Height": 30] as NSDictionary
        XCTAssertEqual(RawDamage.rectangles([dictionary]), [rect])
        XCTAssertEqual(RawDamage.rectangles([NSValue(rect: rect)]), [rect])
        XCTAssertTrue(RawDamage.rectangles([dictionary, "invalid"] as [Any]) == nil)
        XCTAssertTrue(RawDamage.rectangles([]) == nil)
    }

    func testAuditRepairsAndRearms() {
        var audit = RawAudit()
        for tick in 0..<12 {
            let t = Double(tick) / 30
            XCTAssertTrue(audit.required(at: t, forced: false))
            audit.accepted(at: t, hinted: true, audited: true, missed: 0)
        }
        XCTAssertTrue(!audit.required(at: 0.4, forced: false))
        XCTAssertTrue(audit.required(at: 0.4, forced: true))
        audit.accepted(at: 0.4, hinted: true, audited: true, missed: 2)
        for tick in 1...12 {
            let t = 0.4 + Double(tick) / 30
            XCTAssertTrue(audit.required(at: t, forced: false))
            audit.accepted(at: t, hinted: true, audited: true, missed: 0)
        }
        XCTAssertTrue(audit.recovering)
        audit.accepted(at: 0.82, hinted: true, audited: true, missed: 1)
        audit.accepted(at: 0.85, hinted: false, audited: false, missed: 0)
        for tick in 1...12 {
            let t = 0.85 + Double(tick) / 15
            XCTAssertTrue(audit.required(at: t, forced: false))
            audit.accepted(at: t, hinted: true, audited: true, missed: 0)
        }
        XCTAssertEqual(audit.recoveries, 1)
        XCTAssertTrue(!audit.recovering)
        XCTAssertTrue(!audit.required(at: 1.68, forced: false))
        XCTAssertTrue(audit.required(at: 1.9, forced: false))
    }

    func testEdgePaddingStaysInsideFramebuffer() {
        let damage = RawDamage([CGRect(x: 64, y: 64, width: 1, height: 1)],
                               width: 65, height: 65, padEdges: true)
        XCTAssertEqual(damage.mask, [1, 1, 1, 1])
        let corner = RawDamage([CGRect(x: 0, y: 0, width: 8, height: 8)],
                               width: 128, height: 128, padEdges: true)
        XCTAssertEqual(corner.mask, [1, 0, 0, 0])
    }

    func testPartialTilesAndCoalescing() {
        var damage = RawDamage([CGRect(x: 63.5, y: 0, width: 1, height: 64)], width: 65, height: 67)
        XCTAssertEqual(damage.mask, [1, 1, 0, 0])
        let edge = RawDamage([CGRect(x: 64, y: 66, width: 1, height: 1)], width: 65, height: 67)
        damage.include(edge)
        damage.include(edge)
        XCTAssertEqual(damage.mask, [1, 1, 0, 1])
        XCTAssertEqual(damage.marked, 3)
        damage.include(RawDamage(nil, width: 65, height: 67))
        XCTAssertTrue(damage.mask.isEmpty)
    }

    func testUnknownGeometryForcesFullScan() {
        for rect in [CGRect.zero, CGRect(x: -1, y: 0, width: 1, height: 1),
                     CGRect(x: 1, y: 0, width: 64, height: 1), CGRect.null, CGRect.infinite] {
            XCTAssertTrue(RawDamage([rect], width: 64, height: 64).mask.isEmpty)
        }
    }

    func testBroadInvalidationsWithFewActualChanges() {
        var pacing = RawPacing()
        for tick in 0...65 {
            let time = Double(tick) / 30
            _ = pacing.delay(at: time, small: false, congested: false)
            pacing.submitted(at: time, changed: 6, total: 306)
        }
        XCTAssertGreaterThan(pacing.delay(at: 2.2, small: false, congested: false), 0)
        pacing.submitted(at: 2.23, changed: 160, total: 306)
        XCTAssertEqual(pacing.delay(at: 2.26, small: false, congested: false), 0)
    }

    func testCaptureDemand() {
        var demand = CaptureDemand()
        XCTAssertTrue(!demand.update(suppressed: true, established: false, at: 0))
        XCTAssertTrue(!demand.update(suppressed: true, established: true, at: 1))
        XCTAssertTrue(!demand.update(suppressed: true, established: true, at: 1.5))
        XCTAssertTrue(demand.update(suppressed: true, established: true, at: 1.8))
        XCTAssertTrue(!demand.update(suppressed: false, established: true, at: 1.81))
        XCTAssertEqual(CaptureDemand.ceiling(width: 3840, height: 2160, automatic: true, limit: 60), 60)
        XCTAssertEqual(CaptureDemand.ceiling(width: 3840, height: 2160, automatic: false, limit: 60), 60)
        XCTAssertEqual(CaptureDemand.ceiling(width: 2560, height: 1440, automatic: true, limit: 60), 60)
    }

    func testStableAuditInterval() {
        var audit = RawAudit()
        for i in 1...20 {
            audit.accepted(at: Double(i) / 100, hinted: true, audited: true, missed: 0)
        }
        for i in 1...59 {
            let now = 0.2 + Double(i) / 30
            XCTAssertTrue(!audit.required(at: now, forced: false))
            audit.accepted(at: now, hinted: true, audited: false, missed: 0)
        }
        XCTAssertTrue(audit.required(at: 2.21, forced: false))
        audit.accepted(at: 2.21, hinted: true, audited: true, missed: 1)
        XCTAssertTrue(audit.required(at: 2.24, forced: false))
    }

    func testInputAndMotionWakeBackgroundFrames() {
        var pacing = RawPacing()
        XCTAssertEqual(pacing.delay(at: 1, small: true, congested: false), 0)
        pacing.submitted(at: 3.0)
        XCTAssertGreaterThan(pacing.delay(at: 3.03, small: true, congested: false), 0)
        pacing.input(at: 3.03)
        XCTAssertEqual(pacing.delay(at: 3.03, small: true, congested: false), 0)
        XCTAssertGreaterThan(pacing.delay(at: 3.03, small: true, congested: true), 0)
        pacing.submitted(at: 6.0)
        XCTAssertEqual(pacing.delay(at: 6.03, small: false, congested: false), 0)
    }
}
