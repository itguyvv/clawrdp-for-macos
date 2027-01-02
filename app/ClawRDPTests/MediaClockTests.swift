import XCTest
@testable import ClawRDP

final class MediaClockTests: XCTestCase {
    func testPacketBoundaries() {
        for rate in [32000, 44100, 48000] {
            for frames in [1, 221, 512, 640, 882, 960, 1024] {
                let data = Data((0..<(frames * 4)).map { UInt8(truncatingIfNeeded: $0) })
                let packets = PCMFramer.split(data, rate: rate, channels: 2, pts: 45)
                if frames == rate / 50 { XCTAssertEqual(packets.count, rate == 32000 ? 2 : 1) }
                var joined = Data()
                for packet in packets {
                    let offset = Double(joined.count / 4) / Double(rate)
                    XCTAssertEqual(packet.pts, 45 + offset)
                    XCTAssertLessThanOrEqual(packet.data.count, rate / 50 * 4)
                    XCTAssertEqual(packet.data.count % 4, 0)
                    joined.append(packet.data)
                }
                XCTAssertEqual(joined, data)
            }
        }
    }
}

extension MediaClockTests {
    func testStreamingResamplerPreservesClockAndChannels() {
        for (source, target) in [(48000, 32000), (48000, 44100), (44100, 48000), (44100, 44100), (48000, 48000)] {
            let converter = PCMSampleRate()
            var frames = 0
            let samples = [Int16](repeating: 1234, count: source / 50).flatMap { [$0, -$0] }
            let data = samples.withUnsafeBytes { Data($0) }
            var tail = Data()
            for _ in 0..<500 {
                tail = converter.convert(data, from: Double(source), to: target) ?? Data()
                frames += tail.count / 4
            }
            XCTAssertEqual(frames, target * 10)
            let stereo = tail.withUnsafeBytes { Array($0.bindMemory(to: Int16.self)) }
            XCTAssertTrue(stereo.count >= 2 && stereo[0] > 1200 && stereo[1] < -1200)
        }
    }
}

extension MediaClockTests {
    func testClockTracksStableFeedbackAndBypassesInteraction() {
        var clock = PresentationClock()
        var offset = 0.0
        for n in 0..<180 {
            let next = clock.update(now: Double(n) / 60, audioAge: 0.05, videoAge: 0.03,
                                    residence: 0.32, ack: 0.04, eligible: true)
            XCTAssertTrue(next >= offset && next - offset < 0.004)
            offset = next
        }
        XCTAssertTrue(abs(offset - 0.30) < 0.015)
        for n in 180..<300 {
            offset = clock.update(now: Double(n) / 60, audioAge: 0.05, videoAge: 0.03,
                                  residence: 0.15, ack: 0.04, eligible: true)
        }
        XCTAssertTrue(abs(offset - 0.13) < 0.015)
        XCTAssertEqual(clock.update(now: 5, audioAge: 0.05, videoAge: 0.03,
                                    residence: 0.32, ack: 0.04, eligible: false), 0)
        XCTAssertEqual(clock.update(now: 6, audioAge: 0.05, videoAge: 0.03,
                                    residence: 0, ack: 0.04, eligible: true), 0)
        XCTAssertEqual(clock.update(now: 7, audioAge: 0.05, videoAge: 0.03,
                                    residence: 0.32, ack: 0.5, eligible: true), 0)
    }
}

extension MediaClockTests {
    func testLateFeedbackDoesNotCollapseOrInflateLearnedTimeline() {
        var clock = PresentationClock()
        func tick(_ frame: Int, _ report: Double, interactive: Bool = false) -> Double {
            clock.update(now: Double(frame) / 30, audioAge: 0.05, videoAge: 0.03,
                         residence: report, ack: 0.025, eligible: !interactive)
        }
        for i in 0..<60 { XCTAssertEqual(tick(i, 0.82), 0) }
        for i in 60..<180 { _ = tick(i, 0.33) }
        let stable = clock.offset
        XCTAssertTrue(abs(stable - 0.325) < 0.015)
        for i in 180..<186 { XCTAssertEqual(tick(i, 0), stable) }
        for i in 186..<1200 { XCTAssertEqual(tick(i, 0.82), stable) }
        XCTAssertEqual(clock.state, "holdover")
        for i in 1200..<1290 {
            let previous = clock.offset
            let current = tick(i, 0)
            XCTAssertTrue(previous - current < 0.007 && current <= previous)
        }
        XCTAssertEqual(clock.offset, 0)
        for i in 1290..<1380 { _ = tick(i, 0.33) }
        XCTAssertTrue(clock.offset > 0.3)
        XCTAssertEqual(tick(1380, 0.33, interactive: true), 0)
        XCTAssertEqual(tick(1381, 0.82), 0)
    }
}

extension MediaClockTests {
    func testSparseMarkersRetainOneStreamAndIdleStops() {
        var gate = AudioContinuity()
        XCTAssertTrue(!gate.shouldSend(silent: true, pts: 0))
        for i in 0..<2400 {
            let active = i % 100 < 4
            XCTAssertTrue(gate.shouldSend(silent: !active, pts: 1 + Double(i) / 50))
        }
        XCTAssertTrue(!gate.shouldSend(silent: true, pts: 50))
        XCTAssertTrue(gate.shouldSend(silent: false, pts: 60))
        XCTAssertTrue(!gate.shouldSend(silent: true, pts: 59))
    }
}
