import Foundation

/// Only an explicit display suppression request pauses capture. An idle
/// desktop can wake at any time and does not need a stream reconfiguration.
struct CaptureDemand {
    private(set) var paused = false
    private var since: TimeInterval?

    mutating func update(suppressed: Bool, established: Bool, at now: TimeInterval) -> Bool {
        if !suppressed {
            since = nil
            paused = false
        } else if established && !paused {
            if since == nil { since = now }
            paused = now - (since ?? now) >= 0.75
        }
        return paused
    }

    // The virtual display must expose the fastest permitted clock. Capture
    // starts at a lower rate and only increases on measured demand.
    static func ceiling(width: Int, height: Int, automatic: Bool, limit: Int) -> Int {
        automatic ? min(60, limit) : limit
    }
}
