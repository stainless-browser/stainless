import Foundation

/// Tracks the first launch of a newly installed update for one transaction.
///
/// The updater rolls back when it is told a start was observed and the installation lock
/// is free. A starting browser takes that lock only in `PreEarlyInitialization`, which a
/// cold first launch can reach seconds after its process appears. So a start is reported
/// only once a launched browser is gone: until then a free lock means "still starting".
struct LaunchObservation {
    private var launched = false

    mutating func record(browserRunning: Bool) {
        if browserRunning { launched = true }
    }

    mutating func recordLaunch() {
        launched = true
    }

    mutating func reset() {
        launched = false
    }

    func ended(browserRunning: Bool) -> Bool {
        launched && !browserRunning
    }
}

/// Decides when an unfinished update transaction is checked again.
///
/// A failed check can be momentary, such as the app being absent while someone replaces it
/// by hand. It is retried with a growing delay instead of ending recovery until the helper
/// restarts.
struct RecoverySchedule {
    static let firstRetry: TimeInterval = 30
    static let longestRetry: TimeInterval = 600

    private(set) var isPending = false
    private var failures = 0
    private var retryAt: Date?

    var isUnresolved: Bool { isPending || retryAt != nil }

    func isDue(at now: Date) -> Bool {
        isPending || retryAt.map { now >= $0 } ?? false
    }

    mutating func begin() {
        self = RecoverySchedule()
        isPending = true
    }

    mutating func finish() {
        self = RecoverySchedule()
    }

    mutating func fail(at now: Date) {
        isPending = false
        let delay = Self.firstRetry * pow(2, Double(failures))
        retryAt = now.addingTimeInterval(min(delay, Self.longestRetry))
        failures += 1
    }
}
