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
