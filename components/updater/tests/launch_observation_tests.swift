import Foundation

private func expect(_ condition: Bool, _ message: String) throws {
    if !condition {
        throw NSError(domain: "StainlessLaunchObservationTests", code: 1,
            userInfo: [NSLocalizedDescriptionKey: message])
    }
}

@main
struct LaunchObservationTests {
    static func main() throws {
        var observation = LaunchObservation()
        try expect(!observation.ended(browserRunning: false),
            "An update nobody launched must keep waiting for its first launch")

        // Requesting a launch is not a launch: the process may not exist yet.
        try expect(!observation.ended(browserRunning: false),
            "A requested launch was reported as a finished one")

        // A cold first launch can run for seconds before it takes the installation lock.
        observation.record(browserRunning: true)
        try expect(!observation.ended(browserRunning: true),
            "A browser that is still starting was reported as exited")
        observation.record(browserRunning: true)
        try expect(!observation.ended(browserRunning: true),
            "A running browser was reported as exited on a later tick")

        observation.record(browserRunning: false)
        try expect(observation.ended(browserRunning: false),
            "A launched browser that exited before confirming health was not reported")

        // A relaunch after the exit is a running browser again.
        try expect(!observation.ended(browserRunning: true),
            "A relaunched browser was reported as exited")

        observation.reset()
        try expect(!observation.ended(browserRunning: false),
            "A new installation inherited the previous transaction's launch")

        // A launch that started and died between two ticks is still a finished launch.
        observation.recordLaunch()
        try expect(observation.ended(browserRunning: false),
            "A launch that ended between ticks was lost")

        // A failed installation relaunches the old browser; the retry starts clean.
        observation.reset()
        observation.record(browserRunning: true)
        observation.reset()
        try expect(!observation.ended(browserRunning: false),
            "The old browser's relaunch was counted as the new installation's launch")
        try checkRecoverySchedule()
        print("Updater launch observation checks passed.")
    }

    private static func checkRecoverySchedule() throws {
        let start = Date(timeIntervalSinceReferenceDate: 0)
        var recovery = RecoverySchedule()
        try expect(!recovery.isUnresolved && !recovery.isDue(at: start),
            "A helper without an update transaction scheduled a recovery check")

        recovery.begin()
        try expect(recovery.isPending && recovery.isDue(at: start),
            "A pending transaction was not checked on every tick")

        recovery.fail(at: start)
        try expect(recovery.isUnresolved, "One failed check ended recovery for good")
        try expect(!recovery.isPending, "A failed check kept the update controls blocked")
        try expect(!recovery.isDue(at: start.addingTimeInterval(RecoverySchedule.firstRetry - 1)),
            "A failed check was retried without a delay")
        let second = start.addingTimeInterval(RecoverySchedule.firstRetry)
        try expect(recovery.isDue(at: second), "A failed check was never retried")

        recovery.fail(at: second)
        try expect(!recovery.isDue(at: second.addingTimeInterval(RecoverySchedule.firstRetry)),
            "Repeated failures did not increase the delay")
        for _ in 0..<2000 { recovery.fail(at: start) }
        try expect(recovery.isDue(at: start.addingTimeInterval(RecoverySchedule.longestRetry)),
            "Repeated failures pushed the next check past the longest delay")

        recovery.begin()
        recovery.fail(at: start)
        try expect(recovery.isDue(at: second), "A check that worked did not reset the delay")

        recovery.finish()
        try expect(!recovery.isUnresolved && !recovery.isDue(at: .distantFuture),
            "A finished transaction was checked again")
    }
}
