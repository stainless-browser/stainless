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
        print("Updater launch observation checks passed.")
    }
}
