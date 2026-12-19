import Foundation

private func expect(_ condition: Bool, _ message: String) throws {
    if !condition {
        throw NSError(domain: "StainlessRestartRequestTests", code: 1,
            userInfo: [NSLocalizedDescriptionKey: message])
    }
}

@main
struct RestartRequestTests {
    static func main() throws {
        let files = FileManager.default
        let directory = files.temporaryDirectory
            .appendingPathComponent("stainless-restart-request-\(UUID().uuidString)", isDirectory: true)
        try files.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? files.removeItem(at: directory) }
        let request = directory.appendingPathComponent(RestartRequest.fileName)
        let now = Date()

        func write(age: TimeInterval) throws {
            try Data("restart\n".utf8).write(to: request)
            try files.setAttributes([.modificationDate: now.addingTimeInterval(-age)],
                ofItemAtPath: request.path)
        }

        try expect(try !RestartRequest.take(in: directory, now: now),
            "A restart was reported without a request")
        try write(age: 1)
        try expect(try RestartRequest.take(in: directory, now: now),
            "A fresh request was ignored")
        try expect(try !RestartRequest.take(in: directory, now: now),
            "One request restarted the browser twice")

        try write(age: RestartRequest.lifetime + 1)
        try expect(try !RestartRequest.take(in: directory, now: now),
            "A stale request was honored")
        try expect(!files.fileExists(atPath: request.path), "A stale request was kept")
        try write(age: -3600)
        try expect(try !RestartRequest.take(in: directory, now: now),
            "A request dated in the future was honored")

        // Only a plain file is a request, and what a link points to is never touched.
        let target = directory.appendingPathComponent("unrelated")
        try Data("keep\n".utf8).write(to: target)
        try files.createSymbolicLink(at: request, withDestinationURL: target)
        try expect(try !RestartRequest.take(in: directory, now: now), "A link was honored")
        try expect(files.fileExists(atPath: target.path), "The target of a link was removed")
        print("Updater restart request checks passed.")
    }
}
