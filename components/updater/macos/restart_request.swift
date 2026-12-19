import Foundation

/// The browser's **Restart to Update** button asks for a restart by writing this file in
/// the updater state directory. Each request is used at most once, and an old one is
/// dropped so that it can never restart a later session.
enum RestartRequest {
    static let fileName = "restart-request"
    /// The browser offers the restart again after two minutes, so a request ends before that.
    static let lifetime: TimeInterval = 90

    /// Removes a pending request and reports whether it should still be honored.
    static func take(in directory: URL, now: Date = Date()) throws -> Bool {
        let file = directory.appendingPathComponent(fileName)
        let attributes: [FileAttributeKey: Any]
        do {
            attributes = try FileManager.default.attributesOfItem(atPath: file.path)
        } catch CocoaError.fileReadNoSuchFile {
            return false
        }
        try FileManager.default.removeItem(at: file)
        guard attributes[.type] as? FileAttributeType == .typeRegular,
              let written = attributes[.modificationDate] as? Date else { return false }
        let age = now.timeIntervalSince(written)
        return age >= -5 && age <= lifetime
    }
}
