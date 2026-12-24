import Foundation

private func expect(_ condition: Bool, _ message: String) throws {
    if !condition {
        throw NSError(domain: "StainlessActivityTests", code: 1,
            userInfo: [NSLocalizedDescriptionKey: message])
    }
}

@main
struct ActivityTests {
    static func main() throws {
        let file = URL(fileURLWithPath: "/tmp/a \"b\".har")
        let export = ActivityRequest.export(to: file, recipients: " one,\n two ", includeUninspected: false)
        let request = try JSONSerialization.jsonObject(with: Data(export.utf8)) as? [String: Any]
        try expect(request?["path"] as? String == file.path, "The path was not kept: \(export)")
        try expect(request?["recipients"] as? [String] == ["one", "two"], "Recipients were not split")
        try expect(request?["include_uninspected"] as? Bool == false, "Pictures are included unasked")
        try expect(ActivityRequest.show() == #"{"operation":"show"}"#, "Unexpected request")

        try expect(RecordingSettings.periods(including: 90) == [30, 90, 365, 0], "Unexpected periods")
        try expect(RecordingSettings.periods(including: 7).first == 7, "The current period is not offered")

        let reply = Data(#"{"time":0,"source":"user","action":"attach","result":"attached","detail":"Done.","evidence":[{"name":"a.har","kind":"har"}]}"#.utf8)
        let event = try JSONDecoder().decode(ActivityEvent.self, from: reply)
        try expect(event.text(DateFormatter()).hasSuffix("user attach: attached\nDone.\n  har: a.har"),
            "Unexpected event text")
        print("Updater activity checks passed.")
    }
}
