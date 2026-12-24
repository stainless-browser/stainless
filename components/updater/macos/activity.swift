import AppKit
import Foundation
import UniformTypeIdentifiers

struct ActivityEvent: Decodable, Sendable {
    let time: UInt64
    let source: String
    let action: String
    let result: String
    let detail: String
    let evidence: [Evidence]?

    struct Evidence: Decodable, Sendable {
        let name: String
        let kind: String
    }

    func text(_ dates: DateFormatter) -> String {
        let date = dates.string(from: Date(timeIntervalSince1970: TimeInterval(time)))
        let files = (evidence ?? []).map { "\n  \($0.kind): \($0.name)" }.joined()
        return "\(date)  \(source) \(action): \(result)\n\(detail)\(files)"
    }
}

struct RecordingSettings: Decodable, Equatable, Sendable {
    let level: String
    let keepDays: Int

    enum CodingKeys: String, CodingKey {
        case level
        case keepDays = "keep_days"
    }

    static let levels = [
        ("actions_and_errors", "Decisions, actions and errors"),
        ("timeline", "Everything except video"),
        ("full_session", "Everything, with video"),
    ]

    /// The usual choices, and the current one if it was set in another way.
    static func periods(including current: Int) -> [Int] {
        let usual = [30, 90, 365, 0]
        return usual.contains(current) ? usual : [current] + usual
    }

    static func title(forDays days: Int) -> String {
        days == 0 ? "Until the log is full" : "\(days) days"
    }
}

/// The requests that `stainless-update activity` reads.
enum ActivityRequest {
    static func show() -> String { encode(["operation": "show"]) }
    static func attach(_ file: URL) -> String { encode(["operation": "attach", "path": file.path]) }
    static func open(_ file: URL) -> String { encode(["operation": "open", "path": file.path]) }
    static func send(to endpoint: String) -> String {
        encode(["operation": "send", "endpoint": endpoint.trimmingCharacters(in: .whitespaces)])
    }
    static func recipient() -> String { encode(["operation": "recipient"]) }
    static func erase() -> String { encode(["operation": "erase", "confirmed": true]) }
    static func configure(_ settings: RecordingSettings) -> String {
        encode(["operation": "configure", "level": settings.level, "keep_days": settings.keepDays])
    }
    static func export(to file: URL, recipients: String, includeUninspected: Bool) -> String {
        let keys = recipients.split(whereSeparator: { $0.isWhitespace || $0 == "," }).map(String.init)
        return encode(["operation": "export", "path": file.path, "recipients": keys,
            "include_uninspected": includeUninspected])
    }

    private static func encode(_ request: [String: Any]) -> String {
        // Strings, numbers and lists of strings always have a JSON form.
        guard let data = try? JSONSerialization.data(withJSONObject: request, options: [.sortedKeys]) else {
            preconditionFailure("An activity request has no JSON form")
        }
        return String(decoding: data, as: UTF8.self)
    }
}

struct ActivityReply: Sendable {
    let failed: Bool
    let message: String
    let events: [ActivityEvent]
    let recording: RecordingSettings?
}

@MainActor
func textBox(size: NSSize) -> (NSScrollView, NSTextView) {
    let scroll = NSScrollView(frame: NSRect(origin: .zero, size: size))
    scroll.hasVerticalScroller = true
    scroll.borderType = .bezelBorder
    let text = NSTextView(frame: NSRect(origin: .zero, size: scroll.contentSize))
    text.isRichText = false
    text.autoresizingMask = .width
    text.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    scroll.documentView = text
    return (scroll, text)
}

/// The **Activity** submenu and its dialogs.
@MainActor
final class ActivityMenu: NSObject {
    typealias Perform = (String, @escaping @MainActor (ActivityReply) -> Void) -> Void

    let menu = NSMenu(title: "Activity")
    private let perform: Perform

    init(perform: @escaping Perform) {
        self.perform = perform
        super.init()
        let recording = NSMenuItem(title: "Recording updates and profile changes, not browsing",
            action: nil, keyEquivalent: "")
        recording.isEnabled = false
        menu.addItem(recording)
        menu.addItem(.separator())
        add("History and Settings...", #selector(showHistory))
        add("Attach File...", #selector(attach))
        menu.addItem(.separator())
        add("Export Bundle...", #selector(export))
        add("Open Bundle...", #selector(open))
        add("Copy My Recipient Key", #selector(copyRecipient))
        add("Send to OpenTelemetry...", #selector(send))
        menu.addItem(.separator())
        add("Erase History...", #selector(erase))
    }

    private func add(_ title: String, _ action: Selector) {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
        item.target = self
        menu.addItem(item)
    }

    @objc private func showHistory() {
        perform(ActivityRequest.show()) { reply in
            guard !reply.failed, let current = reply.recording else {
                return self.show("Cannot read the history", reply.message)
            }
            let alert = self.eventList("Activity history", reply)
            let level = self.popup("What to record", RecordingSettings.levels.map(\.1),
                selected: RecordingSettings.levels.firstIndex { $0.0 == current.level })
            let periods = RecordingSettings.periods(including: current.keepDays)
            let keep = self.popup("How long to keep events", periods.map(RecordingSettings.title),
                selected: periods.firstIndex(of: current.keepDays))
            let controls = NSStackView(views: [NSTextField(labelWithString: "Record:"), level,
                NSTextField(labelWithString: "Keep:"), keep])
            if let list = alert.accessoryView {
                alert.accessoryView = self.stack([list, controls])
            }
            alert.addButton(withTitle: "Save Settings")
            alert.addButton(withTitle: "Close")
            guard self.run(alert) == .alertFirstButtonReturn else { return }
            let chosen = RecordingSettings(
                level: RecordingSettings.levels[max(level.indexOfSelectedItem, 0)].0,
                keepDays: periods[max(keep.indexOfSelectedItem, 0)])
            guard chosen != current else { return }
            self.perform(ActivityRequest.configure(chosen)) { self.showFailure("Settings not saved", $0) }
        }
    }

    @objc private func attach() {
        let panel = NSOpenPanel()
        panel.message = "Attach a HAR file, a trace, a log or a screenshot. Secrets are removed from text files before they are stored."
        panel.prompt = "Attach"
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let file = panel.url else { return }
        perform(ActivityRequest.attach(file)) { reply in
            self.show(reply.failed ? "Not attached" : file.lastPathComponent, reply.message)
        }
    }

    @objc private func export() {
        let recipients = NSTextField(frame: NSRect(x: 0, y: 0, width: 420, height: 24))
        recipients.placeholderString = "stainless-recipient-..., or empty for no encryption"
        recipients.setAccessibilityLabel("Recipient keys")
        let pictures = NSButton(checkboxWithTitle:
            "Include pictures and other files that cannot be searched for secrets", target: nil, action: nil)
        let panel = NSSavePanel()
        panel.message = "The bundle holds the whole history and is signed by this Mac. With recipient keys, only their owners can open it."
        panel.prompt = "Export"
        panel.nameFieldStringValue = "Stainless activity.stainless-bundle"
        panel.accessoryView = stack([recipients, pictures])
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let file = panel.url else { return }
        let request = ActivityRequest.export(to: file, recipients: recipients.stringValue,
            includeUninspected: pictures.state == .on)
        perform(request) { self.show($0.failed ? "Not exported" : "Exported", $0.message) }
    }

    @objc private func open() {
        let panel = NSOpenPanel()
        panel.message = "Choose a Stainless bundle. Its content is checked and listed, never run."
        panel.prompt = "Check Bundle"
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let file = panel.url else { return }
        perform(ActivityRequest.open(file)) { reply in
            guard !reply.failed else {
                return self.show("Do not trust this file", reply.message)
            }
            let alert = self.eventList(file.lastPathComponent, reply)
            alert.addButton(withTitle: "Close")
            _ = self.run(alert)
        }
    }

    @objc private func copyRecipient() {
        perform(ActivityRequest.recipient()) { reply in
            guard !reply.failed else { return self.show("No recipient key", reply.message) }
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(reply.message, forType: .string)
            self.show("Recipient key copied",
                "Give it to people who export bundles for you. It only encrypts, so it is not a secret.")
        }
    }

    @objc private func send() {
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 420, height: 24))
        field.placeholderString = "https://collector.example.com/v1/logs"
        field.setAccessibilityLabel("OpenTelemetry logs address")
        let alert = NSAlert()
        alert.messageText = "Send the history to OpenTelemetry?"
        alert.informativeText = "Stainless sends the listed events once, without attached files, to the OTLP logs address you enter. Nothing is sent later on its own."
        alert.accessoryView = field
        alert.addButton(withTitle: "Send Once")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = field
        guard run(alert) == .alertFirstButtonReturn else { return }
        perform(ActivityRequest.send(to: field.stringValue)) {
            self.show($0.failed ? "Not sent" : "Sent", $0.message)
        }
    }

    @objc private func erase() {
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "Erase the activity history?"
        alert.informativeText = "This deletes every event and attached file on this Mac. It cannot be undone. Exported bundles stay."
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Erase").hasDestructiveAction = true
        guard run(alert) == .alertSecondButtonReturn else { return }
        perform(ActivityRequest.erase()) { self.showFailure("Not erased", $0) }
    }

    private func eventList(_ title: String, _ reply: ActivityReply) -> NSAlert {
        let dates = DateFormatter()
        dates.dateStyle = .medium
        dates.timeStyle = .short
        let (scroll, text) = textBox(size: NSSize(width: 560, height: 280))
        text.isEditable = false
        text.string = reply.events.reversed().map { $0.text(dates) }.joined(separator: "\n\n")
        text.setAccessibilityLabel("\(title), newest first")
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = reply.message
        alert.accessoryView = scroll
        return alert
    }

    private func popup(_ label: String, _ titles: [String], selected: Int?) -> NSPopUpButton {
        let popup = NSPopUpButton()
        popup.addItems(withTitles: titles)
        popup.selectItem(at: selected ?? 0)
        popup.setAccessibilityLabel(label)
        return popup
    }

    /// Alerts and panels place an accessory by its frame, so the stack gets a fixed one.
    private func stack(_ views: [NSView]) -> NSView {
        for view in views where view.frame.width > 0 {
            view.widthAnchor.constraint(equalToConstant: view.frame.width).isActive = true
            view.heightAnchor.constraint(equalToConstant: view.frame.height).isActive = true
        }
        let stack = NSStackView(views: views)
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.edgeInsets = NSEdgeInsets(top: 8, left: 8, bottom: 8, right: 8)
        stack.frame = NSRect(origin: .zero, size: stack.fittingSize)
        return stack
    }

    private func showFailure(_ title: String, _ reply: ActivityReply) {
        if reply.failed { show(title, reply.message) }
    }

    private func show(_ title: String, _ message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        _ = run(alert)
    }

    private func run(_ alert: NSAlert) -> NSApplication.ModalResponse {
        NSApp.activate(ignoringOtherApps: true)
        return alert.runModal()
    }
}
