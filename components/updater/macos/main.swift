import AppKit
import Foundation
import UniformTypeIdentifiers

private struct Reply: Decodable, Sendable {
    let state: String
    let message: String
    let version: String?
    let mirrors: [String]?
    let events: [Event]?

    struct Event: Decodable, Sendable {
        let time: UInt64
        let source: String
        let action: String
        let result: String
        let detail: String
    }
}

private struct Runner: Sendable {
    let executable: URL
    let app: URL

    func run(_ operation: String, observedStart: Bool = false, input: String? = nil) throws -> Reply {
        let process = Process()
        process.executableURL = executable
        process.arguments = [operation, "--app", app.path]
        if observedStart { process.arguments?.append("--observed-start") }
        let output = Pipe()
        let errors = Pipe()
        process.standardOutput = output
        process.standardError = errors
        let incoming = Pipe()
        process.standardInput = incoming
        try process.run()
        if let input { try incoming.fileHandleForWriting.write(contentsOf: Data(input.utf8)) }
        try incoming.fileHandleForWriting.close()
        let bytes = output.fileHandleForReading.readDataToEndOfFile()
        let diagnostics = errors.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let reply: Reply
        do {
            reply = try JSONDecoder().decode(Reply.self, from: bytes)
        } catch {
            throw NSError(domain: "StainlessUpdater", code: Int(process.terminationStatus),
                userInfo: [NSLocalizedDescriptionKey: "Updater returned invalid output. Check its installation and available disk space."])
        }
        if process.terminationStatus != 0 && reply.state != "error" {
            throw NSError(domain: "StainlessUpdater", code: Int(process.terminationStatus),
                userInfo: [NSLocalizedDescriptionKey: "Updater exited unexpectedly."])
        }
        if !diagnostics.isEmpty {
            FileHandle.standardError.write(diagnostics)
        }
        return reply
    }
}

@MainActor
private final class UpdaterDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private let headingItem = UpdaterBranding.heading(logo: nil)
    private var statusLogo: NSImage?
    private let statusLine = NSMenuItem(title: "Starting updates...", action: nil, keyEquivalent: "")
    private let checkItem = NSMenuItem(title: "Check for Updates", action: #selector(checkManually), keyEquivalent: "")
    private let authorizationItem = NSMenuItem(title: "Add Optional GitHub Token...", action: #selector(authorize), keyEquivalent: "")
    private let restartItem = NSMenuItem(title: "Restart to Update", action: #selector(restart), keyEquivalent: "")
    private let forgetItem = NSMenuItem(title: "Remove GitHub Token", action: #selector(forget), keyEquivalent: "")
    private let historyItem = NSMenuItem(title: "Activity History...", action: #selector(showHistory), keyEquivalent: "")
    private let importItem = NSMenuItem(title: "Update From File...", action: #selector(importUpdate), keyEquivalent: "")
    private let mirrorsItem = NSMenuItem(title: "Update Mirrors...", action: #selector(editMirrors), keyEquivalent: "")
    private let profilesItem = NSMenuItem(title: "Managed Profiles...", action: #selector(showProfiles), keyEquivalent: "")
    private var runner: Runner?
    private var browserApp: URL?
    private var profileChooser: ManagedProfilesWindow?
    private var busy = false
    private var staged = false
    private var stagedVersion: String?
    private var installationFailure: String?
    private var relaunchOnRecovery = false
    private var recovery = RecoverySchedule()
    private var launch = LaunchObservation()
    private var restartRequested = false
    private var sawBrowser = false
    private var lastCheck = Date.distantPast
    private var restartDeadline: Date?
    private var launchObserver: NSObjectProtocol?
    private var tokenLinkErrorLabel: NSTextField?

    private var browsers: [NSRunningApplication] {
        NSRunningApplication.runningApplications(withBundleIdentifier: "dev.stainless.browser")
            .filter { !$0.isTerminated }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let otherHelpers = NSRunningApplication.runningApplications(
            withBundleIdentifier: "dev.stainless.browser.updater"
        ).filter { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier && !$0.isTerminated }
        if !otherHelpers.isEmpty {
            NSApp.terminate(nil)
            return
        }
        NSApp.setActivationPolicy(.accessory)
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        showBranding("Starting Stainless preview updates...")
        let menu = NSMenu(title: "Stainless Updates")
        // Otherwise AppKit enables every item with a target, staged update or not.
        menu.autoenablesItems = false
        menu.addItem(headingItem)
        menu.addItem(.separator())
        profilesItem.target = self
        menu.addItem(profilesItem)
        menu.addItem(.separator())
        statusLine.isEnabled = false
        menu.addItem(statusLine)
        menu.addItem(.separator())
        for item in [checkItem, importItem, authorizationItem, restartItem, forgetItem, mirrorsItem, historyItem] {
            item.target = self
            menu.addItem(item)
        }
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit Stainless Updates", action: #selector(quitUpdater), keyEquivalent: "")
        quit.target = self
        menu.addItem(quit)
        statusItem.menu = menu
        updateControls()
        do {
            headingItem.image = try UpdaterBranding.logo(in: .main)
            statusLogo = try UpdaterBranding.statusLogo(in: .main)
            showBranding("Stainless preview updates")
            browserApp = try ManagedProfilesRuntime.browserApp(
                helperBundle: Bundle.main.bundleURL, arguments: CommandLine.arguments)
            runner = try prepareRunner()
            updateControls()
        } catch {
            report(error.localizedDescription)
            updateControls()
            return
        }
        sawBrowser = !browsers.isEmpty
        launchObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didLaunchApplicationNotification, object: nil, queue: .main
        ) { [weak self] notification in
            let isBrowser = (notification.userInfo?[NSWorkspace.applicationUserInfoKey]
                as? NSRunningApplication)?.bundleIdentifier == "dev.stainless.browser"
            if isBrowser {
                Task { @MainActor in
                    guard let self else { return }
                    self.sawBrowser = true
                    if self.recovery.isUnresolved { self.launch.recordLaunch() }
                }
            }
        }
        perform("status") { reply in
            self.staged = reply.state == "staged"
            let running = !self.browsers.isEmpty
            if self.recovery.isUnresolved { self.launch.record(browserRunning: running) }
            self.perform("reconcile", observedStart: self.launch.ended(browserRunning: running)) { recovery in
                if !["awaiting_launch", "awaiting_health", "recovering", "rolled_back", "error"].contains(recovery.state) {
                    self.checkAutomatically()
                }
            }
        }
        Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.tick() }
        }
    }

    private var stateDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Stainless Updater", isDirectory: true)
    }

    private func prepareRunner() throws -> Runner {
        guard let app = browserApp else {
            throw NSError(domain: "StainlessUpdater", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Browser did not provide its installed app path."])
        }
        guard let bundle = Bundle(url: app),
              let build = bundle.object(forInfoDictionaryKey: "StainlessBuild") as? NSNumber else {
            throw NSError(domain: "StainlessUpdater", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Installed browser has no build identity."])
        }
        let state = stateDirectory.appendingPathComponent("runners", isDirectory: true)
        try FileManager.default.createDirectory(at: state, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        let source = Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/stainless-update")
        let destination = state.appendingPathComponent("stainless-update-\(build.uint64Value)")
        if !FileManager.default.fileExists(atPath: destination.path) {
            let temporary = state.appendingPathComponent("incoming-\(UUID().uuidString)")
            try FileManager.default.copyItem(at: source, to: temporary)
            try FileManager.default.moveItem(at: temporary, to: destination)
        } else if try Data(contentsOf: destination) != Data(contentsOf: source) {
            throw NSError(domain: "StainlessUpdater", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Cached updater differs from this build. Remove that build's runner cache before retrying."])
        }
        return Runner(executable: destination, app: app)
    }

    private func perform(
        _ operation: String, observedStart: Bool = false, input: String? = nil,
        completion: (@MainActor (Reply) -> Void)? = nil
    ) {
        guard !busy && profileChooser?.holdsRecoveryBoundary != true, let runner else { return }
        busy = true
        updateControls()
        Task {
            do {
                let reply = try await Task.detached(priority: .utility) {
                    try runner.run(operation, observedStart: observedStart, input: input)
                }.value
                busy = false
                if operation == "reconcile" && reply.state == "error" { recovery.fail(at: Date()) }
                // Reading a list says nothing about the state of updates.
                if !["mirrors", "history"].contains(operation) || reply.state == "error" { apply(reply) }
                completion?(reply)
            } catch {
                busy = false
                if operation == "reconcile" { recovery.fail(at: Date()) }
                report(error.localizedDescription)
            }
            updateControls()
        }
    }

    private func apply(_ reply: Reply) {
        showBranding(reply.message, isError: reply.state == "error")
        statusLine.title = reply.version.map { "\(reply.state): \($0)" } ?? reply.state
        statusLine.toolTip = reply.message
        switch reply.state {
        case "staged":
            if stagedVersion != reply.version { installationFailure = nil }
            staged = true
            stagedVersion = reply.version
        case "awaiting_launch", "awaiting_health", "recovering":
            staged = false
            recovery.begin()
        case "idle":
            recovery.finish()
            launch.reset()
        case "healthy", "rolled_back":
            recovery.finish()
            launch.reset()
            if reply.state == "rolled_back" {
                staged = false
                installationFailure = installationFailure ?? reply.message
            } else if let version = reply.version, version == stagedVersion {
                installationFailure = nil
                stagedVersion = nil
                relaunchOnRecovery = false
            }
        case "error":
            report(reply.message)
        default:
            break
        }
        if let installationFailure, reply.state != "error" {
            report(installationFailure)
        }
        updateControls()
    }

    private func report(_ message: String) {
        statusLine.title = "Update error (hover for details)"
        statusLine.toolTip = message
        showBranding(message, isError: true)
        NSLog("Stainless updates: %@", message)
    }

    private func showBranding(_ message: String, isError: Bool = false) {
        if let button = statusItem.button {
            UpdaterBranding.show(on: button, logo: statusLogo, message: message, isError: isError)
        }
    }

    private func updateControls() {
        profilesItem.isEnabled = browserApp != nil
        let profileRecovery = profileChooser?.holdsRecoveryBoundary == true
        profilesItem.title = profileChooser?.actionNeeded == nil
            ? "Managed Profiles..." : "Managed Profiles (action needed)..."
        profilesItem.toolTip = profileChooser?.actionNeeded
        profileChooser?.mutationBlockReason = recovery.isPending
            ? "Finish or recover the pending preview update before creating or opening managed profiles. Existing metadata can still be refreshed."
            : (restartRequested ? "A browser restart/update is pending. Wait for it to finish." : nil)
        profileChooser?.recoveryBlockReason = profileChooser?.mutationBlockReason
            ?? (busy ? "Wait for the current update operation before entering profile recovery." : nil)
        profileChooser?.runningBrowserCount = browsers.count
        checkItem.isEnabled = !busy && runner != nil && !recovery.isPending && !profileRecovery
        importItem.isEnabled = checkItem.isEnabled
        authorizationItem.isEnabled = !busy && runner != nil && !profileRecovery
        restartItem.isEnabled = !busy && staged && !restartRequested && !profileRecovery
        forgetItem.isEnabled = !busy && runner != nil && !profileRecovery
        mirrorsItem.isEnabled = !busy && runner != nil && !profileRecovery
        historyItem.isEnabled = !busy && runner != nil && !profileRecovery
    }

    private func checkAutomatically() {
        guard !busy && !recovery.isPending && profileChooser?.holdsRecoveryBoundary != true else { return }
        lastCheck = Date()
        statusLine.title = "Checking/downloading preview..."
        perform("check")
    }

    @objc private func checkManually() { checkAutomatically() }

    @objc private func showProfiles() {
        guard let browserApp else { return }
        if profileChooser == nil {
            profileChooser = ManagedProfilesWindow(app: browserApp)
            profileChooser?.statusChanged = { [weak self] in self?.updateControls() }
            profileChooser?.requestBrowserQuit = { [weak self] in
                self?.requestNormalBrowserQuit() ?? false
            }
        }
        updateControls()
        profileChooser?.present()
    }

    @objc private func authorize() {
        guard let repository = Bundle.main.object(
            forInfoDictionaryKey: "StainlessUpdateRepository"
        ) as? String else {
            report("The updater bundle is missing its repository configuration.")
            return
        }
        let alert = NSAlert()
        alert.messageText = "Optional GitHub token"
        alert.informativeText = "Public preview updates work without a token or account. A fine-grained token with read-only Contents access to \(repository) only raises GitHub's anonymous rate limit or reaches a private fork. It stays in your macOS Keychain."
        let accessory = NSView(frame: NSRect(x: 0, y: 0, width: 360, height: 140))
        let generate = NSButton(title: "Generate token on GitHub...", target: self,
            action: #selector(generateTokenOnGitHub))
        generate.bezelStyle = .rounded
        generate.frame = NSRect(x: 0, y: 112, width: 360, height: 28)
        let instructions = NSTextField(wrappingLabelWithString:
            "GitHub pre-fills the owner, read-only permission and 30-day expiry. Choose Only select repositories > \(repository) before generating.")
        instructions.font = .systemFont(ofSize: 11)
        instructions.textColor = .secondaryLabelColor
        instructions.frame = NSRect(x: 0, y: 64, width: 360, height: 40)
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 32, width: 360, height: 24))
        field.placeholderString = "Read-only GitHub token"
        field.setAccessibilityLabel("Read-only GitHub update token")
        let linkError = NSTextField(wrappingLabelWithString: "")
        linkError.font = .systemFont(ofSize: 11)
        linkError.textColor = .systemRed
        linkError.frame = NSRect(x: 0, y: 0, width: 360, height: 24)
        let views: [NSView] = [generate, instructions, field, linkError]
        for view in views {
            accessory.addSubview(view)
        }
        tokenLinkErrorLabel = linkError
        defer { tokenLinkErrorLabel = nil }
        alert.accessoryView = accessory
        alert.addButton(withTitle: "Save in Keychain")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = field
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let value = field.stringValue
        field.stringValue = ""
        perform("authorize", input: value) { reply in
            if reply.state == "authorized" { self.checkAutomatically() }
        }
    }

    @objc private func generateTokenOnGitHub() {
        do {
            guard let repository = Bundle.main.object(
                forInfoDictionaryKey: "StainlessUpdateRepository"
            ) as? String else {
                throw GitHubTokenTemplateError.invalidRepository
            }
            let url = try GitHubTokenTemplate.makeURL(for: repository)
            guard NSWorkspace.shared.open(url) else {
                throw NSError(domain: "StainlessUpdater", code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Could not open GitHub. Check your default browser."])
            }
            tokenLinkErrorLabel?.stringValue = ""
        } catch {
            tokenLinkErrorLabel?.stringValue = error.localizedDescription
            report(error.localizedDescription)
        }
    }

    @objc private func forget() { perform("forget") }

    @objc private func importUpdate() {
        let panel = NSOpenPanel()
        panel.message = "Choose stainless-preview.signed.json. The update's ZIP file must be in the same folder."
        panel.prompt = "Check Update"
        panel.allowedContentTypes = [.json]
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let file = panel.url else { return }
        statusLine.title = "Checking the update file..."
        perform("import", input: file.path) { reply in
            DispatchQueue.main.async {
                let alert = NSAlert()
                alert.messageText = switch reply.state {
                case "staged": "Update ready"
                case "error": "This update was not accepted"
                default: "Nothing to update"
                }
                alert.informativeText = reply.message
                NSApp.activate(ignoringOtherApps: true)
                alert.runModal()
            }
        }
    }

    @objc private func showHistory() {
        perform("history") { reply in
            guard let events = reply.events else { return }
            DispatchQueue.main.async { self.presentHistory(events, summary: reply.message) }
        }
    }

    private func presentHistory(_ events: [Reply.Event], summary: String) {
        let alert = NSAlert()
        alert.messageText = "Activity history"
        alert.informativeText = summary
        let dates = DateFormatter()
        dates.dateStyle = .medium
        dates.timeStyle = .short
        let lines = events.reversed().map { event in
            let date = dates.string(from: Date(timeIntervalSince1970: TimeInterval(event.time)))
            return "\(date)  \(event.source) \(event.action): \(event.result)\n\(event.detail)"
        }
        let (scroll, text) = textBox(size: NSSize(width: 520, height: 280))
        text.isEditable = false
        text.string = lines.joined(separator: "\n\n")
        text.setAccessibilityLabel("Activity history, newest first")
        alert.accessoryView = scroll
        alert.addButton(withTitle: "Close")
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }

    private func textBox(size: NSSize) -> (NSScrollView, NSTextView) {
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

    @objc private func editMirrors() {
        perform("mirrors") { reply in
            guard let mirrors = reply.mirrors else { return }
            // Let the finished operation re-enable the controls before the dialog blocks.
            DispatchQueue.main.async { self.showMirrorEditor(mirrors, problem: reply.message) }
        }
    }

    private func showMirrorEditor(_ mirrors: [String], problem: String) {
        let alert = NSAlert()
        alert.messageText = "Update mirrors"
        alert.informativeText = (problem.isEmpty ? "" : problem + "\n\n")
            + "Stainless updates from GitHub. If GitHub fails, it tries these HTTPS addresses in order, one per line. Every update must carry a valid Stainless signature, but a mirror can hide new versions, so add only mirrors you trust. Leave empty to use GitHub only."
        let (scroll, text) = textBox(size: NSSize(width: 360, height: 96))
        text.isAutomaticQuoteSubstitutionEnabled = false
        text.isAutomaticDashSubstitutionEnabled = false
        text.isAutomaticTextReplacementEnabled = false
        text.isAutomaticSpellingCorrectionEnabled = false
        text.string = mirrors.joined(separator: "\n")
        text.setAccessibilityLabel("Update mirror addresses, one per line")
        alert.accessoryView = scroll
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = text
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        perform("set-mirrors", input: text.string) { reply in
            if reply.state == "mirrors_saved" { self.checkAutomatically() }
        }
    }

    @objc private func restart() {
        guard staged && !busy && profileChooser?.holdsRecoveryBoundary != true else { return }
        installationFailure = nil
        relaunchOnRecovery = true
        restartRequested = true
        restartDeadline = Date().addingTimeInterval(60)
        if !requestNormalBrowserQuit() {
            report("Stainless could not quit. Finish or cancel pending work, then restart to update.")
            restartRequested = false
            relaunchOnRecovery = false
        }
        updateControls()
    }

    /// Runs **Restart to Update** for the button in the browser's update bar.
    private func restartIfBrowserAsked() {
        do {
            guard try RestartRequest.take(in: stateDirectory), !restartRequested else { return }
            guard staged else {
                NSLog("Stainless updates: the browser asked to restart, but no update is staged")
                return
            }
            restart()
        } catch {
            report("Cannot read the browser's restart request: \(error.localizedDescription)")
        }
    }

    private func requestNormalBrowserQuit() -> Bool {
        var accepted = true
        for browser in browsers {
            if !browser.terminate() { accepted = false }
        }
        return accepted
    }

    private func tick() {
        let running = browsers
        profileChooser?.runningBrowserCount = running.count
        guard !busy && profileChooser?.holdsRecoveryBoundary != true else { return }
        if !running.isEmpty { sawBrowser = true }
        restartIfBrowserAsked()
        if restartRequested, let deadline = restartDeadline, Date() > deadline, !running.isEmpty {
            restartRequested = false
            relaunchOnRecovery = false
            report("Restart canceled: Stainless is still running. Resolve any download or unsaved-work prompt, then retry.")
            updateControls()
        }
        if recovery.isDue(at: Date()) {
            launch.record(browserRunning: !running.isEmpty)
            perform("reconcile", observedStart: launch.ended(browserRunning: !running.isEmpty)) { reply in
                if reply.state == "error" {
                    self.relaunchOnRecovery = false
                    return
                }
                if reply.state == "rolled_back" && self.relaunchOnRecovery {
                    self.relaunchOnRecovery = false
                    self.launchBrowser()
                }
                if self.installationFailure != nil
                    && ["idle", "healthy", "rolled_back"].contains(reply.state) {
                    self.perform("status")
                }
            }
        } else if staged && running.isEmpty && sawBrowser && installationFailure == nil
                    && (restartRequested || !recovery.isUnresolved)
                    && profileChooser?.hasWork != true {
            perform("install") { reply in
                let requestedRestart = self.restartRequested
                guard reply.state == "awaiting_launch" else {
                    self.installationFailure = reply.message
                    self.recovery.begin()
                    self.restartRequested = false
                    if requestedRestart { self.launchBrowser() }
                    return
                }
                self.launch.reset()
                if requestedRestart { self.launchBrowser() }
                self.restartRequested = false
            }
        } else if running.isEmpty && sawBrowser && !staged && installationFailure == nil
                    && !recovery.isUnresolved
                    && profileChooser?.keepsHelperAlive != true {
            NSApp.terminate(nil)
        } else if Date().timeIntervalSince(lastCheck) >= 4 * 60 * 60 {
            checkAutomatically()
        }
    }

    private func launchBrowser() {
        guard let runner else { return }
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.arguments = ["--restore-last-session"]
        NSWorkspace.shared.openApplication(at: runner.app, configuration: configuration) { application, error in
            let launched = application != nil
            let message = error?.localizedDescription
            Task { @MainActor in
                if launched && self.recovery.isUnresolved { self.launch.recordLaunch() }
                if let message { self.report("Browser restart failed: \(message)") }
            }
        }
    }

    @objc private func quitUpdater() {
        guard !busy && profileChooser?.hasWork != true else {
            report("An update/profile operation or managed browser is still running. Close managed browsers and wait for operations before quitting the helper.")
            return
        }
        NSApp.terminate(nil)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if busy || profileChooser?.hasWork == true {
            report("Close managed browsers and wait for update/profile operations before quitting the helper.")
            return .terminateCancel
        }
        return .terminateNow
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let launchObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(launchObserver)
        }
    }
}

let application = NSApplication.shared
private let delegate = UpdaterDelegate()
application.delegate = delegate
application.run()
