import Foundation
import ServiceManagement
#if canImport(UserNotifications)
import UserNotifications
#endif

/// Owns the two daemon lifecycles the UI may cause, and nothing else:
/// - SMAppService LaunchAgent registration (bundled app only, explicit user
///   action in Settings; never silent, never at launch).
/// - Session daemon child (bundled daemon binary spawned for this UI
///   session only, terminated when the UI quits).
/// The daemon itself owns scanning/scheduling/settings; this type never
/// talks to SQLite or osquery.
@MainActor
public final class ServiceManager: ObservableObject {
    public static let daemonPlistName = "co.boringinfra.outpost.daemon.plist"
    public static let daemonBinaryName = "outpost-daemon"

    @Published public private(set) var backgroundStatusText: String = "Not checked"
    @Published public private(set) var sessionDaemonRunning = false
    @Published public private(set) var lastError: String?

    private var sessionProcess: Process?

    public init() {
        refreshBackgroundStatus()
    }

    public var isBundledApp: Bool {
        Bundle.main.bundlePath.hasSuffix(".app")
    }

    public var bundledDaemonURL: URL? {
        let url = Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS")
            .appendingPathComponent(Self.daemonBinaryName)
        return FileManager.default.isExecutableFile(atPath: url.path) ? url : nil
    }

    public var canStartSessionDaemon: Bool { bundledDaemonURL != nil && !sessionDaemonRunning }

    public func refreshBackgroundStatus() {
        guard isBundledApp else {
            backgroundStatusText = "Unavailable outside the bundled app"
            return
        }
        let service = SMAppService.agent(plistName: Self.daemonPlistName)
        switch service.status {
        case .enabled: backgroundStatusText = "Background service enabled"
        case .notRegistered: backgroundStatusText = "Background service not registered"
        case .notFound: backgroundStatusText = "Background service plist not found"
        case .requiresApproval: backgroundStatusText = "Waiting for approval in System Settings"
        @unknown default: backgroundStatusText = "Background service status unknown"
        }
    }

    /// Registers the LaunchAgent. Returns true only if SMAppService accepted.
    public func registerBackground() -> Bool {
        guard isBundledApp else {
            lastError = "Background registration is only available in the bundled Outpost app."
            return false
        }
        do {
            try SMAppService.agent(plistName: Self.daemonPlistName).register()
            lastError = nil
            refreshBackgroundStatus()
            return true
        } catch {
            lastError = "Registration failed: \(error.localizedDescription)"
            refreshBackgroundStatus()
            return false
        }
    }

    public func unregisterBackground() -> Bool {
        guard isBundledApp else {
            lastError = "Background unregistration is only available in the bundled Outpost app."
            return false
        }
        do {
            try SMAppService.agent(plistName: Self.daemonPlistName).unregister()
            lastError = nil
            refreshBackgroundStatus()
            return true
        } catch {
            lastError = "Unregistration failed: \(error.localizedDescription)"
            refreshBackgroundStatus()
            return false
        }
    }

    /// Spawns the bundled daemon as a session-owned child. The daemon
    /// enforces its own single-instance lock, so a second spawn is refused
    /// by the daemon rather than duplicating collection.
    public func startSessionDaemon() -> Bool {
        guard let url = bundledDaemonURL else {
            lastError = "No bundled daemon found in this app."
            return false
        }
        guard sessionProcess?.isRunning != true else { return true }
        let process = Process()
        process.executableURL = url
        var environment = ProcessInfo.processInfo.environment
        environment["OUTPOST_SESSION_CHILD"] = "1"
        process.environment = environment
        process.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                self?.sessionDaemonRunning = false
                self?.sessionProcess = nil
            }
        }
        do {
            try process.run()
            sessionProcess = process
            sessionDaemonRunning = true
            lastError = nil
            return true
        } catch {
            lastError = "Could not start session daemon: \(error.localizedDescription)"
            return false
        }
    }

    public func stopSessionDaemon() {
        sessionProcess?.terminate()
        sessionProcess = nil
        sessionDaemonRunning = false
    }

    // MARK: notifications authorization (requested only on explicit enable)

    public func notificationAuthorizationStatus() async -> Bool {
        #if canImport(UserNotifications)
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        return settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional
        #else
        return false
        #endif
    }

    public func requestNotificationAuthorization() async -> Bool {
        #if canImport(UserNotifications)
        do {
            return try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert])
        } catch {
            lastError = "Notification permission could not be requested."
            return false
        }
        #else
        return false
        #endif
    }

    /// Posts a privacy-safe local notification for a newly observed
    /// critical/high finding. Generic body only: no paths, titles, or
    /// evidence. Dedup is by finding identifier at the caller.
    public func postFindingNotification(findingId: String, severityText: String) {
        #if canImport(UserNotifications)
        let content = UNMutableNotificationContent()
        content.title = "Outpost"
        content.body = "A \(severityText)-severity finding needs review."
        content.userInfo = ["outpost_finding_id": findingId]
        content.sound = nil
        let request = UNNotificationRequest(identifier: "outpost-finding-\(findingId)", content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
        #endif
    }
}
