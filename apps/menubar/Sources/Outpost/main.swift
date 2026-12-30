import SwiftUI
import AppKit
import OutpostKit
#if canImport(UserNotifications)
import UserNotifications
#endif

extension Notification.Name {
    static let outpostOpenFinding = Notification.Name("outpost.openFinding")
    static let outpostReopen = Notification.Name("outpost.reopen")
    static let outpostWillTerminate = Notification.Name("outpost.willTerminate")
}

/// App-lifecycle glue: session-daemon teardown on UI quit, reopen recovery
/// (icon hidden by notch/overflow → relaunch from Applications/Spotlight
/// surfaces Settings instead of a duplicate status item), and notification
/// taps routed to the finding window. Closing windows never stops the
/// daemon; only quitting the UI stops a session-owned child. The delegate
/// only posts notifications; MenuBarRoot (which owns the store/services)
/// acts on them, so no shared mutable global is needed.
final class AppCoordinator: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        #if canImport(UserNotifications)
        UNUserNotificationCenter.current().delegate = self
        #endif
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        NotificationCenter.default.post(name: .outpostReopen, object: nil)
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        NotificationCenter.default.post(name: .outpostWillTerminate, object: nil)
    }
}

#if canImport(UserNotifications)
extension AppCoordinator: UNUserNotificationCenterDelegate {
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let id = response.notification.request.content.userInfo["outpost_finding_id"] as? String
        if let id {
            NotificationCenter.default.post(name: .outpostOpenFinding, object: id)
        }
        completionHandler()
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([])
    }
}
#endif

private struct SelectedActivity {
    let event: Activity
    let generation: UInt64?
}

private struct MenuBarRoot: View {
    @Binding var selectedActivity: SelectedActivity?
    @ObservedObject var store: OutpostStore
    @ObservedObject var services: ServiceManager
    var fixtureVisible: Bool
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        PopoverView(
            store: store,
            fixtureVisible: fixtureVisible,
            onOpenFinding: { _ in },
            onOpenExplorer: { openWindow(id: "outpost.explorer") },
            onOpenSettings: {
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: "outpost.settings")
            },
            onQuitUI: { NSApp.terminate(nil) },
            onOpenActivity: { event in
                selectedActivity = SelectedActivity(event: event, generation: store.snapshot.generation)
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: "outpost.activity")
            },
            onVisibilityChange: { store.startPolling(visible: $0) }
        )
        .onReceive(NotificationCenter.default.publisher(for: .outpostWillTerminate)) { _ in
            services.stopSessionDaemon()
            store.stopPolling()
        }
        .onReceive(NotificationCenter.default.publisher(for: .outpostOpenFinding)) { note in
            if let id = note.object as? String { openFinding(id) }
        }
        .onReceive(NotificationCenter.default.publisher(for: .outpostReopen)) { _ in
            NSApp.activate(ignoringOtherApps: true)
            openWindow(id: "outpost.settings")
            Task { await store.refreshVisible() }
        }
        .onChange(of: store.newHighFindingIds) { _, newIds in
            guard store.snapshot.settings?.notifications == true else { return }
            for id in store.consumeNewHighFindingIds() {
                let severity = store.topFindings.first(where: { $0.id == id })?.severityValue.displayName.lowercased() ?? "high"
                services.postFindingNotification(findingId: id, severityText: severity)
                _ = newIds
            }
        }
    }

    private func openFinding(_ id: String) {
        Task { await store.loadDetail(findingId: id) }
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "outpost.finding")
    }
}

struct ExplorerRoot: View {
    @ObservedObject var store: OutpostStore
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        ExplorerView(store: store, onOpenFinding: { id in
            Task { await store.loadDetail(findingId: id) }
            openWindow(id: "outpost.finding")
        })
    }
}

@main
struct OutpostApp: App {
    @NSApplicationDelegateAdaptor(AppCoordinator.self) private var coordinator
    @StateObject private var store: OutpostStore
    @StateObject private var services: ServiceManager
    @State private var menuVisible = true
    @State private var selectedActivity: SelectedActivity?

    init() {
        let model = OutpostStore(api: FixtureMode.makeAPI())
        model.startPolling(visible: false)
        _store = StateObject(wrappedValue: model)
        _services = StateObject(wrappedValue: ServiceManager())
    }

    var body: some Scene {
        MenuBarExtra(isInserted: $menuVisible) {
            MenuBarRoot(
                selectedActivity: $selectedActivity,
                store: store,
                services: services,
                fixtureVisible: FixtureMode.isEnabled()
            )
        } label: {
            let descriptor = store.descriptor
            HStack(spacing: 2) {
                if let image = OutpostAssets.nsImage(named: OutpostAssets.statusTemplate, template: true) {
                    Image(nsImage: image)
                        .renderingMode(.template)
                } else {
                    Image(systemName: descriptor.symbolName)
                }
                if let badge = descriptor.badgeText {
                    Text(badge).font(.system(size: 11, weight: .semibold))
                } else if descriptor.kind != .clear && descriptor.kind != .mediumOrLow {
                    Image(systemName: descriptor.symbolName)
                        .font(.system(size: 9, weight: .semibold))
                }
            }
            .accessibilityIdentifier("status.item")
            .accessibilityLabel(descriptor.accessibleLabel)
        }
        .menuBarExtraStyle(.window)

        Window("Finding", id: "outpost.finding") {
            VStack { FindingDetailView(store: store) }
                .onDisappear { store.clearDetail() }
        }
        .windowResizability(.contentMinSize)

        Window("Activity", id: "outpost.activity") {
            VStack {
                if let selectedActivity {
                    ActivityDetailView(store: store, event: selectedActivity.event, generation: selectedActivity.generation)
                        .id(selectedActivity.event.id)
                } else {
                    Text("Select an event in Activity to review its details.").padding()
                }
            }
            .onDisappear { selectedActivity = nil }
        }
        .windowResizability(.contentMinSize)

        Window("Explorer", id: "outpost.explorer") {
            ExplorerRoot(store: store)
        }
        .windowResizability(.contentMinSize)

        Window("Settings", id: "outpost.settings") {
            SettingsView(store: store, services: services)
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("About Outpost") {
                    // Suppress AppKit's default short-version (build) line.
                    NSApp.orderFrontStandardAboutPanel(options: [
                        .applicationName: OutpostVersion.title,
                        .applicationVersion: "",
                        .version: ""
                    ])
                }
            }
        }
    }
}
