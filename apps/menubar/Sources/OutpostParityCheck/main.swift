import Foundation
import SwiftUI
import AppKit
import OutpostKit

/// Headless verification harness (not shipped in the app bundle):
/// - `OutpostParityCheck` — calls the live daemon over IPC and prints a
///   JSON summary (generation, counts, finding IDs). The shell parity script
///   compares it against `outpost status/findings --json` (same generation).
/// - `OutpostParityCheck symbols` — verifies every SF Symbol used by the
///   status descriptor and rows resolves on this OS.
/// - `OutpostParityCheck snapshot <dir>` — renders fixture popover/detail
///   PNGs (light + dark, 360/400/420pt) via ImageRenderer. Synthetic data
///   only; hosted renders are not proof of native menu behavior.
@main
struct ParityCheck {
    static func main() async {
        let args = CommandLine.arguments.dropFirst()
        do {
            if args.first == "symbols" {
                exit(symbolsCheck())
            } else if args.first == "snapshot", let dir = args.dropFirst().first {
                try await snapshotCheck(into: dir)
            } else {
                try await summaryCheck()
            }
        } catch {
            FileHandle.standardError.write(Data("parity-check failed: \(error)\n".utf8))
            exit(1)
        }
    }

    static func summaryCheck() async throws {
        let api = IPCOutpostAPI(socketPath: IPCClient.defaultSocketPath())
        let status = try await api.status()
        let findings = try await api.findingsList(severity: nil, state: "open", category: nil, cursor: nil, limit: 5)
        let agents = try await api.agents()
        let inventory = try await api.inventoryList(kind: nil, ecosystem: nil, cursor: nil, limit: 3)
        let activity = try await api.activityList(kind: nil, cursor: nil, limit: 3)
        let settings = try await api.settings()
        let diagnostics = try await api.diagnostics()
        let summary: [String: Any] = [
            "generation": status.generation,
            "daemon": status.daemon,
            "open_count": status.counts.open,
            "actionable": status.counts.actionable,
            "severity": status.counts.severity ?? [:],
            "coverage": Dictionary(uniqueKeysWithValues: status.coverage.byCollector.map { ($0.collectorId, $0.status.value.rawValue) }),
            "findings_page_ids": findings.items.map(\.id),
            "findings_next_cursor": findings.nextCursor as Any,
            "agents_count": agents.agents.count,
            "inventory_page_count": inventory.items.count,
            "activity_page_count": activity.items.count,
            "settings_paused": settings.paused,
            "schema_version": diagnostics.schemaVersion as Any,
            "coverage_complete": status.coverage.completeCount,
            "coverage_total": status.coverage.totalCount,
            "scan_state": status.scan?.state as Any,
        ]
        let data = try JSONSerialization.data(withJSONObject: summary, options: [.prettyPrinted, .sortedKeys])
        print(String(decoding: data, as: UTF8.self))
    }

    static func symbolsCheck() -> Int32 {
        let names = [
            "shield", "shield.slash", "shield.lefthalf.filled", "checkmark.shield",
            "exclamationmark.shield", "pause.circle", "magnifyingglass",
            "info.circle", "questionmark.circle", "chevron.right", "clock",
            "exclamationmark.triangle", "checkmark.circle",
        ]
        var missing: [String] = []
        for name in names {
            if NSImage(systemSymbolName: name, accessibilityDescription: nil) == nil {
                missing.append(name)
            }
        }
        if missing.isEmpty {
            print("all \(names.count) SF Symbols resolve")
            return 0
        }
        print("missing symbols: \(missing.joined(separator: ", "))")
        return 1
    }

    @MainActor
    static func snapshotCheck(into dir: String) async throws {
        let dirURL = URL(fileURLWithPath: dir, isDirectory: true)
        try FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)
        let store = OutpostStore(api: VisualFixtureOutpostAPI())
        await store.refreshVisible()
        await store.loadDetail(findingId: VisualFixtureOutpostAPI.nodeFindingId)
        FileHandle.standardError.write(Data("snapshot state: findings=\(store.snapshot.openFindings.count) agents=\(store.snapshot.agents.count) detail=\(store.detail != nil) connected=\(store.isConnected)\n".utf8))

        for width in [360.0, 400.0, 420.0] {
            for scheme in [ColorScheme.light, .dark] {
                let name = "popover-\(Int(width))-\(scheme == .dark ? "dark" : "light")"
                try render(
                    PopoverView(
                        store: store, fixtureVisible: false, snapshotMode: true, width: width,
                        onOpenFinding: { _ in }, onOpenExplorer: {}, onOpenSettings: {}, onQuitUI: {}
                    )
                    .frame(width: width)
                    .environment(\.colorScheme, scheme),
                    to: dirURL.appendingPathComponent("\(name).png")
                )
            }
        }
        for scheme in [ColorScheme.light, .dark] {
            try render(
                FindingDetailView(store: store, snapshotMode: true, compact: true, onBack: {})
                    .frame(width: 400)
                    .environment(\.colorScheme, scheme),
                to: dirURL.appendingPathComponent("finding-detail-\(scheme == .dark ? "dark" : "light").png")
            )
        }
        print("snapshots written to \(dir)")
    }

    @MainActor
    static func render<V: View>(_ view: V, to url: URL) throws {
        let renderer = ImageRenderer(content: view)
        renderer.scale = 2
        guard let image = renderer.nsImage,
              let tiff = image.tiffRepresentation,
              let bitmap = NSBitmapImageRep(data: tiff),
              let png = bitmap.representation(using: .png, properties: [:]) else {
            throw NSError(domain: "snapshot", code: 1, userInfo: [NSLocalizedDescriptionKey: "render failed"])
        }
        try png.write(to: url)
    }
}
