import SwiftUI
#if canImport(UserNotifications)
import UserNotifications
#endif

/// First-run card in the popover. Explains scope honestly; background
/// monitoring and advisory updates stay off until each is explicitly enabled
/// in Settings. Manual scan only starts on the user's choice.
public struct OnboardingCard: View {
    @ObservedObject public var store: OutpostStore

    public init(store: OutpostStore) { self.store = store }

    public var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Welcome to Outpost")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(OutpostTokens.textPrimary)
            Text("Outpost inventories developer tooling and agent configuration on this Mac, checks it against deterministic rules, and explains evidence. Data stays on this Mac; nothing is sent anywhere by default. It is not an antivirus, sandbox, or guarantee of safety, and coverage gaps are identified by status — never as safe.")
                .font(.system(size: 12))
                .foregroundStyle(OutpostTokens.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                Button("Start first scan") {
                    Task { await store.completeOnboarding(startScan: true) }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .accessibilityIdentifier("onboarding.startScan")
                Button("Not now") {
                    Task { await store.completeOnboarding(startScan: false) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .accessibilityIdentifier("onboarding.skip")
            }
            Text("Background service and advisory updates are off. Enable either in Settings when you're ready.")
                .font(.system(size: 11))
                .foregroundStyle(OutpostTokens.textSecondary)
        }
        .padding(12)
        .background(OutpostTokens.panel)
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(OutpostTokens.border, lineWidth: 1))
        .cornerRadius(10)
        .padding(.horizontal, 12)
        .padding(.top, 8)
    }
}

/// Level-3 finding detail window. Recheck resolves only on an authoritative
/// negative from the daemon; denied/error keeps the prior finding visible.
public struct FindingDetailView: View {
    @ObservedObject public var store: OutpostStore
    /// Hosted-render mode (see PopoverView.snapshotMode). Never used live.
    public var snapshotMode: Bool
    public var compact: Bool
    public var onBack: (() -> Void)?
    @State private var showSuppressOptions = false
    @State private var suppressReason: SuppressionReason = .acceptedRisk
    @State private var suppressDays = 30

    public init(store: OutpostStore, snapshotMode: Bool = false, compact: Bool = false, onBack: (() -> Void)? = nil) {
        self.store = store
        self.snapshotMode = snapshotMode
        self.compact = compact
        self.onBack = onBack
    }

    public var body: some View {
        Group {
            if store.detailLoading {
                VStack(spacing: 10) {
                    ProgressView()
                    Text("Loading finding…")
                        .font(.system(size: 12))
                        .foregroundStyle(OutpostTokens.textSecondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let detail = store.detail {
                content(detail)
                    .id(detail.finding.id)
            } else {
                EmptyStateView(
                    title: "Finding not found",
                    message: store.lastError ?? "This finding may have been resolved or cleared. Reload to check.",
                    actionTitle: "Reload",
                    action: { reload() }
                )
            }
        }
        .frame(minWidth: compact ? 360 : 560, idealWidth: compact ? 400 : 640, minHeight: compact ? 0 : 420, idealHeight: compact ? 640 : 480)
        .background(OutpostTokens.canvas)
    }

    private func reload() {
        if let id = store.detail?.finding.id {
            Task { await store.loadDetail(findingId: id) }
        }
    }

    @ViewBuilder
    private func content(_ detail: FindingDetailResult) -> some View {
        if snapshotMode {
            detailBody(detail)
        } else {
            ScrollView { detailBody(detail) }
        }
    }

    @ViewBuilder
    private func detailBody(_ detail: FindingDetailResult) -> some View {
        let finding = detail.finding
        VStack(alignment: .leading, spacing: 14) {
                if compact {
                    HStack {
                        Button {
                            onBack?()
                        } label: {
                            Label("Findings", systemImage: "chevron.left")
                                .font(.system(size: 13, weight: .medium))
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("finding.back")
                        Spacer()
                        Text("Finding details")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(OutpostTokens.textPrimary)
                        Spacer()
                        if snapshotMode {
                            Image(systemName: "ellipsis")
                                .foregroundStyle(OutpostTokens.textPrimary)
                                .accessibilityHidden(true)
                        } else {
                            Menu {
                                Button("Recheck") { Task { await store.recheck(findingId: finding.id) } }
                                if finding.lifecycle.value == .open {
                                    Button("Acknowledge") {
                                        Task { await store.acknowledge(findingId: finding.id, reason: "acknowledged_from_detail") }
                                    }
                                    Button("Suppress…") { showSuppressOptions.toggle() }
                                }
                            } label: {
                                Image(systemName: "ellipsis")
                            }
                            .menuStyle(.borderlessButton)
                            .accessibilityIdentifier("finding.more")
                        }
                    }
                    Divider().overlay(OutpostTokens.border)
                }
                HStack(alignment: .top, spacing: 12) {
                    OutpostArt(
                        name: OutpostAssets.illustrationName(ruleId: finding.ruleId, title: finding.title, summary: finding.summary),
                        width: compact ? 57 : 43,
                        height: compact ? 40 : 30
                    )
                    VStack(alignment: .leading, spacing: 4) {
                        Text(finding.title)
                            .font(.system(size: compact ? 21 : 16, weight: .bold))
                            .foregroundStyle(OutpostTokens.textPrimary)
                            .lineLimit(compact ? 2 : nil)
                            .minimumScaleFactor(compact ? 0.85 : 1)
                            .fixedSize(horizontal: false, vertical: true)
                        Text("\(OutpostAssets.categoryLabel(for: FindingListItem(id: finding.id, fingerprint: finding.fingerprint, ruleId: finding.ruleId, ruleVersion: finding.ruleVersion, assetId: finding.assetId, severity: finding.severity, confidence: finding.confidence, lifecycle: finding.lifecycle, coverageStatus: finding.coverageStatus, title: finding.title, lastSeen: finding.lastSeen, summary: finding.summary, guidanceId: finding.guidanceId, firstSeen: finding.firstSeen, acknowledgementReason: finding.acknowledgementReason, suppressionReason: finding.suppressionReason, suppressionUntil: finding.suppressionUntil, resolvedAt: finding.resolvedAt, resolvedReason: finding.resolvedReason))) · \(finding.lifecycle.value.rawValue.capitalized)")
                            .font(.system(size: 12))
                            .foregroundStyle(OutpostTokens.textSecondary)
                    }
                    Spacer(minLength: 0)
                    SeverityLabel(severity: finding.severity.value)
                }

                Text(finding.summary)
                    .font(.system(size: 14))
                    .foregroundStyle(OutpostTokens.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)

                evidenceTable(finding)

                if !compact {
                section("Evidence") {
                    if finding.evidenceRefs.isEmpty {
                        Text("No evidence references recorded.")
                            .font(.system(size: 12))
                            .foregroundStyle(OutpostTokens.textSecondary)
                    } else {
                        ForEach(finding.evidenceRefs, id: \.self) { ref in
                            Text(ref)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(OutpostTokens.textSecondary)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Text("First seen \(RelativeDateTimeFormatter.outpostAbsolute(finding.firstSeen.date)) · Last seen \(RelativeDateTimeFormatter.outpostRelative(finding.lastSeen.date)) (\(RelativeDateTimeFormatter.outpostAbsolute(finding.lastSeen.date)))")
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.textSecondary)
                    if let verified = finding.lastVerifiedAt {
                        Text("Last verified \(RelativeDateTimeFormatter.outpostRelative(verified.date))")
                            .font(.system(size: 11))
                            .foregroundStyle(OutpostTokens.textSecondary)
                    }
                    if let resolvedReason = finding.resolvedReason {
                        Text("Resolution: \(resolvedReason)")
                            .font(.system(size: 11))
                            .foregroundStyle(OutpostTokens.textSecondary)
                    }
                }
                }

                if let guidance = detail.guidance {
                    section(compact ? "What to do next" : guidance.title) {
                        Text(guidance.summary)
                            .font(.system(size: 12))
                            .foregroundStyle(OutpostTokens.textPrimary)
                            .fixedSize(horizontal: false, vertical: true)
                        ForEach(Array(guidance.steps.enumerated()), id: \.offset) { index, step in
                            Text(compact ? step : "\(index + 1). \(step)")
                                .font(.system(size: 12))
                                .foregroundStyle(OutpostTokens.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        if !guidance.prerequisites.isEmpty {
                            Text("Prerequisites: " + guidance.prerequisites.joined(separator: " "))
                                .font(.system(size: 11))
                                .foregroundStyle(OutpostTokens.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        if !guidance.risks.isEmpty {
                            Text("Risks: " + guidance.risks.joined(separator: " "))
                                .font(.system(size: 11))
                                .foregroundStyle(OutpostTokens.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Text("Guidance is manual only — Outpost never applies fixes itself.")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(OutpostTokens.textSecondary)
                    }
                }

                PromptButton(subject: "finding", prominent: compact) {
                    PromptBuilder.finding(detail, stale: store.detailIsStale)
                }

                HStack(spacing: 10) {
                    if finding.lifecycle.value == .open {
                        Button("Acknowledge") {
                            Task { await store.acknowledge(findingId: finding.id, reason: "acknowledged_from_detail") }
                        }
                        .accessibilityIdentifier("finding.ack")
                        Button("Suppress…") { showSuppressOptions.toggle() }
                            .accessibilityIdentifier("finding.suppress.button")
                    }
                    Spacer()
                    Button {
                        Task { await store.recheck(findingId: finding.id) }
                    } label: {
                        if store.pendingActions.contains("finding.recheck:\(finding.id)") {
                            HStack(spacing: 6) { ProgressView().controlSize(.small); Text("Rechecking…") }
                        } else {
                            Label("Recheck", systemImage: "arrow.clockwise")
                        }
                    }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("finding.recheck")
                    .disabled(store.pendingActions.contains("finding.recheck:\(finding.id)") || !store.isConnected)
                }

                if showSuppressOptions && finding.lifecycle.value == .open {
                    VStack(alignment: .leading, spacing: 8) {
                        Picker("Reason", selection: $suppressReason) {
                            ForEach(SuppressionReason.allCases, id: \.self) { reason in
                                Text(reason.displayName).tag(reason)
                            }
                        }
                        .pickerStyle(.menu)
                        Picker("Duration", selection: $suppressDays) {
                            Text("7 days").tag(7)
                            Text("30 days").tag(30)
                            Text("90 days").tag(90)
                        }
                        .pickerStyle(.segmented)
                        Button("Suppress finding") {
                            let until = Date().addingTimeInterval(Double(suppressDays) * 86_400)
                            Task {
                                await store.suppress(findingId: finding.id, reason: suppressReason.rawValue, until: until)
                                showSuppressOptions = false
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("finding.suppress.confirm")
                    }
                    .padding(10)
                    .background(OutpostTokens.panelMuted)
                    .cornerRadius(10)
                }

                if !detail.history.isEmpty {
                    section("History") {
                        ForEach(detail.history) { entry in
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(entry.lifecycle.value.rawValue.capitalized) · \(entry.severity.value.displayName) · \(RelativeDateTimeFormatter.outpostRelative(entry.observedAt.date))")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(OutpostTokens.textPrimary)
                                Text(entry.summary)
                                    .font(.system(size: 11))
                                    .foregroundStyle(OutpostTokens.textSecondary)
                                    .lineLimit(2)
                            }
                        }
                    }
                }

                if let error = store.lastError {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.criticalHigh)
                        .accessibilityIdentifier("finding.error")
                }
            }
        .padding(compact ? 18 : 16)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func evidenceTable(_ finding: Finding) -> some View {
        let asset = finding.assetId.flatMap { id in store.snapshot.inventory.first { $0.id == id } }
        let rows = FindingEvidence.rows(for: finding, asset: asset)
        return VStack(spacing: 0) {
            ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                HStack(alignment: .firstTextBaseline) {
                    Text(row.label)
                        .font(.system(size: 12))
                        .foregroundStyle(OutpostTokens.textSecondary)
                    Spacer(minLength: 12)
                    Text(row.value)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(OutpostTokens.textPrimary)
                        .textSelection(.enabled)
                        .multilineTextAlignment(.trailing)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                if index < rows.count - 1 {
                    Divider().overlay(OutpostTokens.border)
                }
            }
        }
        .background(OutpostTokens.panel)
        .clipShape(RoundedRectangle(cornerRadius: 11))
        .overlay(RoundedRectangle(cornerRadius: 11).stroke(OutpostTokens.border, lineWidth: 1))
    }

    private func section(_ title: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(OutpostTokens.textPrimary)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(OutpostTokens.panel)
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(OutpostTokens.border, lineWidth: 1))
        .cornerRadius(10)
    }
}

// MARK: - Explorer window

/// Focused findings/inventory explorer. Server-side severity/state filters
/// use the daemon API; text search filters only the loaded page and says so.
public struct ExplorerView: View {
    @ObservedObject public var store: OutpostStore
    public var onOpenFinding: (String) -> Void

    @State private var severityFilter: String = "any"
    @State private var stateFilter: String = "open"
    @State private var searchText = ""
    @State private var section: Section = .findings
    @State private var items: [FindingListItem] = []
    @State private var nextCursor: String?
    @State private var loading = false
    @State private var loadError: String?

    private enum Section: String, CaseIterable { case findings = "Findings", tools = "Tools" }

    public init(store: OutpostStore, onOpenFinding: @escaping (String) -> Void) {
        self.store = store
        self.onOpenFinding = onOpenFinding
    }

    public var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Picker("Section", selection: $section) {
                    ForEach(Section.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .frame(width: 200)
                .accessibilityIdentifier("explorer.section")

                Spacer()
                if section == .findings {
                    Picker("Severity", selection: $severityFilter) {
                        Text("Any severity").tag("any")
                        Text("Critical").tag("critical")
                        Text("High").tag("high")
                        Text("Medium").tag("medium")
                        Text("Low").tag("low")
                        Text("Info").tag("info")
                    }
                    .pickerStyle(.menu)
                    .accessibilityIdentifier("explorer.severity")
                    Picker("State", selection: $stateFilter) {
                        Text("Open").tag("open")
                        Text("Acknowledged").tag("acknowledged")
                        Text("Suppressed").tag("suppressed")
                        Text("Resolved").tag("resolved")
                        Text("All").tag("all")
                    }
                    .pickerStyle(.menu)
                    .accessibilityIdentifier("explorer.state")
                }
            }
            .padding(12)

            TextField("Filter loaded results…", text: $searchText)
                .textFieldStyle(.roundedBorder)
                .padding(.horizontal, 12)
                .padding(.bottom, 8)
                .accessibilityIdentifier("explorer.search")

            Divider()
            content
            if let loadError {
                Text(loadError)
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.criticalHigh)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .frame(minWidth: 560, idealWidth: 640, minHeight: 420, idealHeight: 480)
        .background(OutpostTokens.canvas)
        .task { if section == .findings { await reload() } }
        .onChange(of: severityFilter) { _, _ in Task { await reload() } }
        .onChange(of: stateFilter) { _, _ in Task { await reload() } }
        .onChange(of: section) { _, new in
            if new == .tools { Task { await store.refreshInventory(reset: true) } }
        }
    }

    @ViewBuilder
    private var content: some View {
        Group {
            if section == .findings {
                findingsList
            } else {
                toolsList
            }
        }
    }

    private var findingsList: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(spacing: 8) {
                    if loading && items.isEmpty {
                        ProgressView().padding(.top, 40)
                    } else if filteredItems.isEmpty {
                        EmptyStateView(title: loadError == nil ? "No findings match" : "Results unavailable", message: loadError == nil ? "No findings with these filters in the returned results." : "Results could not be loaded.")
                    } else {
                        ForEach(filteredItems) { item in
                            FindingRow(item: item) { onOpenFinding(item.id) }
                        }
                    }
                }
                .padding(12)
            }
            if nextCursor != nil {
                HStack {
                    Button("Load more") { Task { await loadMore() } }
                        .disabled(loading)
                        .accessibilityIdentifier("explorer.loadMore")
                    Spacer()
                    Text("Search filters loaded results only.")
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.textSecondary)
                }
                .padding(12)
            }
        }
    }

    private var filteredItems: [FindingListItem] {
        let query = searchText.trimmingCharacters(in: .whitespaces).lowercased()
        guard !query.isEmpty else { return items }
        return items.filter {
            $0.title.lowercased().contains(query)
                || $0.summary.lowercased().contains(query)
                || $0.ruleId.lowercased().contains(query)
        }
    }

    private var toolsList: some View {
        ScrollView {
            VStack(spacing: 8) {
                let query = searchText.trimmingCharacters(in: .whitespaces).lowercased()
                let visible = query.isEmpty ? store.snapshot.inventory : store.snapshot.inventory.filter {
                    $0.canonicalName.lowercased().contains(query)
                        || ($0.ecosystem?.lowercased().contains(query) ?? false)
                }
                if visible.isEmpty {
                    EmptyStateView(title: "No tools match", message: "No loaded inventory matches this filter.")
                } else {
                    ForEach(visible) { asset in
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(asset.canonicalName)
                                    .font(.system(size: 13, weight: .medium))
                                    .foregroundStyle(OutpostTokens.textPrimary)
                                Text("\(asset.kind.value.displayName)\(asset.ecosystem.map { " · \($0)" } ?? "") · \(asset.source) · \(asset.locationLabel)")
                                    .font(.system(size: 11))
                                    .foregroundStyle(OutpostTokens.textSecondary)
                                    .lineLimit(2)
                            }
                            Spacer()
                            Text(asset.versionDisplay)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(asset.version == nil ? OutpostTokens.medium : OutpostTokens.textSecondary)
                        }
                        .padding(10)
                        .background(OutpostTokens.panel)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(OutpostTokens.border, lineWidth: 1))
                        .cornerRadius(10)
                        .accessibilityElement(children: .combine)
                    }
                    if store.snapshot.inventoryNextCursor != nil {
                        Button("Load more tools") { Task { await store.refreshInventory(reset: false) } }
                            .accessibilityIdentifier("explorer.tools.loadMore")
                    }
                }
            }
            .padding(12)
        }
    }

    private func reload() async {
        loading = true
        loadError = nil
        defer { loading = false }
        do {
            let severity: Severity? = severityFilter == "any" ? nil : Severity(rawValue: severityFilter)
            let page = try await store.api.findingsList(
                severity: severity,
                state: stateFilter == "all" ? nil : stateFilter,
                category: nil, cursor: nil, limit: 100
            )
            items = page.items
            nextCursor = page.nextCursor
        } catch let e as OutpostIPCError {
            loadError = e.displayText
            items = []
            nextCursor = nil
        } catch {
            loadError = String(describing: error)
        }
    }

    private func loadMore() async {
        guard let cursor = nextCursor else { return }
        loading = true
        loadError = nil
        defer { loading = false }
        do {
            let severity: Severity? = severityFilter == "any" ? nil : Severity(rawValue: severityFilter)
            let page = try await store.api.findingsList(
                severity: severity,
                state: stateFilter == "all" ? nil : stateFilter,
                category: nil, cursor: cursor, limit: 100
            )
            items.append(contentsOf: page.items)
            nextCursor = page.nextCursor
        } catch let e as OutpostIPCError {
            loadError = e.displayText
        } catch {
            loadError = String(describing: error)
        }
    }
}

// MARK: - Settings window

/// Keep the internal CFBundleVersion out of customer-facing version labels.
public enum OutpostVersion {
    public static let title = displayTitle(from: Bundle.main.infoDictionary)

    static func displayTitle(from info: [String: Any]?) -> String {
        guard let version = info?["CFBundleShortVersionString"] as? String,
              !version.isEmpty else { return "Outpost" }
        return "Outpost \(version)"
    }
}

/// Settings are daemon-owned for everything security-relevant. Every toggle
/// is pending until the daemon confirms; failures revert to the daemon's
/// authoritative value (store.setSetting). Presentation-only preference:
/// the optional status-item count badge (UserDefaults, default off).
public struct SettingsView: View {
    @ObservedObject public var store: OutpostStore
    @ObservedObject public var services: ServiceManager
    @State private var diagnostics: DiagnosticsResult?
    @State private var showCountBadge = UserDefaults.standard.bool(forKey: "outpost.showCountBadge")
    @State private var notificationNote: String?

    public init(store: OutpostStore, services: ServiceManager) {
        self.store = store
        self.services = services
    }

    public var body: some View {
        Form {
            Section("General") {
                if ProcessInfo.processInfo.environment["OUTPOST_DATA_DIR"] != nil {
                    Text("Isolated session · Background controls disabled")
                        .accessibilityIdentifier("settings.isolated")
                } else {
                    Toggle("Background monitoring", isOn: backgroundBinding)
                        .disabled(store.pendingActions.contains("settings.update:background_monitoring") || !store.isConnected)
                        .accessibilityIdentifier("settings.background")
                    Text(services.backgroundStatusText)
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.textSecondary)
                }
                if let error = services.lastError {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.criticalHigh)
                }
                if !store.isConnected && services.canStartSessionDaemon {
                    Button("Start session daemon") {
                        if services.startSessionDaemon() {
                            Task { await store.refreshVisible() }
                        }
                    }
                    .accessibilityIdentifier("settings.startSessionDaemon")
                    Text("Session mode: the daemon runs only while this interface is open and stops when it quits. Enable Background monitoring for a persistent service.")
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.textSecondary)
                } else if services.sessionDaemonRunning {
                    Text("Session daemon is running (started by this interface).")
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.textSecondary)
                }

                Toggle("Pause monitoring", isOn: pauseBinding)
                    .disabled(store.pendingActions.contains("settings.update:paused") || !store.isConnected)
                    .accessibilityIdentifier("settings.paused")
                Text("Pausing stops scheduled scans. Manual scans remain available; timestamps will go stale.")
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.textSecondary)

                Toggle("Notifications", isOn: notificationsBinding)
                    .disabled(store.pendingActions.contains("settings.update:notifications") || !store.isConnected)
                    .accessibilityIdentifier("settings.notifications")
                if let notificationNote {
                    Text(notificationNote)
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.medium)
                }
                Text("Notifications are delivered only while the Outpost interface is running, with generic content (no paths or finding details).")
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.textSecondary)
            }

            Section("Monitoring") {
                Stepper("Keep local data for \(store.snapshot.settings?.dataRetentionDays ?? 30) days", value: retentionBinding, in: 1...365)
                    .disabled(store.pendingActions.contains("settings.update:data_retention_days") || !store.isConnected)
                    .accessibilityIdentifier("settings.retention")
                Text("Retention applies to scans, observations, and activity in the daemon's local database.")
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.textSecondary)
            }

            Section("Privacy") {
                Toggle("Advisory updates", isOn: boolBinding(key: "advisory_updates", get: { $0.advisoryUpdates }))
                    .disabled(store.pendingActions.contains("settings.update:advisory_updates") || !store.isConnected)
                    .accessibilityIdentifier("settings.advisoryUpdates")
                Text("When on, the daemon refreshes its local advisory cache from fixed public sources at most daily. Scans work fully offline when this is off.")
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.textSecondary)

                Toggle("Package lookup consent", isOn: boolBinding(key: "package_lookup_consent", get: { $0.packageLookupConsent }))
                    .disabled(store.pendingActions.contains("settings.update:package_lookup_consent") || !store.isConnected)
                    .accessibilityIdentifier("settings.packageLookup")
                Text("Separate consent for transmitting public package identities/versions in advisory queries. Off by default; this interface never sends package queries by itself.")
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.textSecondary)

                HStack(spacing: 10) {
                    Button("Update OSV now") { Task { await store.updateIntel(source: "osv") } }
                        .disabled(!store.isConnected || store.pendingActions.contains("intel.update:osv"))
                        .accessibilityIdentifier("settings.intel.osv")
                    Button("Update GitHub Advisories now") { Task { await store.updateIntel(source: "github_advisory") } }
                        .disabled(!store.isConnected || store.pendingActions.contains("intel.update:github_advisory"))
                        .accessibilityIdentifier("settings.intel.github")
                    Button("Update CISA KEV now") { Task { await store.updateIntel(source: "cisa_kev") } }
                        .disabled(!store.isConnected || store.pendingActions.contains("intel.update:cisa_kev"))
                        .accessibilityIdentifier("settings.intel.kev")
                }
                Text(store.snapshot.status?.intel?.displayText ?? "Advisory cache state unavailable.")
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.textSecondary)

                Text("Clearing local data: quit the interface, stop the background service, then delete ~/Library/Application Support/Outpost (FileVault/APFS snapshots may retain copies — deletion is not a secure erase). There is deliberately no one-tap wipe in the UI.")
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section("Advanced") {
                Toggle("Show finding count on status item", isOn: $showCountBadge)
                    .onChange(of: showCountBadge) { _, new in
                        UserDefaults.standard.set(new, forKey: "outpost.showCountBadge")
                    }
                    .accessibilityIdentifier("settings.showCountBadge")
                if let diagnostics {
                    LabeledContent("Database schema", value: diagnostics.schemaVersion.map(String.init) ?? "unknown")
                    LabeledContent("Generation", value: String(diagnostics.generation ?? diagnostics.lastGeneration ?? 0))
                    LabeledContent("Scans / findings / assets", value: "\(diagnostics.scansCount ?? 0) / \(diagnostics.findingsCount ?? 0) / \(diagnostics.assetsCount ?? 0)")
                    LabeledContent("Quick check", value: diagnostics.quickCheckOk ? "ok" : "failed")
                    LabeledContent("Service mode", value: diagnostics.serviceMode ?? store.snapshot.status?.serviceMode ?? "unknown")
                    LabeledContent("Collectors", value: "\(diagnostics.collectors.count) configured")
                    if !diagnostics.unsupportedCollectors.isEmpty {
                        Text("Unsupported: " + diagnostics.unsupportedCollectors.map { "\($0.id) (\($0.reason))" }.joined(separator: ", "))
                            .font(.system(size: 11))
                            .foregroundStyle(OutpostTokens.textSecondary)
                    }
                } else {
                    Text("Diagnostics unavailable — daemon unreachable.")
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.textSecondary)
                }
                LabeledContent("App version", value: OutpostVersion.title)
                LabeledContent("Connection", value: store.isConnected ? "connected (generation \(store.snapshot.generation ?? 0))" : "unavailable")
            }
        }
        .frame(minWidth: 520, idealWidth: 560, minHeight: 420, idealHeight: 460)
        .task {
            services.refreshBackgroundStatus()
            await store.refreshSettings()
            await store.refreshStatus()
            diagnostics = try? await store.api.diagnostics()
        }
    }

    private var backgroundBinding: Binding<Bool> {
        Binding(
            get: { store.snapshot.settings?.backgroundMonitoring ?? false },
            set: { newValue in
                Task {
                    if newValue {
                        if services.registerBackground() {
                            let ok = await store.setSetting(key: "background_monitoring", boolValue: true)
                            if !ok { _ = services.unregisterBackground() }
                        }
                    } else {
                        let ok = await store.setSetting(key: "background_monitoring", boolValue: false)
                        if ok { _ = services.unregisterBackground() }
                    }
                    services.refreshBackgroundStatus()
                }
            }
        )
    }

    private var pauseBinding: Binding<Bool> {
        boolBinding(key: "paused", get: { $0.paused })
    }

    private var notificationsBinding: Binding<Bool> {
        Binding(
            get: { store.snapshot.settings?.notifications ?? false },
            set: { newValue in
                Task {
                    if newValue {
                        let granted = await services.requestNotificationAuthorization()
                        guard granted else {
                            notificationNote = "Notification permission was not granted. Enable it in System Settings → Notifications → Outpost, then try again. Outpost will not ask again on its own."
                            return
                        }
                        notificationNote = nil
                        _ = await store.setSetting(key: "notifications", boolValue: true)
                    } else {
                        notificationNote = nil
                        _ = await store.setSetting(key: "notifications", boolValue: false)
                    }
                }
            }
        )
    }

    private var retentionBinding: Binding<Int> {
        Binding(
            get: { store.snapshot.settings?.dataRetentionDays ?? 30 },
            set: { newValue in
                Task { _ = await store.setSetting(key: "data_retention_days", value: .int(Int64(newValue))) }
            }
        )
    }

    private func boolBinding(key: String, get: @escaping (OutpostSettings) -> Bool) -> Binding<Bool> {
        Binding(
            get: { store.snapshot.settings.map(get) ?? false },
            set: { newValue in
                Task { _ = await store.setSetting(key: key, boolValue: newValue) }
            }
        )
    }
}
