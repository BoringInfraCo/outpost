import SwiftUI

/// Shared row components (DESIGN_SYSTEM component contract).
public struct SeverityLabel: View {
    public var severity: Severity
    public var confidence: Confidence?

    public init(severity: Severity, confidence: Confidence? = nil) {
        self.severity = severity
        self.confidence = confidence
    }

    public var body: some View {
        HStack(spacing: 6) {
            Text(severity.displayName)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(OutpostTokens.color(for: severity))
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(OutpostTokens.chipFill(for: severity))
                .clipShape(Capsule())
            if let confidence {
                Text("· \(confidence.displayName) confidence")
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.textSecondary)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(severity.displayName) severity\(confidence.map { ", \($0.displayName) confidence" } ?? "")")
    }

    private var symbolName: String {
        switch severity {
        case .critical, .high: return "exclamationmark.shield"
        case .medium: return "shield.lefthalf.filled"
        case .low, .info: return "info.circle"
        case .unknown: return "questionmark.circle"
        }
    }
}

public struct FindingRow: View {
    public var item: FindingListItem
    public var onSelect: () -> Void

    public init(item: FindingListItem, onSelect: @escaping () -> Void) {
        self.item = item
        self.onSelect = onSelect
    }

    public var body: some View {
        Button(action: onSelect) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(item.title)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(OutpostTokens.textPrimary)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                    HStack(spacing: 8) {
                        SeverityLabel(severity: item.severityValue)
                        Text(RelativeDateTimeFormatter.outpostRelative(item.lastSeen.date))
                            .font(.system(size: 11))
                            .foregroundStyle(OutpostTokens.textSecondary)
                        if item.coverageStatus.value != .complete {
                            Text(item.coverageStatus.value.displayName + " coverage")
                                .font(.system(size: 11))
                                .foregroundStyle(OutpostTokens.medium)
                        }
                    }
                }
                Spacer(minLength: 0)
                Image(systemName: "chevron.right")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(OutpostTokens.textSecondary)
            }
            .padding(.vertical, 8)
            .padding(.horizontal, 10)
            .background(OutpostTokens.panel)
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(OutpostTokens.border, lineWidth: 1))
            .cornerRadius(10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("findings.row.\(item.id)")
        .accessibilityLabel("\(item.title), \(item.severityValue.displayName) severity")
    }
}

public struct RecentFindingRow: View {
    public var item: FindingListItem
    public var subtitle: String
    public var onSelect: () -> Void

    public init(item: FindingListItem, subtitle: String? = nil, onSelect: @escaping () -> Void) {
        self.item = item
        self.subtitle = subtitle ?? OutpostAssets.categoryLabel(for: item)
        self.onSelect = onSelect
    }

    public var body: some View {
        Button(action: onSelect) {
            HStack(spacing: 10) {
                OutpostArt(name: OutpostAssets.illustrationName(for: item), width: 43, height: 30)
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.title)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(OutpostTokens.textPrimary)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                    Text(subtitle)
                        .font(.system(size: 12))
                        .foregroundStyle(OutpostTokens.textSecondary)
                        .lineLimit(1)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                SeverityLabel(severity: item.severityValue)
                Image(systemName: "chevron.right")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(OutpostTokens.textSecondary)
                    .accessibilityHidden(true)
            }
            .padding(.vertical, 8)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("findings.row.\(item.id)")
        .accessibilityLabel("\(item.title), \(subtitle), \(item.severityValue.displayName) severity")
    }
}

/// Coverage row used by the overview gap list and detail windows.
public struct CoverageRow: View {
    public var coverage: CollectorCoverage

    public init(coverage: CollectorCoverage) { self.coverage = coverage }

    public var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: coverage.status.value.isComplete ? "checkmark.circle" : "exclamationmark.triangle")
                .font(.system(size: 12))
                .foregroundStyle(OutpostTokens.color(for: coverage.status.value))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(coverage.collectorId)
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .foregroundStyle(OutpostTokens.textPrimary)
                Text(coverage.status.value.displayName + (coverage.reasonCode.map { ": \($0)" } ?? ""))
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.textSecondary)
                    .lineLimit(2)
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(coverage.collectorId): \(coverage.status.value.displayName)\(coverage.reasonCode.map { ", \($0)" } ?? "")")
    }
}

public struct EmptyStateView: View {
    public var title: String
    public var message: String
    public var actionTitle: String?
    public var action: (() -> Void)?

    public init(title: String, message: String, actionTitle: String? = nil, action: (() -> Void)? = nil) {
        self.title = title
        self.message = message
        self.actionTitle = actionTitle
        self.action = action
    }

    public var body: some View {
        VStack(spacing: 8) {
            Text(title)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(OutpostTokens.textPrimary)
            Text(message)
                .font(.system(size: 12))
                .foregroundStyle(OutpostTokens.textSecondary)
                .multilineTextAlignment(.center)
            if let actionTitle, let action {
                Button(actionTitle, action: action)
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 20)
        .padding(.horizontal, 16)
    }
}

// MARK: - Popover

/// Level-2 popover: header + four categories + persistent footer.
/// Width 400pt (inside the 360–420pt spec band), height bounded with an
/// internal scroll. All data comes from the store (daemon IPC); no view
/// performs IO.
public struct PopoverView: View {
    @ObservedObject public var store: OutpostStore
    public var fixtureVisible: Bool
    /// Hosted-render mode (ImageRenderer cannot render ScrollView/Menu
    /// content): swaps scroll containers for plain stacks. Never used by
    /// the running app.
    public var snapshotMode: Bool
    public var width: CGFloat
    public var onOpenFinding: (String) -> Void
    public var onOpenExplorer: () -> Void
    public var onOpenSettings: () -> Void
    public var onQuitUI: () -> Void
    public var onOpenActivity: (Activity) -> Void

    @State private var toolFilter = ""
    @State private var detailFindingId: String?
    @State private var showCoverageBreakdown = false

    public init(
        store: OutpostStore,
        fixtureVisible: Bool = false,
        snapshotMode: Bool = false,
        width: CGFloat = 400,
        onOpenFinding: @escaping (String) -> Void,
        onOpenExplorer: @escaping () -> Void,
        onOpenSettings: @escaping () -> Void,
        onQuitUI: @escaping () -> Void,
        onOpenActivity: @escaping (Activity) -> Void = { _ in }
    ) {
        self.store = store
        self.fixtureVisible = fixtureVisible
        self.snapshotMode = snapshotMode
        self.width = width
        self.onOpenFinding = onOpenFinding
        self.onOpenExplorer = onOpenExplorer
        self.onOpenSettings = onOpenSettings
        self.onQuitUI = onQuitUI
        self.onOpenActivity = onOpenActivity
    }

    public var body: some View {
        VStack(spacing: 0) {
            if let detailFindingId {
                FindingDetailView(
                    store: store,
                    snapshotMode: snapshotMode,
                    compact: true,
                    onBack: {
                        self.detailFindingId = nil
                        store.clearDetail()
                    }
                )
                .task { await store.loadDetail(findingId: detailFindingId) }
            } else {
            header
            if fixtureVisible {
                Text("Fixture preview — synthetic data")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(OutpostTokens.medium)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 4)
                    .background(OutpostTokens.panelMuted)
                    .accessibilityIdentifier("fixture.watermark")
            }
            if needsOnboarding {
                OnboardingCard(store: store)
            }
            categoryTabs
            content
            if let error = store.lastError {
                Text(error)
                    .font(.system(size: 11))
                    .foregroundStyle(OutpostTokens.criticalHigh)
                    .lineLimit(2)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityIdentifier("store.error")
            }
            footer
            }
        }
        .frame(width: width)
        .background(OutpostTokens.canvas)
        .background(PopoverWindowAccess { backwards in
            let tabs = PopoverCategory.primaryTabs
            guard let focus = focusedCategory, let index = tabs.firstIndex(of: focus) else { return false }
            let next = index + (backwards ? -1 : 1)
            guard tabs.indices.contains(next) else { return false }
            focusedCategory = tabs[next]
            return true
        })
        .onAppear {
            focusedCategory = store.category
        }
        .onChange(of: store.category) { _, _ in
            Task { await store.refreshVisible() }
        }
    }

    private var needsOnboarding: Bool {
        guard let status = store.snapshot.status else { return false }
        return status.firstRun || (store.snapshot.settings?.onboardingCompleted == false && status.onboardingCompleted == false)
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                OutpostArt(name: OutpostAssets.badge, width: 29, height: 29)
                Text("Outpost")
                    .font(.system(size: 19, weight: .bold))
                    .foregroundStyle(OutpostTokens.textPrimary)
                Spacer()
                connectionIndicator
            }
            if store.isStale {
                Label("Cached — may be stale", systemImage: "clock")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(OutpostTokens.medium)
                    .accessibilityIdentifier("status.stale")
            }
            if let scan = store.snapshot.status?.scan, scan.isRunning {
                HStack(spacing: 8) {
                    ProgressView(value: Double(scan.completedCollectors), total: Double(max(1, scan.collectorCount)))
                        .frame(width: 140)
                    Text("Scanning \(scan.completedCollectors)/\(scan.collectorCount)")
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.textSecondary)
                }
                .accessibilityIdentifier("scan.progress")
            }
        }
        .padding(.horizontal, 18)
        .padding(.top, 18)
        .padding(.bottom, 8)
    }

    private var connectionIndicator: some View {
        let connected = store.isConnected && !store.isStale
        let label: String = {
            if case .connecting = store.connection { return "Connecting" }
            if store.isStale { return "Stale" }
            if store.paused { return "Paused" }
            if store.isScanning { return "Scanning" }
            return connected ? "Connected" : "Unavailable"
        }()
        return HStack(spacing: 6) {
            Circle()
                .fill(connected && !store.paused ? OutpostTokens.connected : OutpostTokens.medium)
                .frame(width: 6, height: 6)
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(OutpostTokens.textSecondary)
        }
        .accessibilityIdentifier("status.connection")
        .accessibilityLabel(label)
    }

    @FocusState private var focusedCategory: PopoverCategory?

    private var categoryTabs: some View {
        HStack(spacing: 0) {
            ForEach(PopoverCategory.primaryTabs) { category in
                Button {
                    store.category = category
                } label: {
                    Text(category.rawValue)
                        .font(.system(size: 12, weight: store.category == category ? .semibold : .regular))
                        .foregroundStyle(store.category == category ? OutpostTokens.textPrimary : OutpostTokens.textSecondary)
                        .frame(maxWidth: .infinity)
                        .frame(height: 32)
                        .background(
                            RoundedRectangle(cornerRadius: 8)
                                .fill(store.category == category ? OutpostTokens.selection : Color.clear)
                        )
                }
                .buttonStyle(.plain)
                .focusable()
                .focused($focusedCategory, equals: category)
                .onKeyPress(keys: [.leftArrow, .rightArrow]) { key in
                    let tabs = PopoverCategory.primaryTabs
                    guard let index = tabs.firstIndex(of: category) else { return .ignored }
                    let offset = key.key == .rightArrow ? 1 : tabs.count - 1
                    store.category = tabs[(index + offset) % tabs.count]
                    focusedCategory = store.category
                    return .handled
                }
                .accessibilityIdentifier("category.\(category.rawValue.lowercased())")
                .accessibilityAddTraits(store.category == category ? [.isSelected] : [])
            }
        }
        .padding(3)
        .background(OutpostTokens.panelMuted)
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .padding(.horizontal, 18)
        .padding(.top, 17)
        .padding(.bottom, 13)
    }

    @ViewBuilder
    private var content: some View {
        if !store.isConnected {
            EmptyStateView(
                title: "Daemon unavailable",
                message: "Results unknown. Check Settings → General for session monitoring.",
                actionTitle: "Retry",
                action: { Task { await store.refreshVisible() } }
            )
            .frame(height: 220)
        } else if snapshotMode {
            VStack(alignment: .leading, spacing: 10) {
                switch store.category {
                case .overview: overviewContent
                case .findings: findingsContent
                case .agents: agentsContent
                case .tools: toolsContent
                case .activity: activityContent
                }
            }
            .padding(.horizontal, 18)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    switch store.category {
                    case .overview: overviewContent
                    case .findings: findingsContent
                    case .agents: agentsContent
                    case .tools: toolsContent
                    case .activity: activityContent
                    }
                }
                .padding(.horizontal, 18)
            }
            .frame(maxHeight: 420)
        }
    }

    private func openFinding(_ id: String) {
        detailFindingId = id
        onOpenFinding(id)
    }

    @ViewBuilder
    private var overviewContent: some View {
        summaryTiles
        if store.hasCurrentResults && store.snapshot.status?.counts.open == 0 {
            EmptyStateView(
                title: "No findings in completed checks",
                message: store.snapshot.status?.coverage.incomplete.isEmpty == false
                    ? "Some checks were incomplete — see coverage below. Absence of findings is not a guarantee of safety."
                    : "Completed checks found nothing open. This is not a guarantee of safety."
            )
        } else {
            HStack {
                Text("Recent findings")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(OutpostTokens.textPrimary)
                Spacer()
                Button("View all ›") {
                    store.category = .findings
                    onOpenExplorer()
                }
                .buttonStyle(.plain)
                .font(.system(size: 12))
                .foregroundStyle(OutpostTokens.textSecondary)
                .accessibilityIdentifier("overview.seeAll")
            }
            ForEach(Array(store.topFindings.prefix(3).enumerated()), id: \.element.id) { index, item in
                RecentFindingRow(item: item) { openFinding(item.id) }
                if index < min(2, store.topFindings.prefix(3).count - 1) {
                    Divider().overlay(OutpostTokens.border)
                }
            }
        }
        if showCoverageBreakdown, let coverage = store.snapshot.status?.coverage, !coverage.incomplete.isEmpty {
            Divider()
            Text("Coverage gaps")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(OutpostTokens.textPrimary)
            ForEach(coverage.incomplete) { entry in
                CoverageRow(coverage: entry)
            }
        }
    }

    private var summaryTiles: some View {
        let openText: String = {
            guard store.isConnected, let open = store.snapshot.status?.counts.open else { return "—" }
            return "\(open)"
        }()
        let checksText: String = {
            guard store.isConnected, let coverage = store.snapshot.status?.coverage, coverage.totalCount > 0 else { return "—" }
            return "\(coverage.completeCount)/\(coverage.totalCount)"
        }()
        return HStack(spacing: 10) {
            summaryTile(value: openText, label: "Open findings", fill: OutpostTokens.pinkSummary, id: "overview.summary")
            Button {
                showCoverageBreakdown.toggle()
            } label: {
                summaryTile(value: checksText, label: "Checks complete", fill: OutpostTokens.mintSummary, id: "overview.coverage")
            }
            .buttonStyle(.plain)
            .accessibilityHint("Show partial and skipped checks")
        }
    }

    private func summaryTile(value: String, label: String, fill: Color, id: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(value)
                .font(.system(size: 29, weight: .bold).monospacedDigit())
                .foregroundStyle(OutpostTokens.textPrimary)
            Text(label)
                .font(.system(size: 13))
                .foregroundStyle(OutpostTokens.textSecondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(fill)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .accessibilityIdentifier(id)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(value) \(label)")
    }

    @ViewBuilder
    private var findingsContent: some View {
        if store.topFindings.isEmpty {
            EmptyStateView(title: "No open findings", message: "Completed checks have nothing open. This is not a guarantee of safety.")
        } else {
            ForEach(store.topFindings) { item in
                RecentFindingRow(item: item) { openFinding(item.id) }
                Divider().overlay(OutpostTokens.border)
            }
        }
    }

    @ViewBuilder
    private var agentsContent: some View {
        if store.snapshot.agents.isEmpty {
            EmptyStateView(title: "No agents detected", message: "Supported agent clients (Codex, Claude Code, OpenCode, Cursor) were not found in the scanned configuration locations.")
        } else {
            Text("Declared configuration only — not proof of the effective sandbox.")
                .font(.system(size: 11))
                .foregroundStyle(OutpostTokens.textSecondary)
            ForEach(store.snapshot.agents) { agent in
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text(agent.family.capitalized)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(OutpostTokens.textPrimary)
                        Text(agent.adapterStatus)
                            .font(.system(size: 11))
                            .foregroundStyle(OutpostTokens.textSecondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(OutpostTokens.panelMuted)
                            .cornerRadius(6)
                    }
                    Text("Declared mode: \(agent.permissionMode)")
                        .font(.system(size: 12))
                        .foregroundStyle(OutpostTokens.textPrimary)
                    Text("\(agent.sourceLabel) · \(agent.confidence.value.displayName) confidence · seen \(RelativeDateTimeFormatter.outpostRelative(agent.lastSeen.date))")
                        .font(.system(size: 11))
                        .foregroundStyle(OutpostTokens.textSecondary)
                    if !agent.mcpServers.isEmpty {
                        Divider()
                        ForEach(agent.mcpServers) { server in
                            HStack(spacing: 8) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(server.label)
                                        .font(.system(size: 12, weight: .medium))
                                        .foregroundStyle(OutpostTokens.textPrimary)
                                    Text("\(server.transport) MCP · \(server.reviewed ? "reviewed" : "not reviewed")")
                                        .font(.system(size: 11))
                                        .foregroundStyle(OutpostTokens.textSecondary)
                                }
                                Spacer()
                                Button(server.reviewed ? "Undo review" : "Mark reviewed") {
                                    Task { await store.reviewServer(serverId: server.id, reviewed: !server.reviewed) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                                .disabled(store.pendingActions.contains("agents.server.review:\(server.id)"))
                                .accessibilityIdentifier("agents.server.review.\(server.id)")
                            }
                        }
                    }
                }
                .padding(10)
                .background(OutpostTokens.panel)
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(OutpostTokens.border, lineWidth: 1))
                .cornerRadius(10)
            }
        }
    }

    @ViewBuilder
    private var toolsContent: some View {
        TextField("Filter loaded tools…", text: $toolFilter)
            .textFieldStyle(.roundedBorder)
            .font(.system(size: 12))
            .accessibilityIdentifier("tools.filter")
        Text("Filter applies to the loaded inventory page, not a global search.")
            .font(.system(size: 11))
            .foregroundStyle(OutpostTokens.textSecondary)
        let advisories = store.snapshot.openFindings.filter {
            $0.ruleId.hasPrefix("toolchain.") || $0.ruleId.hasPrefix("editor.")
        }.count
        if advisories > 0 {
            Button { store.category = .overview } label: {
                Label("\(advisories) tool advisory finding\(advisories == 1 ? "" : "s")", systemImage: "exclamationmark.shield")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(OutpostTokens.criticalHigh)
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("tools.advisories")
        }
        let visible = filteredInventory
        if visible.isEmpty {
            EmptyStateView(title: "No tools loaded", message: filtersEmpty ? "No loaded tools match this filter." : "No inventory was returned by the last completed scan.")
        } else {
            ForEach(visible) { asset in
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(asset.canonicalName)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(OutpostTokens.textPrimary)
                        Text("\(asset.kind.value.displayName)\(asset.ecosystem.map { " · \($0)" } ?? "") · \(asset.locationLabel)")
                            .font(.system(size: 11))
                            .foregroundStyle(OutpostTokens.textSecondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    Text(asset.versionDisplay)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(asset.version == nil ? OutpostTokens.medium : OutpostTokens.textSecondary)
                }
                .padding(.vertical, 6)
                .padding(.horizontal, 10)
                .background(OutpostTokens.panel)
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(OutpostTokens.border, lineWidth: 1))
                .cornerRadius(10)
                .accessibilityElement(children: .combine)
                .accessibilityLabel("\(asset.canonicalName), \(asset.versionDisplay)")
            }
            if store.snapshot.inventoryNextCursor != nil {
                Button("Load more tools") { Task { await store.refreshInventory(reset: false) } }
                    .buttonStyle(.plain)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(OutpostTokens.accent)
                    .accessibilityIdentifier("tools.loadMore")
            }
        }
    }

    private var filtersEmpty: Bool { !toolFilter.trimmingCharacters(in: .whitespaces).isEmpty }

    private var filteredInventory: [Asset] {
        let query = toolFilter.trimmingCharacters(in: .whitespaces).lowercased()
        guard !query.isEmpty else { return store.snapshot.inventory }
        return store.snapshot.inventory.filter {
            $0.canonicalName.lowercased().contains(query)
                || ($0.ecosystem?.lowercased().contains(query) ?? false)
                || $0.kind.value.rawValue.contains(query)
        }
    }

    @ViewBuilder
    private var activityContent: some View {
        if store.snapshot.activity.isEmpty {
            EmptyStateView(title: "No activity yet", message: "Scans and finding transitions will appear here.")
        } else {
            ForEach(store.snapshot.activity) { entry in
                Button {
                    onOpenActivity(entry)
                } label: {
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(entry.kindDisplay)
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(OutpostTokens.textPrimary)
                                Spacer()
                                Text(RelativeDateTimeFormatter.outpostRelative(entry.timestamp.date))
                                    .font(.system(size: 11))
                                    .foregroundStyle(OutpostTokens.textSecondary)
                            }
                            Text(entry.sanitizedSummary)
                                .font(.system(size: 12))
                                .foregroundStyle(OutpostTokens.textSecondary)
                                .lineLimit(3)
                        }
                        .padding(.vertical, 6)
                        .accessibilityElement(children: .combine)
                        Image(systemName: "chevron.right")
                            .foregroundStyle(OutpostTokens.textSecondary)
                            .accessibilityHidden(true)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .focusable()
                .accessibilityLabel("\(entry.kindDisplay), \(RelativeDateTimeFormatter.outpostAbsolute(entry.timestamp.date))")
                .accessibilityHint("Open activity details")
                .accessibilityIdentifier("activity.row.\(entry.id)")
            }
        }
    }

    private var footer: some View {
        HStack(spacing: 10) {
            Button { onOpenSettings() } label: {
                Image(systemName: "gearshape")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(OutpostTokens.textSecondary)
            }
            .buttonStyle(.plain)
            .keyboardShortcut(",", modifiers: .command)
            .accessibilityLabel("Settings")
            .accessibilityIdentifier("popover.settings")

            if let scan = store.snapshot.status?.scan, let ended = scan.endedAt?.date {
                Text("Last scan · \(RelativeDateTimeFormatter.outpostRelative(ended))")
                    .font(.system(size: 12))
                    .foregroundStyle(OutpostTokens.textSecondary)
                    .help(RelativeDateTimeFormatter.outpostAbsolute(ended))
            } else if store.isConnected && !store.isScanning {
                Text("No scan yet")
                    .font(.system(size: 12))
                    .foregroundStyle(OutpostTokens.textSecondary)
            } else if !store.isConnected {
                Text("Status unknown")
                    .font(.system(size: 12))
                    .foregroundStyle(OutpostTokens.textSecondary)
            }

            Spacer()

            if snapshotMode {
                Image(systemName: "ellipsis")
                    .foregroundStyle(OutpostTokens.textSecondary)
                    .accessibilityHidden(true)
            } else {
                Menu {
                    Button("Agents") { store.category = .agents }
                        .accessibilityIdentifier("category.agents")
                    Button("Tools") { store.category = .tools }
                        .accessibilityIdentifier("category.tools")
                    Button(store.paused ? "Resume monitoring" : "Pause monitoring") {
                        Task { _ = await store.setSetting(key: "paused", boolValue: !store.paused) }
                    }
                    .accessibilityIdentifier("popover.pauseResume")
                    Button("Diagnostics") { onOpenSettings() }
                    Button("Quit Outpost interface") { onQuitUI() }
                        .accessibilityIdentifier("popover.quitUI")
                } label: {
                    Image(systemName: "ellipsis")
                        .foregroundStyle(OutpostTokens.textSecondary)
                }
                .menuStyle(.borderlessButton)
                .accessibilityIdentifier("popover.more")
            }

            Button {
                Task { await store.scanNow() }
            } label: {
                if store.pendingActions.contains("scan.start") || store.isScanning {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("Scanning…")
                    }
                } else {
                    Label("Recheck", systemImage: "arrow.clockwise")
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .keyboardShortcut("r", modifiers: .command)
            .disabled(!store.isConnected || store.isScanning || store.pendingActions.contains("scan.start"))
            .accessibilityIdentifier("overview.scan")
        }
        .padding(.horizontal, 18)
        .padding(.top, 8)
        .padding(.bottom, 14)
    }
}

/// MenuBarExtra can leave the previous application active. Scope key routing
/// to this panel and discard the local monitor when it leaves the screen.
private struct PopoverWindowAccess: NSViewRepresentable {
    var moveFocus: (Bool) -> Bool
    final class Anchor: NSView {
        var moveFocus: ((Bool) -> Bool)?
        private var monitor: Any?
        private static func statusButton() -> NSStatusBarButton? {
            // Outpost has exactly one status item. Do not target another
            // window's controls when no unique status button is available.
            var views = NSApp.windows.compactMap(\.contentView)
            var buttons: [NSStatusBarButton] = []
            while let view = views.popLast() {
                if let button = view as? NSStatusBarButton { buttons.append(button) }
                views.append(contentsOf: view.subviews)
            }
            return buttons.count == 1 ? buttons.first : nil
        }
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let monitor { NSEvent.removeMonitor(monitor); self.monitor = nil }
            guard let window else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak window, weak self] event in
                guard let window, window.isVisible, event.window === window,
                      event.modifierFlags.intersection([.command, .control, .option]).isEmpty else { return event }
                switch event.keyCode {
                case 53:
                    // Closing the window directly leaves MenuBarExtra's toggle
                    // selected and consumes the next click. Use its own button.
                    if let button = Self.statusButton() {
                        button.performClick(nil)
                    } else {
                        window.cancelOperation(nil)
                    }
                case 48:
                    if self?.moveFocus?(event.modifierFlags.contains(.shift)) == true { return nil }
                    if event.modifierFlags.contains(.shift) { window.selectPreviousKeyView(nil) }
                    else { window.selectNextKeyView(nil) }
                default: return event
                }
                return nil
            }
        }
    }
    func makeNSView(context: Context) -> Anchor { Anchor() }
    func updateNSView(_ view: Anchor, context: Context) { view.moveFocus = moveFocus }
}
