import Foundation

/// Screenshot-comparison fixture. Used only by previews, tests and the
/// snapshot harness. Production launches never construct this type.
public struct VisualFixtureOutpostAPI: OutpostAPI {
    public init() {}

    public static let nodeFindingId = "00000000-0000-4000-8000-000000000101"
    public static let editorFindingId = "00000000-0000-4000-8000-000000000102"
    public static let coverageFindingId = "00000000-0000-4000-8000-000000000103"

    private static func date(minutesAgo: Int) -> FlexibleDate {
        FlexibleDate(Date().addingTimeInterval(Double(-minutesAgo * 60)))
    }

    private var collectors: [CollectorCoverage] {
        var rows: [CollectorCoverage] = (1...6).map {
            CollectorCoverage(collectorId: "complete.\($0)", status: LossyEnum(.complete), scope: "fixture", reasonCode: nil)
        }
        rows += (1...5).map {
            CollectorCoverage(collectorId: "partial.\($0)", status: LossyEnum(.partial), scope: "fixture", reasonCode: "partial")
        }
        rows.append(CollectorCoverage(collectorId: "skipped.1", status: LossyEnum(.skipped), scope: "fixture", reasonCode: "skipped"))
        return rows
    }

    private var fixtureFindings: [FindingListItem] {
        [
            item(id: Self.nodeFindingId, ruleId: "toolchain.node.outdated", title: "Outdated Node.js version", summary: "One of your Node.js installations is behind the current patch release for its version.", severity: .low, minutesAgo: 2),
            item(id: Self.editorFindingId, ruleId: "editor.extension.vscode", title: "New editor extension", summary: "A Visual Studio Code extension was observed.", severity: .info, minutesAgo: 3),
            item(id: Self.coverageFindingId, ruleId: "coverage.scan.uv", title: "Multiple uv installations", summary: "More than one uv installation was observed in Python tools.", severity: .low, minutesAgo: 4),
        ]
    }

    private func item(id: String, ruleId: String, title: String, summary: String, severity: Severity, minutesAgo: Int) -> FindingListItem {
        FindingListItem(
            id: id, fingerprint: id, ruleId: ruleId, ruleVersion: 1, assetId: nil,
            severity: LossyEnum(severity), confidence: LossyEnum(.high),
            lifecycle: LossyEnum(.open), coverageStatus: LossyEnum(.complete),
            title: title, lastSeen: Self.date(minutesAgo: minutesAgo), summary: summary,
            guidanceId: "visual-guidance", firstSeen: Self.date(minutesAgo: 30),
            acknowledgementReason: nil, suppressionReason: nil, suppressionUntil: nil,
            resolvedAt: nil, resolvedReason: nil
        )
    }

    public func status() async throws -> StatusResult {
        StatusResult(
            daemon: "running",
            generation: 7,
            scan: ScanSummary(
                id: "00000000-0000-4000-8000-000000000001",
                scanId: "00000000-0000-4000-8000-000000000001",
                state: "partial",
                generation: 7,
                trigger: "manual",
                startedAt: Self.date(minutesAgo: 4),
                endedAt: Self.date(minutesAgo: 2),
                collectorCount: 12,
                completedCollectors: 6
            ),
            coverage: CoverageMap(byCollector: collectors),
            counts: StatusCounts(
                findings: 19, total: 19,
                severity: ["low": 4, "info": 15],
                actionable: 0, open: 19
            ),
            intel: IntelStatus(mode: "offline", lastRefresh: nil, sources: []),
            intelFreshness: "offline",
            paused: false,
            backgroundMonitoring: false,
            onboardingCompleted: true,
            firstRun: false,
            serviceMode: "session",
            backgroundStatus: "not_found"
        )
    }

    public func scan(id: String) async throws -> ScanSummary {
        guard let scan = try await status().scan else { throw OutpostIPCError.notFound }
        return scan
    }

    public func startScan(trigger: String) async throws -> StartScanResult {
        StartScanResult(scanId: "00000000-0000-4000-8000-000000000002", state: "running", generation: 7, coalesced: false)
    }

    public func findingsList(severity: Severity?, state: String?, category: String?, cursor: String?, limit: Int) async throws -> Page<FindingListItem> {
        var items = fixtureFindings
        if let severity { items = items.filter { $0.severityValue == severity } }
        return Page(items: Array(items.prefix(limit)), nextCursor: nil)
    }

    public func finding(id: String) async throws -> FindingDetailResult {
        guard let item = fixtureFindings.first(where: { $0.id == id }) else { throw OutpostIPCError.notFound }
        let evidence: [String]
        if id == Self.nodeFindingId {
            evidence = [
                "installed=v22.14.0",
                "managed_by=nvm",
                "location=~/.nvm/versions/node/v22.14.0",
            ]
        } else {
            evidence = ["fixture:synthetic-evidence"]
        }
        let finding = Finding(
            id: item.id, fingerprint: item.fingerprint, ruleId: item.ruleId, ruleVersion: item.ruleVersion,
            assetId: item.assetId, severity: item.severity, confidence: item.confidence,
            lifecycle: item.lifecycle, coverageStatus: item.coverageStatus, title: item.title,
            summary: item.summary, evidenceRefs: evidence, guidanceId: item.guidanceId,
            firstSeen: item.firstSeen, lastSeen: item.lastSeen, lastVerifiedAt: nil,
            suppressionUntil: nil, acknowledgementReason: nil, suppressionReason: nil,
            resolvedAt: nil, resolvedReason: nil
        )
        let guidance = Guidance(
            id: "visual-guidance",
            title: "What to do next",
            summary: "Check which projects use this version before updating.",
            steps: ["Test each project after the change."],
            prerequisites: [],
            risks: []
        )
        return FindingDetailResult(finding: finding, guidance: guidance, history: [])
    }

    public func recheck(findingId: String) async throws -> RecheckResult {
        RecheckResult(findingId: findingId, scanId: "00000000-0000-4000-8000-000000000002", state: "running", generation: 7, coalesced: false)
    }

    public func acknowledge(findingId: String, reason: String) async throws -> AckResult {
        AckResult(findingId: findingId, lifecycle: "acknowledged")
    }

    public func suppress(findingId: String, reason: String, until: Date) async throws -> SuppressResult {
        SuppressResult(findingId: findingId, lifecycle: "suppressed", suppressionUntil: FlexibleDate.format(until))
    }

    public func inventoryList(kind: String?, ecosystem: String?, cursor: String?, limit: Int) async throws -> Page<Asset> {
        Page(items: [], nextCursor: nil)
    }

    public func agents() async throws -> AgentsResult {
        AgentsResult(agents: [], nextCursor: nil)
    }

    public func reviewServer(serverId: String, reviewed: Bool) async throws -> ServerReviewResult {
        ServerReviewResult(serverId: serverId, reviewed: reviewed, reviewedAt: FlexibleDate.format(Date()))
    }

    public func activityList(kind: String?, cursor: String?, limit: Int) async throws -> Page<Activity> {
        Page(items: [], nextCursor: nil)
    }

    public func settings() async throws -> OutpostSettings { OutpostSettings() }

    public func updateSetting(key: String, value: JSONValue) async throws -> OutpostSettings {
        OutpostSettings()
    }

    public func intelStatus() async throws -> IntelStatus {
        IntelStatus(mode: "offline", lastRefresh: nil, sources: [])
    }

    public func updateIntel(source: String) async throws -> JSONValue { .object(["status": .string("updated")]) }

    public func diagnostics() async throws -> DiagnosticsResult {
        DiagnosticsResult(
            schemaVersion: 3, generation: 7, lastGeneration: 7, scansCount: 1, findingsCount: 19,
            assetsCount: 0, advisoriesCount: 0, quickCheckOk: true, daemon: "running", paused: false,
            intelMode: "offline", backgroundStatus: "not_found", serviceMode: "session", bundledApp: false,
            scanActive: false, lastScan: "partial",
            collectors: collectors.map(\.collectorId), rules: ["toolchain.node.outdated"],
            unsupportedCollectors: []
        )
    }
}
