import Foundation

/// Synthetic fixture API for the R0 spike and snapshot tests. Enabled only
/// via `OUTPOST_MENUBAR_FIXTURE=1`; the UI shows a fixture watermark and no
/// fixture value ever comes from a real scan. Scenes mirror the states the
/// real store must render: partial coverage (one denied collector), a high
/// finding, a medium finding, an unknown-version tool.
public struct FixtureOutpostAPI: OutpostAPI {
    public init() {}

    public static let fixtureFindingHighId = "00000000-0000-4000-8000-0000000000aa"
    public static let fixtureFindingMediumId = "00000000-0000-4000-8000-0000000000bb"

    private static func date(minutesAgo: Int) -> FlexibleDate {
        FlexibleDate(Date().addingTimeInterval(Double(-minutesAgo * 60)))
    }

    private var fixtureStatus: StatusResult {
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
                collectorCount: 11,
                completedCollectors: 9
            ),
            coverage: CoverageMap(byCollector: [
                CollectorCoverage(collectorId: "sys.posture", status: LossyEnum(.complete), scope: "os.version,filevault,gatekeeper", reasonCode: nil),
                CollectorCoverage(collectorId: "dev.homebrew", status: LossyEnum(.complete), scope: "homebrew.cellar,caskroom", reasonCode: nil),
                CollectorCoverage(collectorId: "dev.node", status: LossyEnum(.complete), scope: "node.runtime,npm.global", reasonCode: nil),
                CollectorCoverage(collectorId: "agent.config", status: LossyEnum(.partial), scope: "codex.config,claude.settings", reasonCode: "opencode_config_unknown"),
                CollectorCoverage(collectorId: "cred.metadata", status: LossyEnum(.denied), scope: "credential.env_metadata", reasonCode: "permission_denied"),
                CollectorCoverage(collectorId: "sys.apps", status: LossyEnum(.unsupported), scope: "apps.bundle", reasonCode: "osquery_unavailable"),
            ]),
            counts: StatusCounts(findings: 2, total: 2, severity: ["high":1,"medium":1], actionable: 2, open: 2),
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

    private var fixtureFindings: [FindingListItem] {
        [
            FindingListItem(
                id: Self.fixtureFindingHighId, fingerprint: "fixture-fp-1", ruleId: "agent.permission.permissive",
                ruleVersion: 1, assetId: nil, severity: LossyEnum(.high), confidence: LossyEnum(.high),
                lifecycle: LossyEnum(.open), coverageStatus: LossyEnum(.complete),
                title: "Declared agent permissions are unrestricted",
                lastSeen: Self.date(minutesAgo: 2),
                summary: "A supported agent client explicitly declares an unrestricted permission mode. This describes declared configuration only, not the effective sandbox.",
                guidanceId: "review_agent_permissions",
                firstSeen: Self.date(minutesAgo: 60), acknowledgementReason: nil,
                suppressionReason: nil, suppressionUntil: nil, resolvedAt: nil, resolvedReason: nil
            ),
            FindingListItem(
                id: Self.fixtureFindingMediumId, fingerprint: "fixture-fp-2", ruleId: "credential.env.permissions",
                ruleVersion: 1, assetId: nil, severity: LossyEnum(.medium), confidence: LossyEnum(.high),
                lifecycle: LossyEnum(.open), coverageStatus: LossyEnum(.complete),
                title: "Environment file readable by other users",
                lastSeen: Self.date(minutesAgo: 2),
                summary: "An approved project environment file has group/other read permissions. Contents were not read.",
                guidanceId: "restrict_env_access",
                firstSeen: Self.date(minutesAgo: 120), acknowledgementReason: nil,
                suppressionReason: nil, suppressionUntil: nil, resolvedAt: nil, resolvedReason: nil
            ),
        ]
    }

    public func status() async throws -> StatusResult { fixtureStatus }

    public func scan(id: String) async throws -> ScanSummary {
        guard let scan = fixtureStatus.scan else { throw OutpostIPCError.notFound }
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
        let finding = Finding(
            id: item.id, fingerprint: item.fingerprint, ruleId: item.ruleId, ruleVersion: item.ruleVersion,
            assetId: item.assetId, severity: item.severity, confidence: item.confidence,
            lifecycle: item.lifecycle, coverageStatus: item.coverageStatus, title: item.title,
            summary: item.summary,
            evidenceRefs: ["agent.config:declared_mode=unrestricted", "fixture:synthetic-evidence"],
            guidanceId: item.guidanceId, firstSeen: item.firstSeen, lastSeen: item.lastSeen,
            lastVerifiedAt: nil, suppressionUntil: nil, acknowledgementReason: nil,
            suppressionReason: nil, resolvedAt: nil, resolvedReason: nil
        )
        let guidance = Guidance(
            id: "review_agent_permissions",
            title: "Review declared agent permission mode",
            summary: "An agent client configuration explicitly declares an unrestricted mode.",
            steps: [
                "Open the client configuration file referenced by the evidence source label.",
                "Decide whether unrestricted approvals are appropriate for this workspace.",
                "Apply a safer mode in the client's own settings and recheck in Outpost.",
            ],
            prerequisites: ["Outpost reports declared configuration only, not effective sandbox state."],
            risks: ["An agent may behave differently after permission changes."]
        )
        return FindingDetailResult(finding: finding, guidance: guidance, history: [
            FindingHistoryEntry(
                id: "fixture-history-1", findingId: id, scanId: "00000000-0000-4000-8000-000000000001",
                lifecycle: LossyEnum(.open), coverageStatus: LossyEnum(.complete),
                severity: item.severity, confidence: item.confidence, title: item.title,
                summary: item.summary, evidenceRefs: finding.evidenceRefs, reason: nil,
                observedAt: item.firstSeen
            ),
        ])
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
        let assets = [
            Asset(id: "fixture-asset-1", kind: LossyEnum(.tool), ecosystem: "homebrew", canonicalName: "example-tool",
                  version: "1.4.2", source: "homebrew", locationLabel: "~/example-project",
                  firstSeen: Self.date(minutesAgo: 1440), lastSeen: Self.date(minutesAgo: 2), confidence: LossyEnum(.high)),
            Asset(id: "fixture-asset-2", kind: LossyEnum(.runtime), ecosystem: "node", canonicalName: "node",
                  version: nil, source: "node.runtime", locationLabel: "~/.nvm",
                  firstSeen: Self.date(minutesAgo: 1440), lastSeen: Self.date(minutesAgo: 2), confidence: LossyEnum(.medium)),
        ]
        return Page(items: Array(assets.prefix(limit)), nextCursor: nil)
    }

    public func agents() async throws -> AgentsResult {
        AgentsResult(agents: [
            AgentView(
                id: "fixture-agent-1", family: "codex", sourceLabel: "codex.config",
                adapterStatus: "supported", confidence: LossyEnum(.high),
                permissionMode: "unrestricted (declared)",
                firstSeen: Self.date(minutesAgo: 1440), lastSeen: Self.date(minutesAgo: 2),
                mcpServers: [
                    McpServer(id: "fixture-server-1", agentId: "fixture-agent-1", family: "codex",
                              label: "example-server", transport: "remote",
                              firstSeen: Self.date(minutesAgo: 1440), lastSeen: Self.date(minutesAgo: 2),
                              reviewed: false, reviewedAt: nil),
                ]
            ),
        ], nextCursor: nil)
    }

    public func reviewServer(serverId: String, reviewed: Bool) async throws -> ServerReviewResult {
        ServerReviewResult(serverId: serverId, reviewed: reviewed, reviewedAt: FlexibleDate.format(Date()))
    }

    public func activityList(kind: String?, cursor: String?, limit: Int) async throws -> Page<Activity> {
        Page(items: [
            Activity(id: "fixture-activity-1", kind: LossyEnum(.scanPartial), timestamp: Self.date(minutesAgo: 2),
                     relatedId: "00000000-0000-4000-8000-000000000001",
                     sanitizedSummary: "Scan completed with partial coverage (9 of 11 collectors complete)."),
            Activity(id: "fixture-activity-2", kind: LossyEnum(.findingOpened), timestamp: Self.date(minutesAgo: 2),
                     relatedId: Self.fixtureFindingHighId,
                     sanitizedSummary: "High-severity finding opened: declared agent permissions."),
        ], nextCursor: nil)
    }

    public func settings() async throws -> OutpostSettings { OutpostSettings() }

    public func updateSetting(key: String, value: JSONValue) async throws -> OutpostSettings {
        var s = OutpostSettings()
        s.paused = key == "paused" ? (value.boolValue ?? false) : false
        return s
    }

    public func intelStatus() async throws -> IntelStatus {
        IntelStatus(mode: "offline", lastRefresh: nil, sources: [])
    }

    public func updateIntel(source: String) async throws -> JSONValue { .object(["status": .string("updated")]) }

    public func diagnostics() async throws -> DiagnosticsResult {
        DiagnosticsResult(
            schemaVersion: 3, generation: 7, lastGeneration: 7, scansCount: 3, findingsCount: 2,
            assetsCount: 2, advisoriesCount: 0, quickCheckOk: true, daemon: "running", paused: false,
            intelMode: "offline", backgroundStatus: "not_found", serviceMode: "session", bundledApp: false,
            scanActive: false, lastScan: "partial",
            collectors: ["sys.posture", "dev.homebrew"], rules: ["agent.permission.permissive"],
            unsupportedCollectors: []
        )
    }
}

/// Fixture mode is opt-in via environment only (mirrors the superseded Rune
/// desktop convention); production launches never see synthetic data.
public enum FixtureMode {
    public static func isEnabled(environment: [String: String] = ProcessInfo.processInfo.environment) -> Bool {
        environment["OUTPOST_MENUBAR_FIXTURE"] == "1"
    }

    public static func makeAPI(environment: [String: String] = ProcessInfo.processInfo.environment) -> any OutpostAPI {
        if isEnabled(environment: environment) {
            return FixtureOutpostAPI()
        }
        return IPCOutpostAPI(socketPath: IPCClient.defaultSocketPath(environment: environment))
    }
}
