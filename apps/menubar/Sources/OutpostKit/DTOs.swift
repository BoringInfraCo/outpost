import Foundation

// Codable mirrors of the Rust daemon's versioned DTOs (protocol v1).
// Field names follow serde snake_case on the wire. Every enum tolerates
// unknown values (see LossyEnum) so a newer daemon cannot crash this client;
// unknown meanings are displayed as "unknown", never guessed.

public enum Severity: String, Codable, UnknownRepresentable, Comparable, Sendable {
    case critical, high, medium, low, info, unknown
    public static var unknownValue: Severity { .unknown }

    /// Sort order matching outpost-core `Severity::rank` (unknown last) plus
    /// a client-only `.unranked` never produced by the wire.
    public var rank: Int {
        switch self {
        case .critical: return 0
        case .high: return 1
        case .medium: return 2
        case .low: return 3
        case .info: return 4
        case .unknown: return 5
        }
    }

    public var isActionable: Bool {
        switch self { case .critical, .high, .medium: return true; default: return false }
    }

    public var displayName: String { rawValue.capitalized }

    public static func < (lhs: Severity, rhs: Severity) -> Bool { lhs.rank < rhs.rank }
}

public typealias LossySeverity = LossyEnum<Severity>

public enum Confidence: String, Codable, UnknownRepresentable, Sendable {
    case high, medium, low, unknown
    public static var unknownValue: Confidence { .unknown }
    public var displayName: String { rawValue.capitalized }
}

public enum FindingLifecycle: String, Codable, UnknownRepresentable, Sendable {
    case open, acknowledged, suppressed, resolved, unknown
    public static var unknownValue: FindingLifecycle { .unknown }
}

public enum CoverageStatus: String, Codable, UnknownRepresentable, Sendable {
    case complete, partial, denied, unsupported, error, skipped, unknown
    public static var unknownValue: CoverageStatus { .unknown }
    public var isComplete: Bool { self == .complete }
    public var displayName: String { self == .error ? "Failed" : rawValue.capitalized }
}

public enum AssetKind: String, Codable, UnknownRepresentable, Sendable {
    case tool, runtime, package, `extension`, agent, mcpServer = "mcp_server", system, unknown
    public static var unknownValue: AssetKind { .unknown }
    public var displayName: String { rawValue.capitalized }
}

public enum ActivityKind: String, Codable, UnknownRepresentable, Sendable {
    case scanCompleted = "scan_completed"
    case scanPartial = "scan_partial"
    case findingOpened = "finding_opened"
    case findingAcknowledged = "finding_acknowledged"
    case findingSuppressed = "finding_suppressed"
    case findingResolved = "finding_resolved"
    case settingChanged = "setting_changed"
    case daemonStarted = "daemon_started"
    case daemonStopped = "daemon_stopped"
    case unknown
    public static var unknownValue: ActivityKind { .unknown }
}

/// One collector's coverage row (`by_collector` entries in status.get and
/// scan.get coverage arrays).
public struct CollectorCoverage: Codable, Equatable, Sendable, Identifiable {
    public var collectorId: String
    public var status: LossyEnum<CoverageStatus>
    public var scope: String
    public var reasonCode: String?
    public var id: String { collectorId }

    enum CodingKeys: String, CodingKey {
        case collectorId = "collector_id"
        case status, scope
        case reasonCode = "reason_code"
    }
}

/// status.get coverage object: a collector-keyed map plus `by_collector`.
/// The client reads `by_collector` only; map keys are ignored.
public struct CoverageMap: Codable, Equatable, Sendable {
    public var byCollector: [CollectorCoverage]
    enum CodingKeys: String, CodingKey { case byCollector = "by_collector" }

    public init(byCollector: [CollectorCoverage]) {
        self.byCollector = byCollector
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.byCollector = try c.decodeIfPresent([CollectorCoverage].self, forKey: .byCollector) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(byCollector, forKey: .byCollector)
    }

    public var summary: String {
        Dictionary(grouping: incomplete, by: { $0.status.value.displayName.lowercased() })
            .map { "\($0.value.count) \($0.key)" }.sorted().joined(separator: ", ")
    }
    public var completeCount: Int { byCollector.filter { $0.status.value.isComplete }.count }
    public var totalCount: Int { byCollector.count }
    public var incomplete: [CollectorCoverage] { byCollector.filter { !$0.status.value.isComplete } }
}

public struct ScanSummary: Codable, Equatable, Sendable {
    public var id: String
    public var scanId: String?
    public var state: String
    public var generation: UInt64
    public var trigger: String
    public var startedAt: FlexibleDate
    public var endedAt: FlexibleDate?
    public var collectorCount: Int
    public var completedCollectors: Int

    enum CodingKeys: String, CodingKey {
        case id, state, generation, trigger
        case scanId = "scan_id"
        case startedAt = "started_at"
        case endedAt = "ended_at"
        case collectorCount = "collector_count"
        case completedCollectors = "completed_collectors"
    }

    public var isRunning: Bool { state == "running" || state == "queued" }
    public var progressPercent: Int? {
        guard state == "running", collectorCount > 0,
              (0...collectorCount).contains(completedCollectors) else { return nil }
        return Int(Double(completedCollectors) * 100 / Double(collectorCount))
    }
}

extension ScanSummary {
    public init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        id = try fields.decode(String.self, forKey: .id)
        scanId = try fields.decodeIfPresent(String.self, forKey: .scanId)
        state = try fields.decode(String.self, forKey: .state)
        generation = try fields.decode(UInt64.self, forKey: .generation)
        trigger = try fields.decode(String.self, forKey: .trigger)
        startedAt = try fields.decode(FlexibleDate.self, forKey: .startedAt)
        endedAt = try fields.decodeIfPresent(FlexibleDate.self, forKey: .endedAt)
        // Never manufacture "0 of N" when the running scan has no counters.
        if state == "running" {
            let total = try fields.decodeIfPresent(Int.self, forKey: .collectorCount)
            let finished = try fields.decodeIfPresent(Int.self, forKey: .completedCollectors)
            collectorCount = finished == nil ? 0 : total ?? 0
            completedCollectors = total == nil ? 0 : finished ?? 0
        } else {
            collectorCount = try fields.decode(Int.self, forKey: .collectorCount)
            completedCollectors = try fields.decode(Int.self, forKey: .completedCollectors)
        }
    }
}

public struct IntelSourceStatus: Codable, Equatable, Sendable {
    public var source: String
    public var status: String
    public var fetchedAt: FlexibleDate?
    public var recordCount: Int
    public var staleAfter: FlexibleDate?
    public var stale: Bool
    public var lastError: String?

    enum CodingKeys: String, CodingKey {
        case source, status, stale
        case fetchedAt = "fetched_at"
        case recordCount = "record_count"
        case staleAfter = "stale_after"
        case lastError = "last_error"
    }
}

public struct IntelStatus: Codable, Equatable, Sendable {
    public var mode: String
    public var lastRefresh: FlexibleDate?
    public var sources: [IntelSourceStatus]

    enum CodingKeys: String, CodingKey {
        case mode, sources
        case lastRefresh = "last_refresh"
    }

    public var displayText: String {
        switch mode {
        case "offline": return "Intel: offline"
        case "stale": return "Intel: stale"
        default: return "Intel: \(mode)"
        }
    }
}

public struct StatusCounts: Codable, Equatable, Sendable {
    public var findings: Int
    public var total: Int
    public var severity: [String:Int]?
    public var acknowledged: Int?
    public var suppressed: Int?
    public var resolved: Int?
    public var actionable: Int
    public var open: Int
}

/// Result payload of `status.get`.
public struct StatusResult: Codable, Equatable, Sendable {
    public var statusContract: Int?
    public var daemonVersion: String?
    public var daemon: String
    public var generation: UInt64
    public var scan: ScanSummary?
    public var coverage: CoverageMap
    public var counts: StatusCounts
    public var intel: IntelStatus?
    public var intelFreshness: String?
    public var paused: Bool
    public var backgroundMonitoring: Bool
    public var onboardingCompleted: Bool
    public var firstRun: Bool
    public var serviceMode: String?
    public var backgroundStatus: String?

    enum CodingKeys: String, CodingKey {
        case statusContract = "status_contract"
        case daemonVersion = "daemon_version"
        case daemon, generation, scan, coverage, counts, intel, paused
        case intelFreshness = "intel_freshness"
        case backgroundMonitoring = "background_monitoring"
        case onboardingCompleted = "onboarding_completed"
        case firstRun = "first_run"
        case serviceMode = "service_mode"
        case backgroundStatus = "background_status"
    }
}

// MARK: - Findings

/// One `findings.list` item: flattened FindingSummary + list fields.
public struct FindingListItem: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var fingerprint: String
    public var ruleId: String
    public var ruleVersion: Int
    public var assetId: String?
    public var severity: LossyEnum<Severity>
    public var confidence: LossyEnum<Confidence>
    public var lifecycle: LossyEnum<FindingLifecycle>
    public var coverageStatus: LossyEnum<CoverageStatus>
    public var title: String
    public var lastSeen: FlexibleDate
    public var summary: String
    public var guidanceId: String?
    public var firstSeen: FlexibleDate
    public var acknowledgementReason: String?
    public var suppressionReason: String?
    public var suppressionUntil: FlexibleDate?
    public var resolvedAt: FlexibleDate?
    public var resolvedReason: String?

    enum CodingKeys: String, CodingKey {
        case id, fingerprint, severity, confidence, lifecycle, title, summary
        case ruleId = "rule_id"
        case ruleVersion = "rule_version"
        case assetId = "asset_id"
        case coverageStatus = "coverage_status"
        case lastSeen = "last_seen"
        case guidanceId = "guidance_id"
        case firstSeen = "first_seen"
        case acknowledgementReason = "acknowledgement_reason"
        case suppressionReason = "suppression_reason"
        case suppressionUntil = "suppression_until"
        case resolvedAt = "resolved_at"
        case resolvedReason = "resolved_reason"
    }

    public var severityValue: Severity { severity.value }
}

/// Full finding (nested `finding` object in findings.get).
public struct Finding: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var fingerprint: String
    public var ruleId: String
    public var ruleVersion: Int
    public var assetId: String?
    public var severity: LossyEnum<Severity>
    public var confidence: LossyEnum<Confidence>
    public var lifecycle: LossyEnum<FindingLifecycle>
    public var coverageStatus: LossyEnum<CoverageStatus>
    public var title: String
    public var summary: String
    public var evidenceRefs: [String]
    public var guidanceId: String?
    public var firstSeen: FlexibleDate
    public var lastSeen: FlexibleDate
    public var lastVerifiedAt: FlexibleDate?
    public var suppressionUntil: FlexibleDate?
    public var acknowledgementReason: String?
    public var suppressionReason: String?
    public var resolvedAt: FlexibleDate?
    public var resolvedReason: String?

    enum CodingKeys: String, CodingKey {
        case id, fingerprint, severity, confidence, lifecycle, title, summary
        case ruleId = "rule_id"
        case ruleVersion = "rule_version"
        case assetId = "asset_id"
        case coverageStatus = "coverage_status"
        case evidenceRefs = "evidence_refs"
        case guidanceId = "guidance_id"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
        case lastVerifiedAt = "last_verified_at"
        case suppressionUntil = "suppression_until"
        case acknowledgementReason = "acknowledgement_reason"
        case suppressionReason = "suppression_reason"
        case resolvedAt = "resolved_at"
        case resolvedReason = "resolved_reason"
    }
}

public struct Guidance: Codable, Equatable, Sendable {
    public var id: String
    public var title: String
    public var summary: String
    public var steps: [String]
    public var prerequisites: [String]
    public var risks: [String]
}

public struct FindingHistoryEntry: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var findingId: String
    public var scanId: String?
    public var lifecycle: LossyEnum<FindingLifecycle>
    public var coverageStatus: LossyEnum<CoverageStatus>
    public var severity: LossyEnum<Severity>
    public var confidence: LossyEnum<Confidence>
    public var title: String
    public var summary: String
    public var evidenceRefs: [String]
    public var reason: String?
    public var observedAt: FlexibleDate

    enum CodingKeys: String, CodingKey {
        case id, lifecycle, severity, confidence, title, summary, reason
        case findingId = "finding_id"
        case scanId = "scan_id"
        case coverageStatus = "coverage_status"
        case evidenceRefs = "evidence_refs"
        case observedAt = "observed_at"
    }
}

/// Result payload of `findings.get` (flat fields + nested finding/guidance/history).
public struct FindingDetailResult: Codable, Equatable, Sendable {
    /// Local provenance from the IPC envelope, never taken from evidence.
    public var responseGeneration: UInt64?
    enum CodingKeys: String, CodingKey { case finding, guidance, history }
    public var finding: Finding
    public var guidance: Guidance?
    public var history: [FindingHistoryEntry]
}

public struct Page<T: Codable & Equatable & Sendable>: Codable, Equatable, Sendable where T: Codable {
    public var responseGeneration: UInt64?
    public var items: [T]
    public var nextCursor: String?
    enum CodingKeys: String, CodingKey {
        case items
        case nextCursor = "next_cursor"
    }
}

// MARK: - Inventory / agents / activity

public struct Asset: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var kind: LossyEnum<AssetKind>
    public var ecosystem: String?
    public var canonicalName: String
    public var version: String?
    public var source: String
    public var locationLabel: String
    public var firstSeen: FlexibleDate
    public var lastSeen: FlexibleDate
    public var confidence: LossyEnum<Confidence>

    enum CodingKeys: String, CodingKey {
        case id, kind, ecosystem, version, source, confidence
        case canonicalName = "canonical_name"
        case locationLabel = "location_label"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
    }

    public var versionDisplay: String { version ?? "unknown version" }
}

public struct McpServer: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var agentId: String
    public var family: String
    public var label: String
    public var transport: String
    public var firstSeen: FlexibleDate
    public var lastSeen: FlexibleDate
    public var reviewed: Bool
    public var reviewedAt: FlexibleDate?

    enum CodingKeys: String, CodingKey {
        case id, family, label, transport, reviewed
        case agentId = "agent_id"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
        case reviewedAt = "reviewed_at"
    }
}

public struct AgentView: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var family: String
    public var sourceLabel: String
    public var adapterStatus: String
    public var confidence: LossyEnum<Confidence>
    public var permissionMode: String
    public var firstSeen: FlexibleDate
    public var lastSeen: FlexibleDate
    public var mcpServers: [McpServer]

    enum CodingKeys: String, CodingKey {
        case id, family, confidence
        case sourceLabel = "source_label"
        case adapterStatus = "adapter_status"
        case permissionMode = "permission_mode"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
        case mcpServers = "mcp_servers"
    }
}

public struct AgentsResult: Codable, Equatable, Sendable {
    public var agents: [AgentView]
    public var nextCursor: String?
    enum CodingKeys: String, CodingKey {
        case agents
        case nextCursor = "next_cursor"
    }
}

public struct Activity: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var kind: LossyEnum<ActivityKind>
    public var timestamp: FlexibleDate
    public var relatedId: String?
    public var sanitizedSummary: String

    enum CodingKeys: String, CodingKey {
        case id, kind, timestamp
        case relatedId = "related_id"
        case sanitizedSummary = "sanitized_summary"
    }

    public var kindDisplay: String {
        switch kind.value {
        case .scanCompleted: return "Scan completed"
        case .scanPartial: return "Scan partial"
        case .findingOpened: return "Finding opened"
        case .findingAcknowledged: return "Finding acknowledged"
        case .findingSuppressed: return "Finding suppressed"
        case .findingResolved: return "Finding resolved"
        case .settingChanged: return "Setting changed"
        case .daemonStarted: return "Daemon started"
        case .daemonStopped: return "Daemon stopped"
        case .unknown: return "Activity"
        }
    }
}

// MARK: - Settings / intel / diagnostics / actions

/// Typed allowlisted settings (wire keys mirror outpost-storage constants).
public struct OutpostSettings: Equatable, Sendable {
    public var backgroundMonitoring: Bool = false
    public var paused: Bool = false
    public var notifications: Bool = false
    public var advisoryUpdates: Bool = false
    public var packageLookupConsent: Bool = false
    public var dataRetentionDays: Int = 30
    public var onboardingCompleted: Bool = false

    public init(decoding map: [String: JSONValue]) {
        backgroundMonitoring = map["background_monitoring"]?.boolValue ?? false
        paused = map["paused"]?.boolValue ?? false
        notifications = map["notifications"]?.boolValue ?? false
        advisoryUpdates = map["advisory_updates"]?.boolValue ?? false
        packageLookupConsent = map["package_lookup_consent"]?.boolValue ?? false
        dataRetentionDays = Int(map["data_retention_days"]?.intValue ?? 30)
        onboardingCompleted = map["onboarding_completed"]?.boolValue ?? false
    }

    public init() {}
}

public struct SettingsResult: Codable, Equatable, Sendable {
    public var settings: [String: JSONValue]
    public func decoded() -> OutpostSettings { OutpostSettings(decoding: settings) }
}

public struct SettingsUpdateResult: Codable, Equatable, Sendable {
    public var key: String
    public var value: JSONValue
    public var settings: [String: JSONValue]
    public func decoded() -> OutpostSettings { OutpostSettings(decoding: settings) }
}

public struct StartScanResult: Codable, Equatable, Sendable {
    public var scanId: String
    public var state: String
    public var generation: UInt64
    public var coalesced: Bool
    enum CodingKeys: String, CodingKey {
        case state, generation, coalesced
        case scanId = "scan_id"
    }
}

public struct RecheckResult: Codable, Equatable, Sendable {
    public var findingId: String
    public var scanId: String
    public var state: String
    public var generation: UInt64
    public var coalesced: Bool
    enum CodingKeys: String, CodingKey {
        case state, generation, coalesced
        case findingId = "finding_id"
        case scanId = "scan_id"
    }
}

public struct AckResult: Codable, Equatable, Sendable {
    public var findingId: String
    public var lifecycle: String
    enum CodingKeys: String, CodingKey {
        case lifecycle
        case findingId = "finding_id"
    }
}

public struct SuppressResult: Codable, Equatable, Sendable {
    public var findingId: String
    public var lifecycle: String
    public var suppressionUntil: String?
    enum CodingKeys: String, CodingKey {
        case lifecycle
        case findingId = "finding_id"
        case suppressionUntil = "suppression_until"
    }
}

public struct ServerReviewResult: Codable, Equatable, Sendable {
    public var serverId: String
    public var reviewed: Bool
    public var reviewedAt: String?
    enum CodingKeys: String, CodingKey {
        case reviewed
        case serverId = "server_id"
        case reviewedAt = "reviewed_at"
    }
}

public struct UnsupportedCollector: Codable, Equatable, Sendable {
    public var id: String
    public var reason: String
    public var status: String
}

/// Result payload of `diagnostics.get` (daemon-built; fields beyond the
/// storage Diagnostics struct are additive, hence optional-tolerant).
public struct DiagnosticsResult: Codable, Equatable, Sendable {
    public var schemaVersion: Int?
    public var generation: UInt64?
    public var lastGeneration: UInt64?
    public var scansCount: Int?
    public var findingsCount: Int?
    public var assetsCount: Int?
    public var advisoriesCount: Int?
    public var quickCheckOk: Bool
    public var daemon: String?
    public var paused: Bool?
    public var intelMode: String?
    public var backgroundStatus: String?
    public var serviceMode: String?
    public var bundledApp: Bool?
    public var scanActive: Bool?
    public var lastScan: String?
    public var collectors: [String]
    public var rules: [String]
    public var unsupportedCollectors: [UnsupportedCollector]

    enum CodingKeys: String, CodingKey {
        case daemon, paused, collectors, rules
        case schemaVersion = "schema_version"
        case generation, lastGeneration = "last_generation"
        case scansCount = "scans_count"
        case findingsCount = "findings_count"
        case assetsCount = "assets_count"
        case advisoriesCount = "advisories_count"
        case quickCheckOk = "quick_check_ok"
        case intelMode = "intel_mode"
        case backgroundStatus = "background_status"
        case serviceMode = "service_mode"
        case bundledApp = "bundled_app"
        case scanActive = "scan_active"
        case lastScan = "last_scan"
        case unsupportedCollectors = "unsupported_collectors"
    }

    public init(
        schemaVersion: Int?, generation: UInt64?, lastGeneration: UInt64?, scansCount: Int?,
        findingsCount: Int?, assetsCount: Int?, advisoriesCount: Int?, quickCheckOk: Bool,
        daemon: String?, paused: Bool?, intelMode: String?, backgroundStatus: String?,
        serviceMode: String?, bundledApp: Bool?, scanActive: Bool?, lastScan: String?,
        collectors: [String], rules: [String], unsupportedCollectors: [UnsupportedCollector]
    ) {
        self.schemaVersion = schemaVersion
        self.generation = generation
        self.lastGeneration = lastGeneration
        self.scansCount = scansCount
        self.findingsCount = findingsCount
        self.assetsCount = assetsCount
        self.advisoriesCount = advisoriesCount
        self.quickCheckOk = quickCheckOk
        self.daemon = daemon
        self.paused = paused
        self.intelMode = intelMode
        self.backgroundStatus = backgroundStatus
        self.serviceMode = serviceMode
        self.bundledApp = bundledApp
        self.scanActive = scanActive
        self.lastScan = lastScan
        self.collectors = collectors
        self.rules = rules
        self.unsupportedCollectors = unsupportedCollectors
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try c.decodeIfPresent(Int.self, forKey: .schemaVersion)
        generation = try c.decodeIfPresent(UInt64.self, forKey: .generation)
        lastGeneration = try c.decodeIfPresent(UInt64.self, forKey: .lastGeneration)
        scansCount = try c.decodeIfPresent(Int.self, forKey: .scansCount)
        findingsCount = try c.decodeIfPresent(Int.self, forKey: .findingsCount)
        assetsCount = try c.decodeIfPresent(Int.self, forKey: .assetsCount)
        advisoriesCount = try c.decodeIfPresent(Int.self, forKey: .advisoriesCount)
        quickCheckOk = try c.decodeIfPresent(Bool.self, forKey: .quickCheckOk) ?? false
        daemon = try c.decodeIfPresent(String.self, forKey: .daemon)
        paused = try c.decodeIfPresent(Bool.self, forKey: .paused)
        intelMode = try c.decodeIfPresent(String.self, forKey: .intelMode)
        backgroundStatus = try c.decodeIfPresent(String.self, forKey: .backgroundStatus)
        serviceMode = try c.decodeIfPresent(String.self, forKey: .serviceMode)
        bundledApp = try c.decodeIfPresent(Bool.self, forKey: .bundledApp)
        scanActive = try c.decodeIfPresent(Bool.self, forKey: .scanActive)
        lastScan = try c.decodeIfPresent(String.self, forKey: .lastScan)
        collectors = try c.decodeIfPresent([String].self, forKey: .collectors) ?? []
        rules = try c.decodeIfPresent([String].self, forKey: .rules) ?? []
        unsupportedCollectors = try c.decodeIfPresent([UnsupportedCollector].self, forKey: .unsupportedCollectors) ?? []
    }
}

/// Suppression reasons accepted by the daemon (outpost-storage SUPPRESSION_REASONS).
public enum SuppressionReason: String, Sendable, CaseIterable {
    case acceptedRisk = "accepted_risk"
    case notApplicable = "not_applicable"
    case temporaryMitigation = "temporary_mitigation"
    case compensatingControl = "compensating_control"

    public var displayName: String {
        switch self {
        case .acceptedRisk: return "Accepted risk"
        case .notApplicable: return "Not applicable"
        case .temporaryMitigation: return "Temporary mitigation"
        case .compensatingControl: return "Compensating control"
        }
    }
}
