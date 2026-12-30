import Foundation

/// Typed client boundary injected into the presentation store. The production
/// implementation talks IPC to the Rust daemon; tests use a fake. The UI
/// never shells out to the CLI and never touches SQLite/osquery directly.
public protocol OutpostAPI: Sendable {
    func status() async throws -> StatusResult
    func scan(id: String) async throws -> ScanSummary
    func startScan(trigger: String) async throws -> StartScanResult
    func findingsList(severity: Severity?, state: String?, category: String?, cursor: String?, limit: Int) async throws -> Page<FindingListItem>
    func finding(id: String) async throws -> FindingDetailResult
    func recheck(findingId: String) async throws -> RecheckResult
    func acknowledge(findingId: String, reason: String) async throws -> AckResult
    func suppress(findingId: String, reason: String, until: Date) async throws -> SuppressResult
    func inventoryList(kind: String?, ecosystem: String?, cursor: String?, limit: Int) async throws -> Page<Asset>
    func agents() async throws -> AgentsResult
    func reviewServer(serverId: String, reviewed: Bool) async throws -> ServerReviewResult
    func activityList(kind: String?, cursor: String?, limit: Int) async throws -> Page<Activity>
    func settings() async throws -> OutpostSettings
    func updateSetting(key: String, value: JSONValue) async throws -> OutpostSettings
    func intelStatus() async throws -> IntelStatus
    func updateIntel(source: String) async throws -> JSONValue
    func diagnostics() async throws -> DiagnosticsResult
}

/// Production API over protocol v1. Only allowlisted params are ever sent;
/// optional params are omitted entirely rather than sent as null where the
/// daemon's strict validation would reject unknown shapes.
public struct IPCOutpostAPI: OutpostAPI {
    public var client: IPCClient

    public init(socketPath: String = IPCClient.defaultSocketPath()) {
        self.client = IPCClient(socketPath: socketPath)
    }

    private func call<T: Decodable & Sendable>(_ method: String, _ params: [String: JSONValue] = [:]) async throws -> T {
        try await client.call(method: method, params: params).value
    }

    public func status() async throws -> StatusResult {
        let reply: (value: StatusResult, generation: UInt64?) = try await client.call(method: "status.get")
        let status = reply.value
        guard reply.generation == status.generation, status.statusContract == 2,
              status.daemon == "running", let severity = status.counts.severity,
              severity.allSatisfy({ Severity(rawValue: $0.key) != nil && (0...Int(Int32.max)).contains($0.value) }),
              severity.values.reduce(0,+) == status.counts.open,
              (0...status.counts.open).contains(status.counts.actionable) else {
            throw OutpostIPCError.unsupportedVersion
        }
        if let scan = status.scan, scan.state == "completed" {
            let rows = status.coverage.byCollector
            guard scan.generation == status.generation, scan.endedAt != nil,
                  !rows.isEmpty, rows.count == scan.collectorCount,
                  Set(rows.map(\.collectorId)).count == rows.count else {
                throw OutpostIPCError.malformedResponse("Incomplete scan metadata")
            }
        }
        if Bundle.main.bundleURL.pathExtension == "app",
           status.daemonVersion != Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String {
            throw OutpostIPCError.unsupportedVersion
        }
        return status
    }

    public func scan(id: String) async throws -> ScanSummary {
        // scan.get coverage is a CollectorCoverage array, not the status map.
        struct ScanGetResult: Decodable, Sendable {
            var id: String
            var scanId: String?
            var state: String
            var generation: UInt64
            var trigger: String
            var startedAt: FlexibleDate
            var endedAt: FlexibleDate?
            var collectorCount: Int
            var completedCollectors: Int
            enum CodingKeys: String, CodingKey {
                case id, state, generation, trigger
                case scanId = "scan_id"
                case startedAt = "started_at"
                case endedAt = "ended_at"
                case collectorCount = "collector_count"
                case completedCollectors = "completed_collectors"
            }
        }
        let r: ScanGetResult = try await call("scan.get", ["scan_id": .string(id)])
        return ScanSummary(
            id: r.id, scanId: r.scanId, state: r.state, generation: r.generation,
            trigger: r.trigger, startedAt: r.startedAt, endedAt: r.endedAt,
            collectorCount: r.collectorCount, completedCollectors: r.completedCollectors
        )
    }

    public func startScan(trigger: String) async throws -> StartScanResult {
        try await call("scan.start", ["trigger": .string(trigger)])
    }

    public func findingsList(severity: Severity?, state: String?, category: String?, cursor: String?, limit: Int) async throws -> Page<FindingListItem> {
        var params: [String: JSONValue] = ["limit": .int(Int64(limit))]
        if let severity { params["severity"] = .string(severity.rawValue) }
        if let state { params["state"] = .string(state) }
        if let category { params["category"] = .string(category) }
        if let cursor { params["cursor"] = .string(cursor) }
        let reply: (value: Page<FindingListItem>, generation: UInt64?) =
            try await client.call(method: "findings.list", params: params)
        guard let generation = reply.generation else {
            throw OutpostIPCError.malformedResponse("Missing findings generation")
        }
        var page = reply.value
        page.responseGeneration = generation
        return page
    }

    public func finding(id: String) async throws -> FindingDetailResult {
        let reply: (value: FindingDetailResult, generation: UInt64?) =
            try await client.call(method: "findings.get", params: ["finding_id": .string(id)])
        var result = reply.value
        guard let generation = reply.generation, result.finding.id == id else {
            throw OutpostIPCError.malformedResponse("Missing generation or wrong finding")
        }
        result.responseGeneration = generation
        return result
    }

    public func recheck(findingId: String) async throws -> RecheckResult {
        try await call("finding.recheck", ["finding_id": .string(findingId)])
    }

    public func acknowledge(findingId: String, reason: String) async throws -> AckResult {
        try await call("finding.ack", ["finding_id": .string(findingId), "reason": .string(reason)])
    }

    public func suppress(findingId: String, reason: String, until: Date) async throws -> SuppressResult {
        try await call("finding.suppress", [
            "finding_id": .string(findingId),
            "reason": .string(reason),
            "until": .string(FlexibleDate.format(until)),
        ])
    }

    public func inventoryList(kind: String?, ecosystem: String?, cursor: String?, limit: Int) async throws -> Page<Asset> {
        var params: [String: JSONValue] = ["limit": .int(Int64(limit))]
        if let kind { params["kind"] = .string(kind) }
        if let ecosystem { params["ecosystem"] = .string(ecosystem) }
        if let cursor { params["cursor"] = .string(cursor) }
        return try await call("inventory.list", params)
    }

    public func agents() async throws -> AgentsResult {
        try await call("agents.list")
    }

    public func reviewServer(serverId: String, reviewed: Bool) async throws -> ServerReviewResult {
        try await call("agents.server.review", ["server_id": .string(serverId), "reviewed": .bool(reviewed)])
    }

    public func activityList(kind: String?, cursor: String?, limit: Int) async throws -> Page<Activity> {
        var params: [String: JSONValue] = ["limit": .int(Int64(limit))]
        if let kind { params["kind"] = .string(kind) }
        if let cursor { params["cursor"] = .string(cursor) }
        let reply: (value: Page<Activity>, generation: UInt64?) =
            try await client.call(method: "activity.list", params: params)
        guard let generation = reply.generation else {
            throw OutpostIPCError.malformedResponse("Missing activity generation")
        }
        var page = reply.value
        page.responseGeneration = generation
        return page
    }

    public func settings() async throws -> OutpostSettings {
        let r: SettingsResult = try await call("settings.get")
        return r.decoded()
    }

    public func updateSetting(key: String, value: JSONValue) async throws -> OutpostSettings {
        let r: SettingsUpdateResult = try await call("settings.update", ["key": .string(key), "value": value])
        return r.decoded()
    }

    public func intelStatus() async throws -> IntelStatus {
        try await call("intel.status")
    }

    public func updateIntel(source: String) async throws -> JSONValue {
        try await call("intel.update", ["source": .string(source), "consent": .bool(true)])
    }

    public func diagnostics() async throws -> DiagnosticsResult {
        try await call("diagnostics.get")
    }
}
