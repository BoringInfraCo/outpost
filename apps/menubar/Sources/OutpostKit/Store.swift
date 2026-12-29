import Foundation
import AppKit
#if canImport(Combine)
import Combine
#endif

public enum PopoverCategory: String, CaseIterable, Identifiable, Sendable {
    case overview = "Overview"
    case findings = "Findings"
    case agents = "Agents"
    case tools = "Tools"
    case activity = "Activity"

    public static var primaryTabs: [PopoverCategory] { [.overview, .findings, .activity] }
    public var id: String { rawValue }
}

public enum StoreConnection: Equatable, Sendable {
    case connecting
    case connected(generation: UInt64)
    case unavailable(OutpostIPCError)
}

/// Immutable last-good snapshot shown while disconnected (labelled stale).
public struct Snapshot: Equatable, Sendable {
    public var status: StatusResult?
    public var openFindings: [FindingListItem] = []
    public var agents: [AgentView] = []
    public var inventory: [Asset] = []
    public var inventoryNextCursor: String?
    public var activity: [Activity] = []
    public var settings: OutpostSettings?
    public var generation: UInt64?
    public var fetchedAt: Date?

    public init() {}
}

/// MainActor-owned presentation store. Holds no business state: every value
/// comes from the daemon through `OutpostAPI`; settings toggles revert to
/// the authoritative daemon value if an update fails. Stale replies are
/// discarded by per-kind sequence numbers + connection epoch, so a slow
/// earlier reply can never overwrite a newer snapshot.
@MainActor
public final class OutpostStore: ObservableObject {
    @Published public private(set) var connection: StoreConnection = .connecting
    @Published public private(set) var snapshot = Snapshot()
    @Published public var category: PopoverCategory = .overview
    @Published public private(set) var detail: FindingDetailResult?
    private var detailEpoch: UInt64?
    private var detailFetchedAt: Date?
    public private(set) var detailGeneration: UInt64?
    public var detailIsStale: Bool {
        guard hasCurrentResults, detailEpoch == epoch, let fetched = detailFetchedAt,
              detailGeneration == snapshot.generation else { return true }
        return now().timeIntervalSince(fetched) > 120
    }

    @Published public private(set) var detailLoading = false
    @Published public private(set) var pendingActions: Set<String> = []
    @Published public private(set) var lastError: String?
    @Published public private(set) var lastRefreshAt: Date?
    /// True while any section shows cached data instead of a fresh reply.
    @Published public private(set) var isStale = false

    public let api: any OutpostAPI
    public var now: @Sendable () -> Date

    private var epoch: UInt64 = 0
    private var seq: [String: UInt64] = [:]
    private var wakeObserver: AnyCancellable?
    private var popoverVisible = false
    private var pollTask: Task<Void, Never>?
    private var seenFindingIdsForNotifications: Set<String> = []
    private var notificationBaselineEstablished = false
    /// IDs of critical/high findings first observed after baseline; the app
    /// layer turns these into notifications (deduped, resident-only).
    @Published public private(set) var newHighFindingIds: [String] = []

    public init(api: any OutpostAPI, now: @escaping @Sendable () -> Date = { Date() }) {
        self.api = api
        self.now = now
        wakeObserver = NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didWakeNotification)
            .sink { [weak self] _ in
                Task { @MainActor in
                    self?.isStale = true
                    await self?.refreshStatus()
                }
            }
    }

    // MARK: descriptor

    public var descriptor: StatusDescriptor {
        let open = snapshot.openFindings
        return StatusDescriptor.derive(
            connected: isConnected,
            hasCachedSnapshot: snapshot.status != nil,
            snapshotAgeSeconds: snapshot.fetchedAt.map { now().timeIntervalSince($0) },
            paused: snapshot.settings?.paused ?? snapshot.status?.paused ?? false,
            scanning: snapshot.status?.scan?.isRunning ?? false,
            openFindings: open,
            coverageComplete: snapshot.status?.coverage.completeCount ?? 0,
            coverageTotal: snapshot.status?.coverage.totalCount ?? 0,
            showCountBadge: UserDefaults.standard.bool(forKey: "outpost.showCountBadge"),
            authoritative: snapshot.status?.counts,
            coverageSummary: snapshot.status?.coverage.summary,
            completed: hasCurrentResults
        )
    }

    public var hasCurrentResults: Bool {
        guard isConnected, !isStale, let status = snapshot.status, let scan = status.scan,
              let date = snapshot.fetchedAt, now().timeIntervalSince(date) <= 120,
              scan.endedAt != nil, scan.generation == status.generation,
              status.counts.severity != nil, status.coverage.totalCount > 0 else { return false }
        return ["completed", "partial"].contains(scan.state)
    }

    public var isConnected: Bool {
        if case .connected = connection { return true }
        return false
    }

    public var isScanning: Bool { snapshot.status?.scan?.isRunning ?? false }
    public var paused: Bool { snapshot.settings?.paused ?? snapshot.status?.paused ?? false }

    /// Overview top findings: severity rank first, then recency (daemon list
    /// order is by id, so the client-side ordering happens here, view-only).
    public var topFindings: [FindingListItem] {
        snapshot.openFindings.sorted { a, b in
            if a.severityValue.rank != b.severityValue.rank {
                return a.severityValue.rank < b.severityValue.rank
            }
            return a.lastSeen.date > b.lastSeen.date
        }
    }

    public func countsBySeverity() -> [(Severity, Int)] {
        guard hasCurrentResults, let counts = snapshot.status?.counts.severity else { return [] }
        return [Severity.critical, .high, .medium, .low, .info, .unknown]
            .map { ($0, counts[$0.rawValue] ?? 0) }
            .filter { $0.1 > 0 }
    }

    // MARK: refresh

    private func nextSeq(_ kind: String) -> UInt64 {
        let v = (seq[kind] ?? 0) + 1
        seq[kind] = v
        return v
    }

    private func isCurrent(_ kind: String, seq issued: UInt64, epoch issuedEpoch: UInt64) -> Bool {
        issuedEpoch == epoch && seq[kind] == issued
    }

    /// Status refresh (cheap; safe on the closed-popover cadence).
    public func refreshStatus() async {
        let mySeq = nextSeq("status")
        let myEpoch = epoch
        do {
            let status = try await api.status()
            guard isCurrent("status", seq: mySeq, epoch: myEpoch) else { return }
            let wasConnected = isConnected
            if !wasConnected || status.generation != snapshot.generation {
                snapshot.openFindings = []
                snapshot.activity = []
                epoch &+= 1 // reconnect: invalidate replies from the old epoch
            }
            connection = .connected(generation: status.generation)
            snapshot.status = status
            snapshot.generation = status.generation
            snapshot.fetchedAt = now()
            lastRefreshAt = now()
            isStale = false
            lastError = nil
            if let s = snapshot.settings, s.paused != status.paused {
                var updated = s
                updated.paused = status.paused
                snapshot.settings = updated
            }
        } catch let e as OutpostIPCError {
            guard isCurrent("status", seq: mySeq, epoch: myEpoch) else { return }
            epoch &+= 1
            connection = .unavailable(e)
            isStale = snapshot.status != nil
            lastError = e.displayText
        } catch {
            guard isCurrent("status", seq: mySeq, epoch: myEpoch) else { return }
            epoch &+= 1
            connection = .unavailable(.transport(String(describing: error)))
            isStale = snapshot.status != nil
            lastError = String(describing: error)
        }
    }

    /// Full refresh for the visible popover/window: status plus the data
    /// behind the current category. Opening the popover never starts a scan.
    public func refreshVisible() async {
        await refreshStatus()
        guard isConnected else { return }
        switch category {
        case .overview, .findings, .tools:
            await refreshFindings()
            if category == .tools { await refreshInventory(reset: true) }
        case .agents:
            await refreshAgents()
        case .activity:
            await refreshActivity()
        }
        await refreshSettings()
    }

    public func refreshFindings() async {
        let mySeq = nextSeq("findings")
        let myEpoch = epoch
        do {
            let page = try await api.findingsList(severity: nil, state: "open", category: nil, cursor: nil, limit: 100)
            guard isCurrent("findings", seq: mySeq, epoch: myEpoch) else { return }
            snapshot.openFindings = page.items
            noteFindingsForNotifications(page.items)
        } catch {
            guard isCurrent("findings", seq: mySeq, epoch: myEpoch) else { return }
            isStale = true
        }
    }

    public func refreshAgents() async {
        let mySeq = nextSeq("agents")
        let myEpoch = epoch
        do {
            let result = try await api.agents()
            guard isCurrent("agents", seq: mySeq, epoch: myEpoch) else { return }
            snapshot.agents = result.agents
        } catch {
            guard isCurrent("agents", seq: mySeq, epoch: myEpoch) else { return }
            isStale = true
        }
    }

    public func refreshInventory(reset: Bool) async {
        let mySeq = nextSeq("inventory")
        let myEpoch = epoch
        do {
            let cursor = reset ? nil : snapshot.inventoryNextCursor
            let page = try await api.inventoryList(kind: nil, ecosystem: nil, cursor: cursor, limit: 100)
            guard isCurrent("inventory", seq: mySeq, epoch: myEpoch) else { return }
            if reset {
                snapshot.inventory = page.items
            } else {
                snapshot.inventory.append(contentsOf: page.items)
            }
            snapshot.inventoryNextCursor = page.nextCursor
        } catch {
            guard isCurrent("inventory", seq: mySeq, epoch: myEpoch) else { return }
            isStale = true
        }
    }

    public func refreshActivity() async {
        let mySeq = nextSeq("activity")
        let myEpoch = epoch
        do {
            let page = try await api.activityList(kind: nil, cursor: nil, limit: 50)
            guard isCurrent("activity", seq: mySeq, epoch: myEpoch) else { return }
            if let generation = page.responseGeneration, generation != snapshot.generation {
                snapshot.activity = []
                isStale = true
                return
            }
            snapshot.activity = page.items
        } catch {
            guard isCurrent("activity", seq: mySeq, epoch: myEpoch) else { return }
            isStale = true
        }
    }

    public func refreshSettings() async {
        let mySeq = nextSeq("settings")
        let myEpoch = epoch
        do {
            let settings = try await api.settings()
            guard isCurrent("settings", seq: mySeq, epoch: myEpoch) else { return }
            snapshot.settings = settings
        } catch {
            guard isCurrent("settings", seq: mySeq, epoch: myEpoch) else { return }
            isStale = true
        }
    }

    private func noteFindingsForNotifications(_ items: [FindingListItem]) {
        let highIds = Set(items.filter { $0.severityValue == .critical || $0.severityValue == .high }.map(\.id))
        if !notificationBaselineEstablished {
            seenFindingIdsForNotifications = highIds
            notificationBaselineEstablished = true
            return
        }
        let fresh = highIds.subtracting(seenFindingIdsForNotifications)
        if !fresh.isEmpty {
            newHighFindingIds = Array(fresh).sorted()
            seenFindingIdsForNotifications.formUnion(fresh)
        }
    }

    public func consumeNewHighFindingIds() -> [String] {
        defer { newHighFindingIds = [] }
        return newHighFindingIds
    }

    // MARK: polling

    /// Visible UI: 5s idle, 750ms during scans. Hidden: status-only every 20s (spec range
    /// 15–30s), with failure causing the next tick to retry once per cycle;
    /// no backoff multiplication keeps this lean and predictable.
    public func startPolling(visible: Bool) {
        popoverVisible = visible
        stopPolling()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard self != nil else { return }
                if visible { await self?.refreshVisible() }
                else { await self?.refreshStatus() }
                // Do not keep a dismissed store alive over a suspension.
                let delay: UInt64 = visible ? (self?.isScanning == true ? 750_000_000 : 5_000_000_000) : 20_000_000_000
                try? await Task.sleep(nanoseconds: delay)
            }
        }
    }

    public func stopPolling() {
        pollTask?.cancel()
        pollTask = nil
    }

    // MARK: actions (daemon-authoritative; pending resolves on real reply)

    public func clearDetail() {
        _ = nextSeq("detail")
        detailLoading = false
        detail = nil
        detailEpoch = nil
        detailFetchedAt = nil
        detailGeneration = nil
    }

    public func loadDetail(findingId: String) async {
        detailLoading = true
        detail = nil
        let mySeq = nextSeq("detail")
        let myEpoch = epoch
        defer { if seq["detail"] == mySeq { detailLoading = false } }
        do {
            let result = try await api.finding(id: findingId)
            guard isCurrent("detail", seq: mySeq, epoch: myEpoch) else { return }
            guard result.finding.id == findingId else {
                lastError = "The daemon returned a different finding."
                return
            }
            detailGeneration = result.responseGeneration ?? snapshot.generation
            detailEpoch = myEpoch
            detailFetchedAt = now()
            detail = result
            if let assetId = result.finding.assetId,
               !snapshot.inventory.contains(where: { $0.id == assetId }) {
                await refreshInventory(reset: true)
            }
        } catch let e as OutpostIPCError {
            guard isCurrent("detail", seq: mySeq, epoch: myEpoch) else { return }
            lastError = e.displayText
        } catch {
            guard isCurrent("detail", seq: mySeq, epoch: myEpoch) else { return }
            lastError = String(describing: error)
        }
    }

    /// Scan/recheck coalescing lives in the daemon (one active + one
    /// coalesced); the client additionally suppresses duplicate taps while a
    /// start request is in flight.
    public func scanNow() async {
        guard !pendingActions.contains("scan.start") else { return }
        pendingActions.insert("scan.start")
        defer { pendingActions.remove("scan.start") }
        do {
            _ = try await api.startScan(trigger: "manual")
            startPolling(visible: popoverVisible)
        } catch let e as OutpostIPCError {
            lastError = e.displayText
        } catch {
            lastError = String(describing: error)
        }
    }

    public func recheck(findingId: String) async {
        let key = "finding.recheck:\(findingId)"
        guard !pendingActions.contains(key) else { return }
        pendingActions.insert(key)
        defer { pendingActions.remove(key) }
        do {
            _ = try await api.recheck(findingId: findingId)
            await refreshStatus()
            await refreshFindings()
            if detail?.finding.id == findingId {
                await loadDetail(findingId: findingId)
            }
        } catch let e as OutpostIPCError {
            lastError = e.displayText
        } catch {
            lastError = String(describing: error)
        }
    }

    public func acknowledge(findingId: String, reason: String) async {
        let key = "finding.ack:\(findingId)"
        guard !pendingActions.contains(key) else { return }
        pendingActions.insert(key)
        defer { pendingActions.remove(key) }
        do {
            _ = try await api.acknowledge(findingId: findingId, reason: reason)
            await refreshFindings()
            if detail?.finding.id == findingId {
                await loadDetail(findingId: findingId)
            }
        } catch let e as OutpostIPCError {
            lastError = e.displayText
        } catch {
            lastError = String(describing: error)
        }
    }

    public func suppress(findingId: String, reason: String, until: Date) async {
        let key = "finding.suppress:\(findingId)"
        guard !pendingActions.contains(key) else { return }
        pendingActions.insert(key)
        defer { pendingActions.remove(key) }
        do {
            _ = try await api.suppress(findingId: findingId, reason: reason, until: until)
            await refreshFindings()
            if detail?.finding.id == findingId {
                await loadDetail(findingId: findingId)
            }
        } catch let e as OutpostIPCError {
            lastError = e.displayText
        } catch {
            lastError = String(describing: error)
        }
    }

    public func reviewServer(serverId: String, reviewed: Bool) async {
        let key = "agents.server.review:\(serverId)"
        guard !pendingActions.contains(key) else { return }
        pendingActions.insert(key)
        defer { pendingActions.remove(key) }
        do {
            _ = try await api.reviewServer(serverId: serverId, reviewed: reviewed)
            await refreshAgents()
        } catch let e as OutpostIPCError {
            lastError = e.displayText
        } catch {
            lastError = String(describing: error)
        }
    }

    /// Settings are daemon-owned: the toggle stays pending until the daemon
    /// confirms (or fails, in which case the authoritative value is kept).
    /// Returns true only on daemon-confirmed success.
    @discardableResult
    public func setSetting(key: String, boolValue: Bool) async -> Bool {
        await setSetting(key: key, value: .bool(boolValue))
    }

    @discardableResult
    public func setSetting(key: String, value: JSONValue) async -> Bool {
        let pendingKey = "settings.update:\(key)"
        guard !pendingActions.contains(pendingKey) else { return false }
        pendingActions.insert(pendingKey)
        defer { pendingActions.remove(pendingKey) }
        do {
            let settings = try await api.updateSetting(key: key, value: value)
            snapshot.settings = settings
            await refreshStatus()
            return true
        } catch let e as OutpostIPCError {
            lastError = e.displayText
            await refreshSettings()
            return false
        } catch {
            lastError = String(describing: error)
            await refreshSettings()
            return false
        }
    }

    public func completeOnboarding(startScan: Bool) async {
        _ = await setSetting(key: "onboarding_completed", boolValue: true)
        if startScan {
            await scanNow()
        }
    }

    public func updateIntel(source: String) async {
        let key = "intel.update:\(source)"
        guard !pendingActions.contains(key) else { return }
        pendingActions.insert(key)
        defer { pendingActions.remove(key) }
        do {
            _ = try await api.updateIntel(source: source)
            await refreshStatus()
        } catch let e as OutpostIPCError {
            lastError = e.displayText
        } catch {
            lastError = String(describing: error)
        }
    }
}
