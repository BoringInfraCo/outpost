import XCTest
import AppKit
@testable import OutpostKit

final class DescriptorTests: XCTestCase {
    private func finding(severity: Severity) -> FindingListItem {
        FindingListItem(
            id: UUID().uuidString.lowercased(), fingerprint: "fp", ruleId: "r", ruleVersion: 1,
            assetId: nil, severity: LossyEnum(severity), confidence: LossyEnum(.high),
            lifecycle: LossyEnum(.open), coverageStatus: LossyEnum(.complete),
            title: "t", lastSeen: FlexibleDate(Date()), summary: "s", guidanceId: nil,
            firstSeen: FlexibleDate(Date()), acknowledgementReason: nil,
            suppressionReason: nil, suppressionUntil: nil, resolvedAt: nil, resolvedReason: nil
        )
    }

    private func derive(
        connected: Bool = true, age: Double? = 0, paused: Bool = false, scanning: Bool = false,
        findings: [FindingListItem] = [], complete: Int = 11, total: Int = 11, badge: Bool = false
    ) -> StatusDescriptor {
        StatusDescriptor.derive(
            connected: connected, hasCachedSnapshot: true, snapshotAgeSeconds: age,
            paused: paused, scanning: scanning, openFindings: findings,
            coverageComplete: complete, coverageTotal: total, showCountBadge: badge
        )
    }

    func testPrecedence() {
        XCTAssertEqual(derive(connected: false, findings: [finding(severity: .high)]).kind, .unknown)
        XCTAssertEqual(derive(age: 600, findings: [finding(severity: .high)]).kind, .unknown)
        XCTAssertEqual(derive(paused: true, findings: [finding(severity: .high)]).kind, .paused)
        XCTAssertEqual(derive(findings: [finding(severity: .critical)]).kind, .criticalOrHigh)
        XCTAssertEqual(derive(findings: [finding(severity: .high)]).kind, .criticalOrHigh)
        XCTAssertEqual(derive(findings: [finding(severity: .medium)]).kind, .mediumOrLow)
        XCTAssertEqual(derive(scanning: true).kind, .scanning)
        // Scanning never erases an active high-severity indicator.
        XCTAssertEqual(derive(scanning: true, findings: [finding(severity: .high)]).kind, .criticalOrHigh)
        XCTAssertEqual(derive().kind, .clear)
        XCTAssertEqual(derive(complete: 9).kind, .noFindingsDegraded)
    }

    func testPartialCoverageNeverAllClear() {
        let d = derive(complete: 9)
        XCTAssertTrue(d.detailText.contains("incomplete"))
        XCTAssertTrue(d.accessibleLabel.contains("no findings in completed checks"))
    }

    func testBadgeOnlyWhenEnabled() {
        XCTAssertNil(derive(findings: [finding(severity: .high)]).badgeText)
        XCTAssertEqual(derive(findings: [finding(severity: .high)], badge: true).badgeText, "1")
    }
}

/// Controllable fake API for store race/failure tests.
final class FakeAPI: OutpostAPI, @unchecked Sendable {
    var statusResult: Result<StatusResult, Error> = .failure(OutpostIPCError.unavailable)
    var findingsResult: [FindingListItem] = []
    var findingsDelayNanoseconds: UInt64 = 0
    var settingsValue = OutpostSettings()
    var updateSettingError: Error?
    var settingsCallCount = 0
    private let lock = NSLock()

    func status() async throws -> StatusResult { try statusResult.get() }
    func scan(id: String) async throws -> ScanSummary { throw OutpostIPCError.notFound }
    func startScan(trigger: String) async throws -> StartScanResult {
        StartScanResult(scanId: "s1", state: "running", generation: 1, coalesced: false)
    }
    func findingsList(severity: Severity?, state: String?, category: String?, cursor: String?, limit: Int) async throws -> Page<FindingListItem> {
        if findingsDelayNanoseconds > 0 {
            try await Task.sleep(nanoseconds: findingsDelayNanoseconds)
        }
        return Page(items: findingsResult, nextCursor: nil)
    }
    var fixtureDetail: FindingDetailResult?
    func finding(id: String) async throws -> FindingDetailResult {
        guard let fixtureDetail else { throw OutpostIPCError.notFound }
        return fixtureDetail
    }
    func recheck(findingId: String) async throws -> RecheckResult {
        RecheckResult(findingId: findingId, scanId: "s1", state: "running", generation: 1, coalesced: false)
    }
    func acknowledge(findingId: String, reason: String) async throws -> AckResult {
        AckResult(findingId: findingId, lifecycle: "acknowledged")
    }
    func suppress(findingId: String, reason: String, until: Date) async throws -> SuppressResult {
        SuppressResult(findingId: findingId, lifecycle: "suppressed", suppressionUntil: nil)
    }
    func inventoryList(kind: String?, ecosystem: String?, cursor: String?, limit: Int) async throws -> Page<Asset> {
        Page(items: [], nextCursor: nil)
    }
    func agents() async throws -> AgentsResult { AgentsResult(agents: [], nextCursor: nil) }
    func reviewServer(serverId: String, reviewed: Bool) async throws -> ServerReviewResult {
        ServerReviewResult(serverId: serverId, reviewed: reviewed, reviewedAt: nil)
    }
    func activityList(kind: String?, cursor: String?, limit: Int) async throws -> Page<Activity> {
        Page(items: [], nextCursor: nil)
    }
    func settings() async throws -> OutpostSettings {
        settingsCallCount += 1
        return settingsValue
    }
    func updateSetting(key: String, value: JSONValue) async throws -> OutpostSettings {
        if let updateSettingError { throw updateSettingError }
        if key == "paused" { settingsValue.paused = value.boolValue ?? false }
        return settingsValue
    }
    func intelStatus() async throws -> IntelStatus { IntelStatus(mode: "offline", lastRefresh: nil, sources: []) }
    func updateIntel(source: String) async throws -> JSONValue { .null }
    func diagnostics() async throws -> DiagnosticsResult { throw OutpostIPCError.unavailable }
}

@MainActor
final class StoreTests: XCTestCase {
    private func finding(id: String, severity: Severity = .high) -> FindingListItem {
        FindingListItem(
            id: id, fingerprint: "fp", ruleId: "r", ruleVersion: 1, assetId: nil,
            severity: LossyEnum(severity), confidence: LossyEnum(.high),
            lifecycle: LossyEnum(.open), coverageStatus: LossyEnum(.complete),
            title: "t", lastSeen: FlexibleDate(Date()), summary: "s", guidanceId: nil,
            firstSeen: FlexibleDate(Date()), acknowledgementReason: nil,
            suppressionReason: nil, suppressionUntil: nil, resolvedAt: nil, resolvedReason: nil
        )
    }

    func testStaleReplyDiscarded() async {
        let api = FakeAPI()
        let store = OutpostStore(api: api)
        let first = finding(id: "first")
        let second = finding(id: "second")

        api.findingsDelayNanoseconds = 300_000_000
        api.findingsResult = [first]
        let slow = Task { await store.refreshFindings() }
        // Let the slow call get issued, then swap data and issue a fast one.
        try? await Task.sleep(nanoseconds: 50_000_000)
        api.findingsResult = [second]
        api.findingsDelayNanoseconds = 0
        await store.refreshFindings()
        await slow.value

        XCTAssertEqual(store.snapshot.openFindings.map(\.id), ["second"])
    }

    func testSettingsFailureRevertsToAuthoritative() async {
        let api = FakeAPI()
        api.settingsValue.paused = false
        api.updateSettingError = OutpostIPCError.denied
        let store = OutpostStore(api: api)
        await store.refreshSettings()
        let ok = await store.setSetting(key: "paused", boolValue: true)
        XCTAssertFalse(ok)
        XCTAssertFalse(store.snapshot.settings?.paused ?? true)
        XCTAssertGreaterThanOrEqual(api.settingsCallCount, 2) // initial fetch + revert refetch
    }

    func testNotificationBaselineThenNewHighFinding() async {
        let api = FakeAPI()
        let store = OutpostStore(api: api)
        api.findingsResult = [finding(id: "a")]
        await store.refreshFindings()
        XCTAssertTrue(store.consumeNewHighFindingIds().isEmpty)
        api.findingsResult = [finding(id: "a"), finding(id: "b")]
        await store.refreshFindings()
        XCTAssertEqual(store.consumeNewHighFindingIds(), ["b"])
        XCTAssertTrue(store.consumeNewHighFindingIds().isEmpty)
    }
}

@MainActor
final class StatusContractTests: XCTestCase {
    func testClosedRefreshUsesWholeSnapshotAndRecovers() async throws {
        let api = FakeAPI()
        var status = try await FixtureOutpostAPI().status()
        status.counts = StatusCounts(findings: 132, total: 132, severity: ["high": 2,"low": 130], actionable: 2, open: 132)
        api.statusResult = .success(status)
        let store = OutpostStore(api: api)
        await store.refreshStatus()
        XCTAssertEqual(store.descriptor.kind, .criticalOrHigh)
        XCTAssertEqual(store.countsBySeverity().map(\.1), [2,130])
        XCTAssertTrue(store.snapshot.openFindings.isEmpty)
        api.statusResult = .failure(OutpostIPCError.unsupportedVersion)
        await store.refreshStatus()
        XCTAssertEqual(store.descriptor.kind, .unknown)
        XCTAssertTrue(store.countsBySeverity().isEmpty)
        api.statusResult = .success(status)
        await store.refreshStatus()
        XCTAssertEqual(store.descriptor.kind, .criticalOrHigh)
        store.now = { Date().addingTimeInterval(121) }
        XCTAssertEqual(store.descriptor.kind, .unknown)
        XCTAssertFalse(store.hasCurrentResults)
    }

    func testNoScanAndUnknownSeverityNeverClear() async throws {
        let api = FakeAPI()
        var status = try await FixtureOutpostAPI().status()
        status.scan = nil
        status.counts = StatusCounts(findings: 0, total: 0, severity: [:], actionable: 0, open: 0)
        api.statusResult = .success(status)
        let store = OutpostStore(api: api)
        await store.refreshStatus()
        XCTAssertEqual(store.descriptor.kind, .unknown)
        status.counts = StatusCounts(findings: 1, total: 1, severity: ["unknown": 1], actionable: 0, open: 1)
        api.statusResult = .success(status)
        await store.refreshStatus()
        XCTAssertNotEqual(store.descriptor.kind, .clear)
    }

    func testSelectedFindingProvenanceAndDismissal() async throws {
        let fake = FakeAPI()
        let fixture = FixtureOutpostAPI()
        let status = try await fixture.status()
        fake.statusResult = .success(status)
        let model = OutpostStore(api: fake)
        await model.refreshStatus()
        let id = FixtureOutpostAPI.fixtureFindingHighId
        fake.fixtureDetail = try await fixture.finding(id: id)
        await model.loadDetail(findingId: "different")
        XCTAssertNil(model.detail)
        fake.fixtureDetail?.responseGeneration = status.generation - 1
        await model.loadDetail(findingId: id)
        XCTAssertTrue(model.detailIsStale)
        fake.fixtureDetail?.responseGeneration = status.generation
        await model.loadDetail(findingId: id)
        XCTAssertFalse(model.detailIsStale)
        fake.statusResult = .failure(OutpostIPCError.unavailable)
        await model.refreshStatus()
        XCTAssertTrue(model.detailIsStale)
        fake.statusResult = .success(status)
        await model.refreshStatus()
        XCTAssertTrue(model.detailIsStale)
        model.clearDetail()
        XCTAssertNil(model.detail)
        XCTAssertNil(model.detailGeneration)
    }

    func testPollingDoesNotRetainDismissedStore() async throws {
        var model: OutpostStore? = OutpostStore(api: FixtureOutpostAPI())
        weak var reference = model
        for _ in 0..<10 {
            model?.startPolling(visible: true)
            model?.startPolling(visible: false)
        }
        try await Task.sleep(for: .milliseconds(100))
        model = nil
        await Task.yield()
        XCTAssertNil(reference)
    }

    func testWakeRefreshesClosedStore() async throws {
        let api = FakeAPI()
        let store = OutpostStore(api: api)
        await store.refreshStatus()
        XCTAssertFalse(store.isConnected)
        api.statusResult = .success(try await FixtureOutpostAPI().status())
        NSWorkspace.shared.notificationCenter.post(name: NSWorkspace.didWakeNotification, object: nil)
        for _ in 0..<50 where !store.isConnected { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(store.isConnected)
        XCTAssertEqual(store.descriptor.kind,.criticalOrHigh)
    }

    func testCoverageLabels() async throws {
        let status = try await FixtureOutpostAPI().status()
        XCTAssertTrue(status.coverage.summary.contains("partial"))
        XCTAssertTrue(status.coverage.summary.contains("denied"))
        XCTAssertTrue(status.coverage.summary.contains("unsupported"))
        XCTAssertEqual(CoverageStatus.error.displayName,"Failed")
        XCTAssertEqual(CoverageStatus.skipped.displayName,"Skipped")
    }
}
