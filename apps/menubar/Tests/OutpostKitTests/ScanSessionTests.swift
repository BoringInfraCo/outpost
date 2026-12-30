import XCTest
@testable import OutpostKit

/// In-memory replies deliberately separate the live run from the prior
/// committed generation, just as status.get and scan.get do on the wire.
private actor ScanAPI: OutpostAPI {
    var statusValue: StatusResult
    var rows: [FindingListItem]
    var responseGeneration: UInt64?
    var outcome: ScanSummary?
    var failure: OutpostIPCError?
    var rejectStart = false
    var starts = 0
    var lookups = 0
    var pageReads = 0
    var delayedStatus: CheckedContinuation<Void, Never>?
    var delayNextStatus = false

    init(_ value: StatusResult, _ rows: [FindingListItem]) {
        statusValue = value
        self.rows = rows
    }

    func update(_ value: StatusResult, rows: [FindingListItem]? = nil, generation: UInt64? = nil) {
        statusValue = value
        if let rows { self.rows = rows }
        responseGeneration = generation
        failure = nil
    }

    func delayNext() { delayNextStatus = true }
    func isWaiting() -> Bool { delayedStatus != nil }
    func release() { delayedStatus?.resume(); delayedStatus = nil }
    func fail(_ error: OutpostIPCError) { failure = error }
    func reject() { rejectStart = true }
    func finish(_ value: ScanSummary) { outcome = value }
    func status() async throws -> StatusResult {
        if let failure { throw failure }
        let reply = statusValue
        if delayNextStatus {
            delayNextStatus = false
            await withCheckedContinuation { delayedStatus = $0 }
        }
        return reply
    }
    func scan(id: String) throws -> ScanSummary {
        lookups += 1
        guard let outcome, outcome.id == id else { throw OutpostIPCError.notFound }
        return outcome
    }
    func startScan(trigger: String) throws -> StartScanResult {
        starts += 1
        if rejectStart { throw OutpostIPCError.busy }
        return StartScanResult(scanId: "active", state: "running", generation: statusValue.generation, coalesced: true)
    }
    func findingsList(severity: Severity?, state: String?, category: String?, cursor: String?, limit: Int) -> Page<FindingListItem> {
        pageReads += 1
        return Page(responseGeneration: responseGeneration ?? statusValue.generation, items: rows, nextCursor: nil)
    }
    func settings() -> OutpostSettings { OutpostSettings() }
    func finding(id: String) throws -> FindingDetailResult { throw OutpostIPCError.notFound }
    func recheck(findingId: String) throws -> RecheckResult { throw OutpostIPCError.notFound }
    func acknowledge(findingId: String, reason: String) throws -> AckResult { throw OutpostIPCError.notFound }
    func suppress(findingId: String, reason: String, until: Date) throws -> SuppressResult { throw OutpostIPCError.notFound }
    func inventoryList(kind: String?, ecosystem: String?, cursor: String?, limit: Int) throws -> Page<Asset> { throw OutpostIPCError.notFound }
    func agents() throws -> AgentsResult { throw OutpostIPCError.notFound }
    func reviewServer(serverId: String, reviewed: Bool) throws -> ServerReviewResult { throw OutpostIPCError.notFound }
    func activityList(kind: String?, cursor: String?, limit: Int) throws -> Page<Activity> { throw OutpostIPCError.notFound }
    func updateSetting(key: String, value: JSONValue) throws -> OutpostSettings { throw OutpostIPCError.notFound }
    func intelStatus() throws -> IntelStatus { throw OutpostIPCError.notFound }
    func updateIntel(source: String) throws -> JSONValue { throw OutpostIPCError.notFound }
    func diagnostics() throws -> DiagnosticsResult { throw OutpostIPCError.notFound }
}

@MainActor
final class ScanSessionTests: XCTestCase {
    private func fixture() async throws -> (StatusResult, ScanAPI, OutpostStore) {
        let source = FixtureOutpostAPI()
        let status = try await source.status()
        let rows = try await source.findingsList(severity: nil, state: "open", category: nil, cursor: nil, limit: 100)
        let api = ScanAPI(status, rows.items)
        let store = OutpostStore(api: api)
        await store.refreshVisible()
        return (status, api, store)
    }

    private func running(_ previous: StatusResult, count: Int = 7) -> StatusResult {
        var result = previous
        result.scan = ScanSummary(id: "active", scanId: "active", state: "running",
                                  generation: previous.generation, trigger: "scheduled", startedAt: FlexibleDate(Date()),
                                  endedAt: nil, collectorCount: 12, completedCollectors: count)
        result.coverage = CoverageMap(byCollector: [])
        return result
    }

    private func committed(_ previous: StatusResult) -> StatusResult {
        var result = previous
        result.generation += 1
        result.scan?.id = "active"
        result.scan?.scanId = "active"
        result.scan?.generation = result.generation
        result.scan?.state = "partial"
        result.scan?.endedAt = FlexibleDate(Date())
        result.counts = StatusCounts(findings: 0, total: 0, severity: [:], actionable: 0, open: 0)
        return result
    }

    func testLiveAttemptsPreserveHistoryAndPartialCommit() async throws {
        let (old, api, store) = try await fixture()
        let rows = store.topFindings
        XCTAssertFalse(rows.isEmpty)
        await api.update(running(old), rows: [])
        await store.refreshVisible()
        XCTAssertEqual(store.activeScan?.completedCollectors, 7)
        XCTAssertEqual(store.lastSuccessfulScan, old.scan)
        XCTAssertEqual(store.topFindings, rows)
        XCTAssertFalse(store.hasCurrentResults)
        await store.scanNow()
        await store.recheck(findingId: "example")
        XCTAssertNil(store.lastError)
        let starts = await api.starts
        let reads = await api.pageReads
        XCTAssertEqual(starts, 0)
        XCTAssertEqual(reads, 1)
        await api.update(running(old, count: 3))
        await store.refreshVisible()
        XCTAssertEqual(store.activeScan?.completedCollectors, 7)
        await api.update(committed(old))
        await store.refreshVisible()
        XCTAssertNil(store.activeScan)
        XCTAssertTrue(store.topFindings.isEmpty)
        XCTAssertEqual(store.snapshot.generation, old.generation + 1)
        XCTAssertEqual(store.descriptor.kind, .noFindingsDegraded)
        XCTAssertNil(store.lastSuccessfulScan?.progressPercent)
        let lookups = await api.lookups
        XCTAssertEqual(lookups, 0)
    }

    func testFirstRunAndMissingProgressDoNotInventResults() async throws {
        var status = running(try await FixtureOutpostAPI().status())
        status.generation = 0
        status.scan?.generation = 0
        status.counts = StatusCounts(findings: 0, total: 0, severity: [:], actionable: 0, open: 0)
        let data = try JSONEncoder().encode(status)
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        var scan = try XCTUnwrap(fields["scan"] as? [String: Any])
        scan.removeValue(forKey: "completed_collectors")
        fields["scan"] = scan
        let missing = try JSONDecoder().decode(StatusResult.self, from: JSONSerialization.data(withJSONObject: fields))
        let api = ScanAPI(missing, [])
        let store = OutpostStore(api: api)
        await store.refreshVisible()
        XCTAssertNotNil(store.activeScan)
        XCTAssertNil(store.activeScan?.progressPercent)
        XCTAssertEqual(store.activeScan?.collectorCount, 0)
        XCTAssertNil(store.lastSuccessfulScan)
        XCTAssertFalse(store.hasCurrentResults)
        XCTAssertEqual(store.descriptor.kind, .scanning)
    }

    func testDisappearedScanUsesOneTerminalLookupAndRecovers() async throws {
        for outcome in ["cancelled", "failed"] {
            let (old, api, store) = try await fixture()
            let rows = store.topFindings
            let active = running(old)
            await api.update(active)
            await store.refreshVisible()
            var terminal = try XCTUnwrap(active.scan)
            terminal.state = outcome
            terminal.endedAt = FlexibleDate(Date())
            await api.finish(terminal)
            await api.update(old)
            await store.refreshVisible()
            await store.refreshVisible()
            XCTAssertNil(store.activeScan)
            XCTAssertTrue(store.scanIssue?.contains(outcome) == true)
            XCTAssertFalse(store.hasCurrentResults)
            XCTAssertEqual(store.topFindings, rows)
            XCTAssertEqual(store.lastSuccessfulScan, old.scan)
            let lookups = await api.lookups
            XCTAssertEqual(lookups, 1)
            await api.update(committed(old), rows: [])
            await store.refreshVisible()
            XCTAssertNil(store.scanIssue)
            XCTAssertTrue(store.hasCurrentResults)
        }
    }

    func testQueuedRejectedAndImmediateCompletion() async throws {
        let (old, api, store) = try await fixture()
        await api.reject()
        await store.scanNow()
        XCTAssertEqual(store.lastError, OutpostIPCError.busy.displayText)
        XCTAssertNil(store.activeScan)
        var queued = running(old)
        queued.scan?.state = "queued"
        await api.update(queued)
        await store.refreshVisible()
        XCTAssertNil(store.activeScan)
        XCTAssertTrue(store.isScanning)
        await api.update(committed(old), rows: [])
        await store.refreshVisible()
        XCTAssertNil(store.activeScan)
        XCTAssertFalse(store.isScanning)
        XCTAssertEqual(store.snapshot.generation, old.generation + 1)
    }

    func testCoalescedStartDoesNotAnimateBeforeReconciliation() async throws {
        let (old, api, store) = try await fixture()
        defer { store.stopPolling() }
        await api.update(committed(old), rows: [])
        await api.delayNext()
        await store.scanNow()
        await waitForStatus(api)
        await store.scanNow()
        let starts = await api.starts
        XCTAssertEqual(starts, 1)
        XCTAssertNil(store.activeScan)
        await api.release()
        for _ in 0..<100 where store.isScanning { await Task.yield() }
        XCTAssertFalse(store.isScanning)
        XCTAssertNil(store.activeScan)
        XCTAssertNil(store.scanIssue)
    }

    private func waitForStatus(_ api: ScanAPI) async {
        for _ in 0..<500 {
            if await api.isWaiting() { return }
            await Task.yield()
        }
        XCTFail("Missing status request")
    }

    func testStaleRunningResponseCannotRestartAfterCommit() async throws {
        let (old, api, store) = try await fixture()
        await api.update(running(old))
        await api.delayNext()
        let slow = Task { await store.refreshStatus() }
        await waitForStatus(api)
        await api.update(committed(old), rows: [])
        await store.refreshVisible()
        await api.release()
        await slow.value
        XCTAssertNil(store.activeScan)
        XCTAssertEqual(store.snapshot.generation, old.generation + 1)
        await api.update(running(old))
        await store.refreshVisible()
        XCTAssertNil(store.activeScan)
    }

    func testLateFindingsCannotCrossGeneration() async throws {
        let (old, api, store) = try await fixture()
        let rows = store.topFindings
        await api.update(running(old))
        await store.refreshVisible()
        await api.update(committed(old), rows: [], generation: old.generation)
        await store.refreshVisible()
        XCTAssertTrue(store.isStale)
        XCTAssertNil(store.activeScan)
        XCTAssertEqual(store.topFindings, rows)
        await api.update(committed(old), rows: [])
        await store.refreshVisible()
        XCTAssertTrue(store.topFindings.isEmpty)
        XCTAssertTrue(store.hasCurrentResults)
    }

    func testFailedFirstRunDoesNotReuseCoverageOrShowAFalseClear() async throws {
        var first = try await FixtureOutpostAPI().status()
        first.generation = 0
        first.scan = nil
        first.coverage = CoverageMap(byCollector: [])
        first.counts = StatusCounts(findings: 0, total: 0, severity: [:], actionable: 0, open: 0)
        let api = ScanAPI(running(first), [])
        let store = OutpostStore(api: api)
        await store.refreshVisible()
        XCTAssertNotNil(store.activeScan)
        var failed = try XCTUnwrap(store.activeScan)
        failed.state = "failed"
        failed.endedAt = FlexibleDate(Date())
        await api.finish(failed)
        await api.update(first)
        await store.refreshVisible()
        XCTAssertNil(store.activeScan)
        XCTAssertFalse(store.hasCurrentResults)
        XCTAssertNil(store.lastSuccessfulScan)
        XCTAssertTrue(store.scanIssue?.contains("failed") == true)
        XCTAssertEqual(store.descriptor.kind, .unknown)
    }

    func testTimeoutAndReopenRequireReconciliation() async throws {
        let (old, api, store) = try await fixture()
        defer { store.stopPolling() }
        await api.update(running(old))
        await store.refreshVisible()
        let rows = store.topFindings
        await api.fail(.timeout)
        await store.refreshStatus()
        XCTAssertNil(store.activeScan)
        XCTAssertFalse(store.isConnected)
        XCTAssertEqual(store.topFindings, rows)
        await api.update(running(old, count: 9))
        await store.refreshVisible()
        XCTAssertEqual(store.activeScan?.completedCollectors, 9)
        store.startPolling(visible: false)
        store.startPolling(visible: true)
        XCTAssertNil(store.activeScan)
        for _ in 0..<100 where store.activeScan == nil { await Task.yield() }
        XCTAssertEqual(store.activeScan?.completedCollectors, 9)
    }
}
