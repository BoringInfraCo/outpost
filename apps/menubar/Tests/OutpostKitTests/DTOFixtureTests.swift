import XCTest
@testable import OutpostKit

final class DTOFixtureTests: XCTestCase {
    private func fixtureData(_ name: String) throws -> Data {
        // SPM `.process("Fixtures")` copies files to the bundle root.
        let url = Bundle.module.url(forResource: name, withExtension: "json")
            ?? Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures")
        let resolved = try XCTUnwrap(url, "missing fixture \(name)")
        return try Data(contentsOf: resolved)
    }

    private func decodeEnvelope<T: Decodable>(_ name: String, as type: T.Type) throws -> (T, IPCResponseEnvelope) {
        let envelope = try JSONDecoder().decode(IPCResponseEnvelope.self, from: fixtureData(name))
        XCTAssertTrue(envelope.ok)
        XCTAssertEqual(envelope.protocolVersion, 1)
        let result = try XCTUnwrap(envelope.result)
        let value = try JSONDecoder().decode(T.self, from: JSONEncoder().encode(result))
        return (value, envelope)
    }

    func testStatusFixtureDecodes() throws {
        let (status, envelope) = try decodeEnvelope("status_get", as: StatusResult.self)
        XCTAssertEqual(envelope.generation, 1)
        XCTAssertEqual(status.generation, 1)
        XCTAssertEqual(status.coverage.byCollector.count, 11)
        XCTAssertEqual(status.coverage.completeCount, 4)
        XCTAssertEqual(status.counts.open, 14)
        XCTAssertEqual(status.scan?.state, "completed")
        XCTAssertFalse(status.coverage.incomplete.isEmpty)
    }

    func testFindingsListFixtureDecodes() throws {
        let (page, _) = try decodeEnvelope("findings_list", as: Page<FindingListItem>.self)
        XCTAssertEqual(page.items.count, 5)
        XCTAssertNotNil(page.nextCursor)
        XCTAssertFalse(page.items[0].severityValue == .unknown)
    }

    func testFindingGetFixtureDecodes() throws {
        let (detail, _) = try decodeEnvelope("finding_get", as: FindingDetailResult.self)
        XCTAssertFalse(detail.finding.evidenceRefs.isEmpty)
        XCTAssertNotNil(detail.guidance)
        XCTAssertFalse(detail.history.isEmpty)
    }

    func testInventoryAgentsActivityFixturesDecode() throws {
        let (inventory, _) = try decodeEnvelope("inventory_list", as: Page<Asset>.self)
        XCTAssertEqual(inventory.items.count, 3)
        let (agents, _) = try decodeEnvelope("agents_list", as: AgentsResult.self)
        XCTAssertFalse(agents.agents.isEmpty)
        let (activity, _) = try decodeEnvelope("activity_list", as: Page<Activity>.self)
        XCTAssertEqual(activity.items.count, 5)
    }

    func testSettingsIntelDiagnosticsFixturesDecode() throws {
        let (settingsResult, _) = try decodeEnvelope("settings_get", as: SettingsResult.self)
        let settings = settingsResult.decoded()
        XCTAssertEqual(settings.dataRetentionDays, 30)
        XCTAssertFalse(settings.paused)
        let (intel, _) = try decodeEnvelope("intel_status", as: IntelStatus.self)
        XCTAssertEqual(intel.mode, "offline")
        let (diagnostics, _) = try decodeEnvelope("diagnostics_get", as: DiagnosticsResult.self)
        XCTAssertEqual(diagnostics.schemaVersion, 3)
        XCTAssertEqual(diagnostics.collectors.count, 11)
        XCTAssertEqual(diagnostics.unsupportedCollectors.count, 3)
    }

    func testScanFixtureDecodes() throws {
        struct ScanGetResult: Decodable {
            var state: String
            var coverage: [CollectorCoverage]?
        }
        let (scan, _) = try decodeEnvelope("scan_get", as: ScanSummary.self)
        XCTAssertEqual(scan.collectorCount, 11)
        _ = ScanGetResult.self
    }

    func testUnknownEnumValuesAreTolerated() throws {
        let json = """
        {"id":"x","fingerprint":"f","rule_id":"r","rule_version":1,"asset_id":null,
         "severity":"severe_v2","confidence":"certain","lifecycle":"open",
         "coverage_status":"complete","title":"t","last_seen":"2026-12-25T10:15:30+00:00",
         "summary":"s","guidance_id":null,"first_seen":"2026-12-25T10:15:30+00:00",
         "acknowledgement_reason":null,"suppression_reason":null,"suppression_until":null,
         "resolved_at":null,"resolved_reason":null}
        """
        let item = try JSONDecoder().decode(FindingListItem.self, from: Data(json.utf8))
        XCTAssertEqual(item.severityValue, .unknown)
        XCTAssertEqual(item.confidence.value, .unknown)
    }

    func testFlexibleDateFormats() {
        XCTAssertNotNil(FlexibleDate.parse("2026-12-25T10:15:30.123456+00:00"))
        XCTAssertNotNil(FlexibleDate.parse("2026-12-25T10:15:30+00:00"))
        XCTAssertNotNil(FlexibleDate.parse("2026-12-25T10:15:30Z"))
    }
}
