import XCTest
@testable import OutpostKit

final class TowerIdentityTests: XCTestCase {
    func testVersionTitleUsesOnlyTheShortVersion() {
        XCTAssertEqual(OutpostVersion.displayTitle(from: [
            "CFBundleShortVersionString": "0.1.3", "CFBundleVersion": "10"
        ]), "Outpost 0.1.3")
        XCTAssertEqual(OutpostVersion.displayTitle(from: [
            "CFBundleShortVersionString": "0.2.0", "CFBundleVersion": "11"
        ]), "Outpost 0.2.0")
        XCTAssertEqual(OutpostVersion.displayTitle(from: ["CFBundleVersion": "10"]), "Outpost")
        XCTAssertEqual(OutpostVersion.displayTitle(from: nil), "Outpost")
    }

    func testBundledArtworkLoads() {
        XCTAssertTrue(OutpostAssets.missingResourceNames().isEmpty, "missing: \(OutpostAssets.missingResourceNames())")
        let status = OutpostAssets.nsImage(named: OutpostAssets.statusTemplate, template: true)
        XCTAssertNotNil(status)
        XCTAssertEqual(status?.isTemplate, true)
    }

    func testIllustrationMappingIsDeterministic() {
        XCTAssertEqual(
            OutpostAssets.illustrationName(ruleId: "toolchain.node.outdated", title: "Outdated Node.js version", summary: ""),
            OutpostAssets.developerTools
        )
        XCTAssertEqual(
            OutpostAssets.illustrationName(ruleId: "editor.extension.new", title: "New editor extension", summary: ""),
            OutpostAssets.editorExtensions
        )
        XCTAssertEqual(
            OutpostAssets.illustrationName(ruleId: "coverage.scan.uv", title: "Multiple uv installations", summary: ""),
            OutpostAssets.scanCoverage
        )
        XCTAssertEqual(
            OutpostAssets.illustrationName(ruleId: "agent.permission.permissive", title: "Declared agent permissions", summary: ""),
            OutpostAssets.tower
        )
    }

    func testEvidenceRowsUseOnlyPresentFields() async throws {
        let api = VisualFixtureOutpostAPI()
        let detail = try await api.finding(id: VisualFixtureOutpostAPI.nodeFindingId)
        let rows = FindingEvidence.rows(for: detail.finding)
        XCTAssertEqual(rows.map(\.label), ["Installed", "Managed by", "Location", "Last observed"])
        XCTAssertEqual(rows[0].value, "v22.14.0")
        XCTAssertEqual(rows[1].value, "nvm")
        XCTAssertEqual(rows[2].value, "~/.nvm/versions/node/v22.14.0")

        let other = try await api.finding(id: VisualFixtureOutpostAPI.editorFindingId)
        let otherRows = FindingEvidence.rows(for: other.finding)
        XCTAssertFalse(otherRows.contains(where: { $0.label == "Installed" }))
        XCTAssertTrue(otherRows.contains(where: { $0.label == "Last observed" }))

        var linked = detail.finding
        linked.assetId = "asset-node"
        linked.evidenceRefs = []
        let asset = Asset(
            id: "asset-node", kind: LossyEnum(.runtime), ecosystem: "node", canonicalName: "node",
            version: "22.14.0", source: "nvm", locationLabel: "~/.nvm/versions/node/v22.14.0",
            firstSeen: FlexibleDate(Date()), lastSeen: FlexibleDate(Date()), confidence: LossyEnum(.high)
        )
        let assetRows = FindingEvidence.rows(for: linked, asset: asset)
        XCTAssertEqual(assetRows.map(\.label), ["Installed", "Managed by", "Location", "Last observed"])
        XCTAssertEqual(assetRows[0].value, "22.14.0")
        XCTAssertEqual(assetRows[1].value, "nvm")

        let mismatched = FindingEvidence.rows(for: linked, asset: Asset(
            id: "other", kind: LossyEnum(.runtime), ecosystem: "node", canonicalName: "node",
            version: "1.0.0", source: "fnm", locationLabel: "~/.fnm",
            firstSeen: FlexibleDate(Date()), lastSeen: FlexibleDate(Date()), confidence: LossyEnum(.high)
        ))
        XCTAssertFalse(mismatched.contains(where: { $0.label == "Installed" }))
    }

    func testVisualFixtureCounts() async throws {
        let status = try await VisualFixtureOutpostAPI().status()
        XCTAssertEqual(status.counts.open, 19)
        XCTAssertEqual(status.counts.actionable, 0)
        XCTAssertEqual(status.counts.severity?["low"], 4)
        XCTAssertEqual(status.counts.severity?["info"], 15)
        XCTAssertEqual(status.coverage.completeCount, 6)
        XCTAssertEqual(status.coverage.totalCount, 12)
        XCTAssertEqual(status.coverage.byCollector.filter { $0.status.value == .partial }.count, 5)
        XCTAssertEqual(status.coverage.byCollector.filter { $0.status.value == .skipped }.count, 1)
    }

    func testHomeRelativeSanitization() {
        let home = NSHomeDirectory()
        XCTAssertEqual(FindingEvidence.sanitize(home + "/.nvm/bin/node"), "~/.nvm/bin/node")
        XCTAssertEqual(FindingEvidence.sanitize("~/.nvm/bin/node"), "~/.nvm/bin/node")
    }
}
