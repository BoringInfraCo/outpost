import AppKit
import XCTest
@testable import OutpostKit

final class PromptPreviewTests: XCTestCase {
    @MainActor
    func testCopyMatchesSnapshotExactly() async throws {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let preview = PromptPreview(text: "Review evidence independently.\n\n{\"kind\":\"scan_partial\"}\nRésumé 🔎\n")
        XCTAssertTrue(preview.copy(to: pasteboard))
        let copied = try XCTUnwrap(pasteboard.string(forType: .string))
        XCTAssertEqual(Data(copied.utf8), Data(preview.text.utf8))
    }

    @MainActor
    func testRepeatedFindingAndActivityCopyOffline() async throws {
        let api = FixtureOutpostAPI()
        let detail = try await api.finding(id: FixtureOutpostAPI.fixtureFindingHighId)
        let page = try await api.activityList(kind: nil, cursor: nil, limit: 1)
        var event = try XCTUnwrap(page.items.first)
        event.id = "0cbde09c-4458-449b-a016-2230d5b783bf"
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        for i in 0..<100 {
            let text = i.isMultiple(of: 2)
                ? PromptBuilder.finding(detail, stale: i.isMultiple(of: 4))
                : PromptBuilder.activity(event, stale: i.isMultiple(of: 3))
            let preview = PromptPreview(text: text)
            XCTAssertTrue(preview.copy(to: pasteboard))
            let copied = try XCTUnwrap(pasteboard.string(forType: .string))
            XCTAssertEqual(Data(copied.utf8), Data(preview.text.utf8))
            XCTAssertTrue(copied.contains(i.isMultiple(of: 2) ? detail.finding.id : event.id))
        }
    }
}
