import AppKit
import SwiftUI
import XCTest
@testable import OutpostKit

@MainActor
final class ScanPresentationTests: XCTestCase {
    func testOnlyRunningAttemptsCanBeDisplayed() async throws {
        var scan = try await VisualFixtureOutpostAPI().status().scan!
        XCTAssertNil(ScanCard.progress(scan))
        scan.state = "running"
        scan.endedAt = nil
        scan.completedCollectors = 7
        XCTAssertEqual(ScanCard.progress(scan), "7 of 12 checks run")
        for invalid in [-1, 13] {
            scan.completedCollectors = invalid
            XCTAssertNil(ScanCard.progress(scan))
        }
        scan.collectorCount = 0
        scan.completedCollectors = 0
        XCTAssertNil(ScanCard.progress(scan))
    }

    func testHostedScanSequence() async throws {
        let api = FakeAPI()
        let fixture = VisualFixtureOutpostAPI()
        let previous = try await fixture.status()
        api.statusResult = .success(previous)
        api.findingsResult = try await fixture.findingsList(
            severity: nil, state: "open", category: nil, cursor: nil, limit: 100
        ).items
        let store = OutpostStore(api: api)
        await store.refreshVisible()
        let folder = ProcessInfo.processInfo.environment["OUTPOST_SCAN_CAPTURE"]
        let record = ProcessInfo.processInfo.environment["OUTPOST_SCAN_LOOP"] == "1"
        func capture(_ name: String, width: Int, dark: Bool, frame: Int? = nil, reference: Bool = false) throws {
            guard let folder else { return }
            try autoreleasepool {
                var popover = PopoverView(store: store, snapshotMode: true, width: CGFloat(width),
                                          onOpenFinding: { _ in }, onOpenExplorer: {}, onOpenSettings: {}, onQuitUI: {})
                popover.snapshotFrame = frame
                popover.snapshotCaption = reference ? "Checking editor extensions…" : nil
                let renderer = ImageRenderer(content: popover.environment(\.colorScheme, dark ? .dark : .light)
                    .environment(\.displayScale, 2))
                renderer.scale = 2
                let image = try XCTUnwrap(renderer.cgImage)
                XCTAssertEqual(image.width, 2 * width)
                let png = try XCTUnwrap(NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]))
                let file = "\(dark ? "dark" : "light")-\(width)-\(name).png"
                try png.write(to: URL(fileURLWithPath: folder).appendingPathComponent(file))
            }
        }
        for dark in [false, true] { try capture("idle", width: 400, dark: dark) }
        var active = previous
        active.scan?.state = "running"
        active.scan?.id = "active"
        active.scan?.scanId = "active"
        active.scan?.endedAt = nil
        active.scan?.startedAt = FlexibleDate(Date())
        active.scan?.completedCollectors = 7
        api.statusResult = .success(active)
        await store.refreshVisible()
        XCTAssertEqual(store.activeScan?.id, "active")
        XCTAssertEqual(store.topFindings.count, 3)
        XCTAssertEqual(store.lastSuccessfulScan, previous.scan)
        for dark in [false, true] {
            for width in [360, 400, 420] {
                try capture("scan", width: width, dark: dark, frame: 36, reference: true)
            }
            try capture("live-caption", width: 400, dark: dark, frame: 36)
            if record {
                for frame in 0..<64 {
                    try capture(String(format: "frame-%02d", frame), width: 400, dark: dark, frame: frame)
                }
            }
        }
        var finished = previous
        finished.generation += 1
        finished.scan?.id = "active"
        finished.scan?.scanId = "active"
        finished.scan?.generation = finished.generation
        finished.scan?.endedAt = FlexibleDate(Date())
        api.statusResult = .success(finished)
        await store.refreshVisible()
        XCTAssertNil(store.activeScan)
        XCTAssertEqual(store.snapshot.generation, finished.generation)
        for dark in [false, true] { try capture("result", width: 400, dark: dark) }
    }
}
