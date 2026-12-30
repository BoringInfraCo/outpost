import XCTest
import SwiftUI
@testable import OutpostKit

final class ScanGridTests: XCTestCase {
    private func cells(_ frame: Int, dark: Bool = false) -> [ScanGridModel.Cell] {
        var cells: [ScanGridModel.Cell] = []
        ScanGridModel.draw(frame: frame, dark: dark) { cells.append($0) }
        return cells
    }

    func testClockBoundariesAndWraparound() {
        XCTAssertEqual(ScanGridModel.frame(elapsed: .milliseconds(-1)), 0)
        for frame in 0..<64 {
            let start = Duration.milliseconds(frame * 70)
            XCTAssertEqual(ScanGridModel.frame(elapsed: start), frame)
            XCTAssertEqual(ScanGridModel.frame(elapsed: start + .milliseconds(70) - .nanoseconds(1)), frame)
            XCTAssertEqual(ScanGridModel.frame(elapsed: start + .milliseconds(4_480 * 5000)), frame)
        }
        XCTAssertEqual(ScanGridModel.frame(elapsed: .milliseconds(2520)), ScanGridModel.stillFrame)
        XCTAssertEqual(ScanGridModel.frame(elapsed: .milliseconds(4480)), 0)
        XCTAssertEqual(cells(-1), cells(63))
        XCTAssertEqual(cells(64), cells(0))
    }

    func testSweepAndTiesToEven() {
        let samples: [(Int, Int, CGFloat, CGFloat, CGFloat)] = [
            // Frame, leading column, leading tile side and radius, next tile side.
            (0, 0, 18, 5, 11), (16, 4, 18, 5, 14), (32, 9, 18, 5, 11),
            (36, 10, 18, 5, 12), (63, 17, 17, 4.5, 16)
        ]
        for (frame, column, side, radius, nextSide) in samples {
            for dark in [false, true] {
                let all = cells(frame, dark: dark)
                let main = all[column * 5 + ScanGridModel.mainRows[column]]
                XCTAssertEqual(main.side, side)
                XCTAssertEqual(main.radius, radius)
                let next = (column + 1) % 18
                XCTAssertEqual(all[next * 5 + ScanGridModel.mainRows[next]].side, nextSide)
                XCTAssertEqual(all[column * 5].radius, 2)
                XCTAssertEqual(all[column * 5].ink, dark ? 0xFB9DC5 : 0xFF93BE)
                XCTAssertEqual(all[next * 5].radius, 1)
                XCTAssertEqual(all[next * 5].ink, dark ? 0x897B89 : 0x9C858E)
            }
        }
    }

    func testAllFramesAndPalette() {
        let rows = [3,2,1,2,3,2,1,1,2,3,2,1,2,3,3,2,1,2]
        for frame in 0..<64 {
            for dark in [false, true] {
                let all = cells(frame, dark: dark)
                XCTAssertEqual(all.count, 90)
                XCTAssertEqual(all.filter { $0.side > 0 }.count, 20)
                for (index, cell) in all.enumerated() {
                    let (x, y) = index.quotientAndRemainder(dividingBy: 5)
                    XCTAssertEqual(cell.center, CGPoint(x: 9 + x * 18, y: 9 + y * 18))
                    XCTAssertTrue((1...5).contains(cell.radius))
                    XCTAssertEqual((cell.radius * 2).rounded(), cell.radius * 2)
                    let main = rows[x] == y
                    let mirrored = (x == 13 && y == 1) || (x == 16 && y == 3)
                    guard main || mirrored else {
                        XCTAssertEqual(cell.side, 0)
                        continue
                    }
                    XCTAssertTrue((11...18).contains(cell.side))
                    XCTAssertEqual(cell.side.rounded(), cell.side)
                    XCTAssertEqual(cell.ink, 0x231E22)
                    if mirrored { XCTAssertEqual(cell.radius, 1.5) }
                    switch x {
                    case 2, 8, 14: XCTAssertEqual(cell.tile, 0xD6EB80)
                    case 5, 12, 16: XCTAssertEqual(cell.tile, 0x8BD9FF)
                    default: XCTAssertEqual(cell.tile, dark ? 0xFB9DC5 : 0xFF93BE)
                    }
                }
            }
        }
    }

    @MainActor
    func testStaticAndReducedMotionUseApprovedStill() throws {
        func render(animate: Bool, frame: Int?, reduceMotion: Bool) throws -> Data {
            let renderer = ImageRenderer(content:
                ScanGrid(dark: true, animate: animate, frozenFrame: frame)
                    .content(reduceMotion: reduceMotion)
                    .frame(width: 324, height: 90)
                    .environment(\.scanGridTick, { _ in XCTFail("Static mode scheduled a tick") })
            )
            renderer.scale = 2
            let image = try XCTUnwrap(renderer.cgImage)
            XCTAssertEqual(image.width, 648)
            XCTAssertEqual(image.height, 180)
            return try XCTUnwrap(image.dataProvider?.data) as Data
        }
        let approved = try render(animate: true, frame: 36, reduceMotion: false)
        XCTAssertEqual(try render(animate: false, frame: nil, reduceMotion: false), approved)
        XCTAssertEqual(try render(animate: true, frame: nil, reduceMotion: true), approved)
        XCTAssertNotEqual(try render(animate: true, frame: 0, reduceMotion: false), approved)
    }
}
