import SwiftUI

/// Decorative animation only. No cell represents a collector or a finding.
enum ScanGridModel {
    static let referenceSize = CGSize(width: 324, height: 90)
    static let frameCount = 64
    static let stillFrame = 36
    private static let tickMilliseconds = 70
    static let interval = Double(tickMilliseconds) / 1_000
    static let mainRows = [3, 2, 1, 2, 3, 2, 1, 1, 2, 3, 2, 1, 2, 3, 3, 2, 1, 2]

    struct Cell: Equatable {
        let center: CGPoint
        let side: CGFloat
        let radius: CGFloat
        let tile: UInt32
        let ink: UInt32
    }

    static func frame(elapsed: Duration) -> Int {
        guard elapsed > .zero else { return 0 }
        // Integer time avoids advancing a frame early at a floating-point boundary.
        let (seconds, attoseconds) = elapsed.components
        let loopMilliseconds = frameCount * tickMilliseconds
        let millis = Int(seconds % Int64(loopMilliseconds)) * 1_000 + Int(attoseconds / 1_000_000_000_000_000)
        return (millis / tickMilliseconds) % frameCount
    }

    static func draw(frame: Int, dark: Bool, emit: (Cell) -> Void) {
        let phase = Double((frame % frameCount + frameCount) % frameCount) * 18 / Double(frameCount)
        let pink: UInt32 = dark ? 0xFB9DC5 : 0xFF93BE
        let muted: UInt32 = dark ? 0x897B89 : 0x9C858E
        for (x, mainRow) in mainRows.enumerated() {
            let age = (phase - Double(x) + 18).truncatingRemainder(dividingBy: 18)
            let k = max(0, 1 - age / 7)
            let side = (11 + 7 * max(k, age - 17)).rounded(.toNearestOrEven)
            let mainRadius = (3 + 7 * k).rounded(.toNearestOrEven) / 2
            let tile: UInt32 = switch x {
            case 2, 8, 14: 0xD6EB80
            case 5, 12, 16: 0x8BD9FF
            default: pink
            }
            let mirrored = x == 3 || x == 8 || x == 13 || x == 16
            for y in 0..<5 {
                let main = y == mainRow
                let tiled = main || (mirrored && y == 4 - mainRow)
                let radius = tiled ? (main ? mainRadius : 1.5) : (age < 1 ? 2 : 1)
                emit(Cell(center: CGPoint(x: 9 + x * 18, y: 9 + y * 18),
                          side: tiled ? side : 0, radius: radius,
                          tile: tile, ink: tiled ? 0x231E22 : (age < 1 ? pink : muted)))
            }
        }
    }
}

private struct ScanGridTickKey: EnvironmentKey {
    static let defaultValue: (@Sendable (Int) -> Void)? = nil
}

public extension EnvironmentValues {
    /// Optional test observer. Records animation ticks, never parent-store changes.
    var scanGridTick: (@Sendable (Int) -> Void)? {
        get { self[ScanGridTickKey.self] }
        set { self[ScanGridTickKey.self] = newValue }
    }
}

struct ScanGrid: View {
    let dark: Bool
    let animate: Bool
    var frozenFrame: Int? = nil
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        content(reduceMotion: reduceMotion)
            .accessibilityHidden(true)
    }

    // SwiftUI exposes Reduce Motion as a read-only environment value.
    // Keeping this decision separate lets tests exercise both settings.
    @ViewBuilder
    func content(reduceMotion: Bool) -> some View {
        if reduceMotion {
            GridCanvas(frame: ScanGridModel.stillFrame, dark: dark)
        } else if let frozenFrame {
            GridCanvas(frame: frozenFrame, dark: dark)
        } else if animate {
            AnimatedGrid(dark: dark)
        } else {
            GridCanvas(frame: ScanGridModel.stillFrame, dark: dark)
        }
    }
}

/// Removing this subtree tears down the single timeline and its monotonic origin.
private struct AnimatedGrid: View {
    let dark: Bool
    @State private var origin = ContinuousClock.now
    @State private var start = Date.now
    @Environment(\.scanGridTick) private var tick

    var body: some View {
        TimelineView(.periodic(from: start, by: ScanGridModel.interval)) { _ in
            let frame = ScanGridModel.frame(elapsed: origin.duration(to: .now))
            let _ = tick?(frame)
            GridCanvas(frame: frame, dark: dark)
        }
    }
}

private struct GridCanvas: View {
    let frame: Int
    let dark: Bool

    // Native non-antialiased ellipses overfill tiny dots. These nine symmetric
    // vector circles use the reference's integer half-widths per row at 2×.
    // Build the paths once, then let the canvas scale the whole grid uniformly.
    private static let circles: [Path] = [
        [1, 2], [1, 2, 3], [2, 3, 4, 4], [2, 3, 4, 5, 5],
        [2, 4, 5, 5, 6, 6], [2, 4, 5, 6, 6, 7, 7],
        [3, 4, 6, 6, 7, 8, 8, 8], [3, 5, 6, 7, 8, 8, 9, 9, 9],
        [3, 5, 6, 7, 8, 9, 9, 10, 10, 10]
    ].map { rows in
        var path = Path()
        for (index, halfWidth) in rows.enumerated() {
            let width = CGFloat(halfWidth)
            let y = CGFloat(index - rows.count) / 2
            path.addRect(CGRect(x: -width / 2, y: y, width: width, height: 0.5))
            path.addRect(CGRect(x: -width / 2, y: -y - 0.5, width: width, height: 0.5))
        }
        return path
    }

    static func fill(_ rgb: UInt32) -> GraphicsContext.Shading {
        .color(Color(.sRGB, red: Double(rgb >> 16) / 255,
                     green: Double((rgb >> 8) & 255) / 255, blue: Double(rgb & 255) / 255))
    }

    var body: some View {
        Canvas { context, size in
            let ref = ScanGridModel.referenceSize
            let scale = min(1, size.width / ref.width, size.height / ref.height)
            guard scale > 0 else { return }
            context.translateBy(x: (size.width - ref.width * scale) / 2,
                                y: (size.height - ref.height * scale) / 2)
            context.scaleBy(x: scale, y: scale)
            let crisp = FillStyle(antialiased: false)
            ScanGridModel.draw(frame: frame, dark: dark) { cell in
                let center = CGRect(origin: cell.center, size: .zero)
                if cell.side > 0 {
                    let half = cell.side / 2
                    context.fill(Path(center.insetBy(dx: -half, dy: -half)), with: Self.fill(cell.tile),
                                 style: crisp)
                }
                let dot = Self.circles[Int(cell.radius * 2) - 2]
                context.fill(dot.offsetBy(dx: cell.center.x, dy: cell.center.y),
                             with: Self.fill(cell.ink), style: crisp)
            }
        }
    }
}
