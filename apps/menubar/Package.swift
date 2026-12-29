// swift-tools-version: 6.0
import PackageDescription

// Outpost menu bar app (Architecture Revision 2.0). Swift 6.2 / Xcode 26.2
// verified locally; deployment target macOS 14 (MenuBarExtra window style,
// Observation, ImageRenderer). No third-party dependencies: the typed IPC
// client mirrors the versioned Rust DTOs in crates/outpost-ipc + apps/daemon.
let package = Package(
    name: "Outpost",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "Outpost", targets: ["Outpost"]),
        .executable(name: "OutpostParityCheck", targets: ["OutpostParityCheck"]),
        .library(name: "OutpostKit", targets: ["OutpostKit"]),
    ],
    targets: [
        .target(
            name: "OutpostKit",
            dependencies: [],
            resources: [
                .copy("Resources/Assets.xcassets"),
                .copy("Resources/Iconsets"),
            ]
        ),
        .executableTarget(
            name: "Outpost",
            dependencies: ["OutpostKit"]
        ),
        .executableTarget(
            name: "OutpostParityCheck",
            dependencies: ["OutpostKit"]
        ),
        .testTarget(
            name: "OutpostKitTests",
            dependencies: ["OutpostKit"],
            resources: [.process("Fixtures")]
        ),
    ]
)
