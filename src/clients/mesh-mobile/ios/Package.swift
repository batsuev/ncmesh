// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let repoRoot = URL(fileURLWithPath: packageDir)
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .path
let rustReleaseDir = "\(repoRoot)/target/release"
let rustDebugDir = "\(repoRoot)/target/debug"
let rustLibDir = FileManager.default.fileExists(atPath: "\(rustReleaseDir)/libncmesh_vpn_core.a")
    ? rustReleaseDir
    : rustDebugDir

let package = Package(
    name: "NcmeshIos",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "NcmeshIosCore", targets: ["NcmeshIosCore"]),
    ],
    targets: [
        .systemLibrary(
            name: "CNcmeshVpn",
            path: "Sources/CNcmeshVpn"
        ),
        .target(
            name: "NcmeshIosCore",
            dependencies: ["CNcmeshVpn"],
            path: "Sources/NcmeshIosCore",
            linkerSettings: [
                .unsafeFlags(["-L", rustLibDir, "-lncmesh_vpn_core", "-lc++", "-lresolv"]),
                .linkedFramework("Security"),
                .linkedFramework("Network"),
                .linkedFramework("NetworkExtension"),
            ]
        ),
        .testTarget(
            name: "NcmeshIosCoreTests",
            dependencies: ["NcmeshIosCore"],
            path: "Tests/NcmeshIosCoreTests"
        ),
    ]
)
