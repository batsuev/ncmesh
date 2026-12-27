// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let repoRoot = packageDir
    .deletingLastPathComponent() // mesh-desktop
    .deletingLastPathComponent() // clients
    .deletingLastPathComponent() // src
    .deletingLastPathComponent() // ncmesh
let rustReleaseDir = repoRoot.appendingPathComponent("target/release").path
let rustDebugDir = repoRoot.appendingPathComponent("target/debug").path

let rustLinkerSearchFlags: [String] = {
    let fm = FileManager.default
    let releaseLib = repoRoot.appendingPathComponent("target/release/libncmesh_vpn_core.a").path
    let debugLib = repoRoot.appendingPathComponent("target/debug/libncmesh_vpn_core.a").path
    if fm.fileExists(atPath: releaseLib) {
        return ["-L", rustReleaseDir]
    } else if fm.fileExists(atPath: debugLib) {
        return ["-L", rustDebugDir]
    }
    return ["-L", rustReleaseDir, "-L", rustDebugDir]
}()

let package = Package(
    name: "NcmeshDesktop",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "NcmeshCore",
            targets: ["NcmeshCore"]
        ),
        .executable(
            name: "NcmeshApp",
            targets: ["NcmeshApp"]
        )
    ],
    targets: [
        .systemLibrary(
            name: "CNcmeshVpn",
            path: "Sources/CNcmeshVpn"
        ),
        .target(
            name: "NcmeshCore",
            dependencies: ["CNcmeshVpn"],
            path: "Sources/NcmeshCore",
            linkerSettings: [
                .unsafeFlags(rustLinkerSearchFlags),
                .linkedLibrary("ncmesh_vpn_core"),
                .linkedLibrary("c++"),
                .linkedLibrary("resolv"),
                .linkedFramework("Security"),
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("IOKit"),
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("NetworkExtension"),
                .linkedFramework("SystemExtensions"),
                .linkedFramework("AppKit"),
                .linkedFramework("Foundation")
            ]
        ),
        .executableTarget(
            name: "NcmeshApp",
            dependencies: ["NcmeshCore"],
            path: "Sources/NcmeshApp"
        ),
        .testTarget(
            name: "NcmeshCoreTests",
            dependencies: ["NcmeshCore"],
            path: "Tests/NcmeshCoreTests"
        )
    ]
)
