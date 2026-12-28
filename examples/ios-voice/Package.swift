// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let repoRoot = URL(fileURLWithPath: packageDir)
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .path
let rustReleaseDir = "\(repoRoot)/target/release"
let rustDebugDir = "\(repoRoot)/target/debug"
let rustLibDir = FileManager.default.fileExists(atPath: "\(rustReleaseDir)/libncmesh_voice_core.a")
    ? rustReleaseDir
    : rustDebugDir

let package = Package(
    name: "NcmeshVoiceIos",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "NcmeshVoiceCore", targets: ["NcmeshVoiceCore"]),
    ],
    targets: [
        .systemLibrary(
            name: "CNcmeshVoice",
            path: "Sources/CNcmeshVoice"
        ),
        .target(
            name: "NcmeshVoiceCore",
            dependencies: ["CNcmeshVoice"],
            path: "Sources/NcmeshVoiceCore",
            linkerSettings: [
                .unsafeFlags(["-L", rustLibDir, "-lncmesh_voice_core", "-lc++", "-lresolv"]),
                .linkedFramework("Security"),
            ]
        ),
        .testTarget(
            name: "NcmeshVoiceCoreTests",
            dependencies: ["NcmeshVoiceCore"],
            path: "Tests/NcmeshVoiceCoreTests"
        ),
    ]
)
