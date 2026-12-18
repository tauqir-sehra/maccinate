// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Maccinate",
    // Support macOS 14 Sonoma, 15 Sequoia, 26 Tahoe, and 27+ (4 major releases; matches Swift Testing SDK)
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "MaccinateCore", targets: ["MaccinateCore"]),
        .executable(name: "Maccinate", targets: ["MaccinateApp"]),
        .executable(name: "maccinate-cli", targets: ["MaccinateCLI"])
    ],
    targets: [
        .target(
            name: "MaccinateCore",
            linkerSettings: [
                .linkedLibrary("sqlite3")
            ]
        ),
        .executableTarget(
            name: "MaccinateApp",
            dependencies: ["MaccinateCore"]
        ),
        .executableTarget(
            name: "MaccinateCLI",
            dependencies: ["MaccinateCore"]
        ),
        .testTarget(
            name: "MaccinateCoreTests",
            dependencies: ["MaccinateCore"]
        )
    ]
)
