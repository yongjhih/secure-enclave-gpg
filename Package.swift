// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "secure-enclave-gpg",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "se-gpg", targets: ["se-gpg"]),
        .library(name: "SEGPGCore", targets: ["SEGPGCore"])
    ],
    targets: [
        .target(
            name: "SEGPGCore",
            dependencies: []
        ),
        .executableTarget(
            name: "se-gpg",
            dependencies: ["SEGPGCore"]
        ),
        .testTarget(
            name: "SEGPGCoreTests",
            dependencies: ["SEGPGCore"]
        )
    ]
)
