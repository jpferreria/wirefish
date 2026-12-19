// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Wirefish",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "WirefishCore",
            targets: ["WirefishCore"]
        ),
        .executable(
            name: "Wirefish",
            targets: ["Wirefish"]
        )
    ],
    targets: [
        .target(
            name: "WirefishCore",
            resources: [
                .process("Resources")
            ]
        ),
        .executableTarget(
            name: "Wirefish",
            dependencies: ["WirefishCore"],
            resources: [
                .process("Resources")
            ]
        ),
        .testTarget(
            name: "WirefishCoreTests",
            dependencies: ["WirefishCore"]
        )
    ]
)
