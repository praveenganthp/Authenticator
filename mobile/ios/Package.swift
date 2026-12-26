// swift-tools-version: 5.10
import PackageDescription

/**
 * SecureAuth iOS modular Swift Package (ADR-001, ADR-005).
 *
 * Security invariant (ADR-005):
 * `CoreNetwork` has ZERO dependency on `CoreOTP` or `CoreStorage`.
 */
let package = Package(
    name: "SecureAuthIOS",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "CoreSecurity", targets: ["CoreSecurity"]),
        .library(name: "CoreOTP", targets: ["CoreOTP"]),
        .library(name: "CoreCrypto", targets: ["CoreCrypto"]),
        .library(name: "CoreStorage", targets: ["CoreStorage"]),
        .library(name: "CoreNetwork", targets: ["CoreNetwork"]),
        .library(name: "CoreDesignSystem", targets: ["CoreDesignSystem"]),
    ],
    targets: [
        .target(
            name: "CoreSecurity",
            dependencies: []
        ),
        .target(
            name: "CoreOTP",
            dependencies: ["CoreSecurity"]
        ),
        .target(
            name: "CoreCrypto",
            dependencies: ["CoreSecurity"]
        ),
        .target(
            name: "CoreStorage",
            dependencies: ["CoreSecurity", "CoreOTP", "CoreCrypto"]
        ),
        .target(
            name: "CoreNetwork",
            dependencies: ["CoreSecurity"] // NEVER add CoreOTP or CoreStorage (ADR-005)
        ),
        .target(
            name: "CoreDesignSystem",
            dependencies: []
        ),
        .testTarget(
            name: "CoreSecurityTests",
            dependencies: ["CoreSecurity"]
        ),
        .testTarget(
            name: "CoreNetworkIsolationTests",
            dependencies: ["CoreNetwork"]
        ),
        .testTarget(
            name: "CoreOTPTests",
            dependencies: ["CoreOTP"]
        ),
    ]
)
