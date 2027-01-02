// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FeedbackIntakeClient",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "FeedbackIntakeClient",
            targets: ["FeedbackIntakeClient"]
        ),
    ],
    dependencies: [
        // Blind RSA for one-time tokens, which CryptoKit lacks. See docs/one-time-tokens.md.
        .package(url: "https://github.com/apple/swift-crypto.git", "4.3.0"..<"6.0.0"),
    ],
    targets: [
        .target(
            name: "FeedbackIntakeClient",
            dependencies: [.product(name: "CryptoExtras", package: "swift-crypto")],
            path: "swift/Sources/FeedbackIntakeClient"
        ),
        .testTarget(
            name: "FeedbackIntakeClientTests",
            dependencies: [
                "FeedbackIntakeClient",
                .product(name: "CryptoExtras", package: "swift-crypto"),
            ],
            path: "swift/Tests/FeedbackIntakeClientTests"
        ),
    ]
)
