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
    targets: [
        .target(
            name: "FeedbackIntakeClient",
            path: "swift/Sources/FeedbackIntakeClient"
        ),
        .testTarget(
            name: "FeedbackIntakeClientTests",
            dependencies: ["FeedbackIntakeClient"],
            path: "swift/Tests/FeedbackIntakeClientTests"
        ),
    ]
)
