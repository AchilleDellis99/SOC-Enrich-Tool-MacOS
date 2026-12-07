// swift-tools-version:5.9
//
// Test harness for the platform-independent IOC logic. The app itself is
// built with SOC.xcodeproj; this package only compiles SOC/IOCValidation.swift
// so that `swift test` can run without Xcode UI frameworks.

import PackageDescription

let package = Package(
    name: "SOCEnrichCore",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "IOCValidation", targets: ["IOCValidation"])
    ],
    targets: [
        .target(
            name: "IOCValidation",
            path: "SOC",
            exclude: [
                "Assets.xcassets", "Info.plist", "SOC.entitlements",
                "SOCApp.swift", "LookupView.swift", "IOCAnalyzerView.swift",
                "IOCAnalyzerHistory.swift", "Resolvers.swift", "SearchHistory.swift",
                "ServiceSettingsView.swift", "Localization.swift",
                "LanguageSettingsWindow.swift", "KeychainStore.swift",
                "BulkAnalysisView.swift", "QuickActions.swift"
            ],
            sources: ["IOCValidation.swift"]
        ),
        .testTarget(
            name: "IOCValidationTests",
            dependencies: ["IOCValidation"],
            path: "Tests/IOCValidationTests"
        )
    ]
)
