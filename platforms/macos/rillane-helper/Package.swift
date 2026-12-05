// swift-tools-version:5.9
// RIL-037 helper/extension boundary skeleton (SMAppService upgrade path).
//
// CODE-FIRST: never compiled — the verification seat is Linux (no swift
// toolchain); the first `swift build` / Xcode build on a real Mac is the
// syntax gate (see platforms/macos/README.md, 代码先行，验证待设备).
//
// Boundary note: v1 macOS takeover runs rillaned as the root LaunchDaemon
// (existing platforms/launchd face) and this package is NOT in that path —
// it scaffolds the future GUI-app upgrade path where a launchd helper
// (registered via SMAppService) owns the privileged utun/route verbs and an
// unprivileged app drives it. macOS 13+ (SMAppService entry point).
import PackageDescription

let package = Package(
    name: "rillane-helper",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(
            name: "RillaneHelper",
            path: "Sources/RillaneHelper"
        )
    ]
)
