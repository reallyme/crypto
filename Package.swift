// swift-tools-version: 6.3
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Root manifest for `reallyme-crypto`.
//
// SwiftPM and Xcode only read a `Package.swift` at the repository root when a
// package is consumed by URL, e.g.
//
//     .package(url: "https://github.com/reallyme/crypto", .upToNextMinor(from: "0.6.0"))
//     .product(name: "ReallyMeCrypto", package: "crypto")
//
// The Swift sources live under `packages/swift/` to keep symmetry with the
// other language lanes (`packages/ts`, `packages/kotlin`); this manifest points
// its targets there explicitly so there is a single source of truth.

import Foundation
import PackageDescription

let ffiArtifactChecksum = "0000000000000000000000000000000000000000000000000000000000000000"
let ffiArtifactVersion = "0.6.0"
let ffiArtifactLocalPathOverride = ""
let unboundFfiArtifactChecksum = String(repeating: "0", count: 64)
let hasFfiArtifact =
  ffiArtifactChecksum != unboundFfiArtifactChecksum || !ffiArtifactLocalPathOverride.isEmpty
// Source-tree CI explicitly exercises the runtime loader before testing the
// linked release artifact. Require a repo-local marker as a second gate so
// inherited environment does not silently remove a release binary target.
let packageRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let runtimeFfiOverrideMarkerPath = "\(packageRoot)/.reallyme-crypto-runtime-ffi"
let runtimeFfiOverrideRequested =
  ProcessInfo.processInfo.environment["REALLYME_CRYPTO_SWIFTPM_RUNTIME_FFI"] == "1"
let useRuntimeFfiProvider =
  runtimeFfiOverrideRequested
  && FileManager.default.fileExists(atPath: runtimeFfiOverrideMarkerPath)

var cryptoTargetDependencies: [Target.Dependency] = [
  .product(name: "CSecp256k1", package: "CSecp256k1"),
  .product(name: "Digest", package: "Digest"),
  .product(name: "ReallyMeCodec", package: "codec"),
]
var cryptoSwiftSettings: [SwiftSetting] = []
var packageTargets: [Target] = []

if !useRuntimeFfiProvider && hasFfiArtifact {
  cryptoTargetDependencies.append("ReallyMeCryptoFFI")
  cryptoSwiftSettings.append(.define("REALLYME_CRYPTO_LINKED_FFI"))
  if ffiArtifactLocalPathOverride.isEmpty {
    packageTargets.append(
      .binaryTarget(
        name: "ReallyMeCryptoFFI",
        url:
          "https://github.com/reallyme/crypto/releases/download/v\(ffiArtifactVersion)/ReallyMeCryptoFFI.xcframework.zip",
        checksum: ffiArtifactChecksum
      )
    )
  } else {
    packageTargets.append(
      .binaryTarget(
        name: "ReallyMeCryptoFFI",
        path: ffiArtifactLocalPathOverride
      )
    )
  }
} else if !useRuntimeFfiProvider {
  // SwiftPM resolves dependencies for tooling before a release artifact is
  // bound. Compiling this source still requires an explicit FFI provider.
  cryptoSwiftSettings.append(.define("REALLYME_CRYPTO_UNBOUND_FFI"))
}

packageTargets.append(
  .target(
    name: "ReallyMeCrypto",
    dependencies: cryptoTargetDependencies + [
      "ReallyMeCryptoProto",
      .product(name: "SwiftProtobuf", package: "swift-protobuf"),
    ],
    path: "packages/swift/Sources/ReallyMeCrypto",
    swiftSettings: cryptoSwiftSettings
  )
)
packageTargets.append(
  .target(
    name: "ReallyMeCryptoProto",
    dependencies: [
      .product(name: "SwiftProtobuf", package: "swift-protobuf")
    ],
    path: "gen/swift"
  )
)
packageTargets.append(
  .target(
    name: "ReallyMeCryptoProtoAdapters",
    dependencies: [
      "ReallyMeCrypto",
      "ReallyMeCryptoProto",
    ],
    path: "packages/swift/Sources/ReallyMeCryptoProtoAdapters"
  )
)
packageTargets.append(
  .testTarget(
    name: "ReallyMeCryptoTests",
    dependencies: [
      "ReallyMeCrypto",
      "ReallyMeCryptoProto",
      "ReallyMeCryptoProtoAdapters",
      .product(name: "ReallyMeCodec", package: "codec"),
    ],
    path: "packages/swift/Tests/ReallyMeCryptoTests"
  )
)

let package = Package(
  name: "reallyme-crypto",
  platforms: [
    .macOS(.v13),
    .iOS(.v16),
  ],
  products: [
    .library(
      name: "ReallyMeCrypto",
      targets: ["ReallyMeCrypto"]
    ),
    .library(
      name: "ReallyMeCryptoProto",
      targets: ["ReallyMeCryptoProto"]
    ),
    .library(
      name: "ReallyMeCryptoProtoAdapters",
      targets: ["ReallyMeCryptoProtoAdapters"]
    ),
  ],
  dependencies: [
    .package(
      url: "https://github.com/reallyme/codec",
      .upToNextMinor(from: "0.5.0")
    ),
    .package(
      url: "https://github.com/reallyme/CSecp256k1",
      .upToNextMinor(from: "0.1.0")
    ),
    // Digest supplies SHA-3 (CryptoKit has none). Post-quantum goes
    // through the ReallyMe Rust C ABI per provider_manifest.json, so no
    // Swift-native PQ package (SwiftKyber/SwiftDilithium) is linked.
    .package(
      url: "https://github.com/leif-ibsen/Digest",
      from: "1.13.0"
    ),
    .package(
      url: "https://github.com/apple/swift-protobuf.git",
      from: "1.44.0"
    ),
  ],
  targets: packageTargets
)
