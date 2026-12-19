// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Providers compiled into the Swift package.
///
/// This lists only providers an operational code path actually routes to,
/// matching `provider_manifest.json`: post-quantum (ML-KEM/ML-DSA/SLH-DSA/X-Wing)
/// goes through the ReallyMe Rust C ABI, so no Swift-native PQ package is
/// linked. Do not add a provider here without a code path that uses it.
public enum ReallyMeCryptoProvider: String, CaseIterable, Sendable {
  case cryptoKit = "CryptoKit"
  case secureEnclaveKeychain = "Secure Enclave/Keychain"
  case cSecp256k1 = "CSecp256k1"
  case digest = "Digest"
  case rustCAbi = "ReallyMe Rust C ABI"
}

/// Compile-time provider catalog used by package consumers and conformance
/// tests to assert that Swift crypto is backed by explicit provider packages.
public enum ReallyMeCryptoProviderCatalog {
  public static let compiledProviders: [ReallyMeCryptoProvider] = [
    .cryptoKit,
    .secureEnclaveKeychain,
    .cSecp256k1,
    .digest,
    .rustCAbi,
  ]
}
