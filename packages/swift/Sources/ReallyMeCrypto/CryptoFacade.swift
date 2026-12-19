// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

public enum ReallyMeRustCAbiProviderDiagnostic: Equatable, Sendable {
  case bundledProviderNotLinked
  case bundledProviderLoadFailed
}

/// Provider configuration for the Swift facade.
///
/// Apple-native providers are always available through the package's normal
/// platform APIs. Release SwiftPM packages also ship and link the Rust C ABI
/// provider; local source-tree development can still pass an explicitly loaded
/// dynamic library when testing a freshly built `crypto-ffi`.
public struct ReallyMeCryptoProviders: Sendable {
  public let rustCAbiLibrary: ReallyMeRustCAbiLibrary?
  public let rustCAbiDiagnostic: ReallyMeRustCAbiProviderDiagnostic?

  public init(
    rustCAbiLibrary: ReallyMeRustCAbiLibrary? = nil,
    rustCAbiDiagnostic: ReallyMeRustCAbiProviderDiagnostic? = nil
  ) {
    self.rustCAbiLibrary = rustCAbiLibrary
    self.rustCAbiDiagnostic = rustCAbiDiagnostic
  }

  public static var `default`: ReallyMeCryptoProviders {
    #if REALLYME_CRYPTO_LINKED_FFI
      do {
        return ReallyMeCryptoProviders(
          rustCAbiLibrary: try ReallyMeRustCAbiLibrary.bundledProvider())
      } catch {
        return ReallyMeCryptoProviders(rustCAbiDiagnostic: .bundledProviderLoadFailed)
      }
    #else
      return ReallyMeCryptoProviders(rustCAbiDiagnostic: .bundledProviderNotLinked)
    #endif
  }
}

/// Generic package facade. Algorithm-specific types remain available for
/// callers that want direct provider access; this facade gives consumers a
/// stable typed route and rejects algorithm/operation combinations that the
/// selected method does not define.
public struct ReallyMeCrypto: Sendable {
  public let providers: ReallyMeCryptoProviders

  public init(providers: ReallyMeCryptoProviders = .default) {
    self.providers = providers
  }

  func requireRustCAbiLibrary() throws(ReallyMeCryptoError) -> ReallyMeRustCAbiLibrary {
    guard let library = providers.rustCAbiLibrary else {
      throw ReallyMeCryptoError.providerFailure
    }
    return library
  }
}
