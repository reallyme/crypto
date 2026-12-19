// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

extension ReallyMeCryptoProviders {
  static func resolveBundledProvider() -> ReallyMeCryptoProviders {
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

extension ReallyMeCrypto {
  func requireRustCAbiLibrary() throws(ReallyMeCryptoError) -> ReallyMeRustCAbiLibrary {
    guard let library = providers.rustCAbiLibrary else {
      throw ReallyMeCryptoError.providerFailure
    }
    ReallyMeEd25519Identity.configureProvider(library)
    return library
  }
}
