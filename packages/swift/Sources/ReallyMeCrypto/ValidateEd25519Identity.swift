// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation

/// Identity-bearing Ed25519 envelopes must use the same point policy as Rust verification.
/// CryptoKit accepts low-order and noncanonical encodings as public-key objects, so the
/// bundled Rust decoder is the authority for these boundaries.
enum ReallyMeEd25519Identity {
  private static let publicKeyLength = CurveWidths.ed25519PublicKeyLength

  private final class ProviderCache: @unchecked Sendable {
    private let lock = NSLock()
    private var configuredLibrary: ReallyMeRustCAbiLibrary?
    private var cachedPath: String?
    private var cachedLibrary: ReallyMeRustCAbiLibrary?

    func configure(_ library: ReallyMeRustCAbiLibrary) {
      lock.lock()
      defer { lock.unlock() }
      configuredLibrary = library
    }

    func resolve() throws(ReallyMeCryptoError) -> ReallyMeRustCAbiLibrary {
      lock.lock()
      defer { lock.unlock() }
      if let configuredLibrary {
        return configuredLibrary
      }
      #if REALLYME_CRYPTO_LINKED_FFI
        if let cachedLibrary {
          return cachedLibrary
        }
        let library = try ReallyMeRustCAbiLibrary.bundledProvider()
        cachedLibrary = library
        return library
      #else
        guard let path = ProcessInfo.processInfo.environment["REALLYME_CRYPTO_FFI_LIBRARY_PATH"],
          !path.isEmpty
        else {
          throw ReallyMeCryptoError.providerFailure
        }
        if cachedPath == path, let cachedLibrary {
          return cachedLibrary
        }
        let library = try ReallyMeRustCAbiLibrary(path: path)
        cachedPath = path
        cachedLibrary = library
        return library
      #endif
    }
  }

  private static let cache = ProviderCache()

  static func configureProvider(_ library: ReallyMeRustCAbiLibrary) {
    cache.configure(library)
  }

  static func validate(_ publicKey: [UInt8]) throws(ReallyMeCryptoError) {
    guard publicKey.count == publicKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    let library = try cache.resolve()
    let decode = try library.loadEd25519DecodePublicKey()
    var decoded = [UInt8](repeating: 0, count: publicKeyLength)
    defer {
      for index in decoded.indices {
        decoded[index] = 0
      }
    }
    let status = publicKey.withUnsafeBufferPointer { input in
      decoded.withUnsafeMutableBufferPointer { output in
        decode(input.baseAddress, input.count, output.baseAddress, output.count)
      }
    }
    try ReallyMeRustCAbiStatus.throwIfError(status)
    guard decoded == publicKey else {
      throw ReallyMeCryptoError.providerFailure
    }
  }
}
