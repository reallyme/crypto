// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#if REALLYME_CRYPTO_UNBOUND_FFI
  #error("Bind the ReallyMeCrypto FFI artifact or configure the source-tree FFI provider.")
#endif

import Foundation

#if canImport(Darwin)
  import Darwin
#endif

/// Runtime handle for the ReallyMe Rust C ABI provider.
///
/// Release SwiftPM packages link the bundled `ReallyMeCryptoFFI` binary target
/// and resolve symbols directly. The path-based initializer is retained for
/// local Rust development and tests against freshly built dynamic libraries;
/// it accepts only absolute paths so resolution never depends on a mutable
/// process working directory.
public final class ReallyMeRustCAbiLibrary: Sendable {
  // Store the immutable process-local handle address as a Sendable scalar.
  // Pointer reconstruction is confined to the Darwin loader calls below, so
  // callers cannot observe or mutate the raw handle across isolation domains.
  private let handleAddress: UInt?
  private let usesLinkedSymbols: Bool

  public static var isBundledProviderAvailable: Bool {
    #if REALLYME_CRYPTO_LINKED_FFI
      return true
    #else
      return false
    #endif
  }

  public static func bundledProvider() throws(ReallyMeCryptoError) -> ReallyMeRustCAbiLibrary {
    #if REALLYME_CRYPTO_LINKED_FFI
      return ReallyMeRustCAbiLibrary(linkedSymbols: ())
    #else
      throw ReallyMeCryptoError.providerFailure
    #endif
  }

  #if REALLYME_CRYPTO_LINKED_FFI
    private init(linkedSymbols _: Void) {
      handleAddress = nil
      usesLinkedSymbols = true
    }
  #endif

  public init(path: String) throws(ReallyMeCryptoError) {
    #if canImport(Darwin)
      guard (path as NSString).isAbsolutePath else {
        throw ReallyMeCryptoError.invalidInput
      }
      guard FileManager.default.fileExists(atPath: path) else {
        throw ReallyMeCryptoError.dynamicLibraryNotFound
      }
      guard let loadedHandle = dlopen(path, RTLD_NOW | RTLD_LOCAL) else {
        throw ReallyMeCryptoError.dynamicLibraryLoadFailed
      }
      handleAddress = UInt(bitPattern: loadedHandle)
      usesLinkedSymbols = false
    #else
      _ = path
      throw ReallyMeCryptoError.unsupportedPlatform
    #endif
  }

  deinit {
    #if canImport(Darwin)
      if let handleAddress, let handle = UnsafeMutableRawPointer(bitPattern: handleAddress) {
        dlclose(handle)
      }
    #endif
  }

  func loadFunction<Function: Sendable>(_ symbol: StaticString, as type: Function.Type)
    throws(ReallyMeCryptoError) -> RustCAbiBinding<Function>
  {
    guard let linkedSymbol = LinkedRustCAbiSymbol(symbol) else {
      throw ReallyMeCryptoError.symbolNotFound
    }
    // dlsym only reports an address. Verify the requested calling convention
    // and pointer types against the generated ABI before resolving either path.
    guard ObjectIdentifier(type) == ObjectIdentifier(linkedSymbol.functionType) else {
      throw ReallyMeCryptoError.providerFailure
    }
    #if REALLYME_CRYPTO_LINKED_FFI
      if usesLinkedSymbols {
        guard let function = linkedSymbol.linkedFunction as? Function else {
          throw ReallyMeCryptoError.providerFailure
        }
        return RustCAbiBinding(library: self, address: function)
      }
    #endif
    #if canImport(Darwin)
      guard let handleAddress, let handle = UnsafeMutableRawPointer(bitPattern: handleAddress)
      else {
        throw ReallyMeCryptoError.providerFailure
      }
      guard let rawSymbol = dlsym(handle, linkedSymbol.rawValue) else {
        throw ReallyMeCryptoError.symbolNotFound
      }
      return RustCAbiBinding(library: self, address: unsafeBitCast(rawSymbol, to: Function.self))
    #else
      throw ReallyMeCryptoError.unsupportedPlatform
    #endif
  }
}
