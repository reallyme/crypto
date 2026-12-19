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

// One successful dlopen owns one dlclose. The public library can be
// shared, but its underlying ownership token must never be copied.
struct RustCAbiSource: ~Copyable, Sendable {
  // Only a linked build can construct the address-free state. Keep the
  // address confined to the loader and symbol lookup in this file.
  fileprivate let handleAddress: UInt?

  static var linkedProviderAvailable: Bool {
    #if REALLYME_CRYPTO_LINKED_FFI
      return true
    #else
      return false
    #endif
  }

  static func linkedProvider() throws(ReallyMeCryptoError) -> RustCAbiSource {
    #if REALLYME_CRYPTO_LINKED_FFI
      return RustCAbiSource(linkedSymbols: ())
    #else
      throw ReallyMeCryptoError.providerFailure
    #endif
  }

  #if REALLYME_CRYPTO_LINKED_FFI
    private init(linkedSymbols _: Void) {
      handleAddress = nil
    }
  #endif

  init(absolutePath path: String) throws(ReallyMeCryptoError) {
    #if canImport(Darwin)
      guard ReallyMeRustCAbiLibrary.isAbsolutePath(path) else {
        throw ReallyMeCryptoError.invalidInput
      }
      guard FileManager.default.fileExists(atPath: path) else {
        throw ReallyMeCryptoError.dynamicLibraryNotFound
      }
      guard let loadedHandle = dlopen(path, RTLD_NOW | RTLD_LOCAL) else {
        throw ReallyMeCryptoError.dynamicLibraryLoadFailed
      }
      handleAddress = UInt(bitPattern: loadedHandle)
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
}

extension ReallyMeRustCAbiLibrary {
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
      if source.handleAddress == nil {
        guard let function = linkedSymbol.linkedFunction as? Function else {
          throw ReallyMeCryptoError.providerFailure
        }
        return RustCAbiBinding(library: self, address: function)
      }
    #endif
    #if canImport(Darwin)
      guard let handleAddress = source.handleAddress,
        let handle = UnsafeMutableRawPointer(bitPattern: handleAddress)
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
