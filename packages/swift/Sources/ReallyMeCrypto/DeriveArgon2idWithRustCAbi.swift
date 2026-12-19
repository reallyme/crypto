// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

private let rustCAbiArgon2idDerivedKeyLength = 32
private let rustCAbiArgon2idSaltMinLength = 16
private let rustCAbiArgon2idSaltMaxLength = 32

/// Argon2id key derivation backed by the ReallyMe Rust C ABI.
///
/// Argon2id uses versioned fixed-cost profiles in Rust rather than arbitrary
/// caller-supplied iteration/output parameters. The Swift facade preserves
/// that contract so package callers do not accidentally weaken unlock costs.
public struct ReallyMeRustCAbiArgon2id: Sendable {
  private let deriveKeyFunction: Argon2idDeriveKeyFunction

  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {
    deriveKeyFunction = try library.loadArgon2idDeriveKey()
  }

  public func deriveKey(kdfVersion: ReallyMeArgon2idKdfVersion, secret: [UInt8], salt: [UInt8])
    throws(ReallyMeCryptoError) -> [UInt8]
  {
    guard secret.isEmpty == false,
      (rustCAbiArgon2idSaltMinLength...rustCAbiArgon2idSaltMaxLength).contains(salt.count)
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    var derivedKey = [UInt8](repeating: 0, count: rustCAbiArgon2idDerivedKeyLength)
    let outputCapacity = derivedKey.count
    let status = secret.withUnsafeBufferPointer { secretBuffer in
      salt.withUnsafeBufferPointer { saltBuffer in
        derivedKey.withUnsafeMutableBufferPointer { outputBuffer in
          deriveKeyFunction(
            kdfVersion.rawValue,
            secretBuffer.baseAddress,
            secret.count,
            saltBuffer.baseAddress,
            salt.count,
            outputBuffer.baseAddress,
            outputCapacity
          )
        }
      }
    }

    do {
      try ReallyMeRustCAbiStatus.throwIfError(status)
    } catch {
      ReallyMeCryptoMemory.bestEffortClear(&derivedKey)
      throw error
    }
    return derivedKey
  }
}

extension ReallyMeCrypto {
  public static func deriveArgon2idKey(
    kdfVersion: ReallyMeArgon2idKdfVersion,
    secret: [UInt8],
    salt: [UInt8],
    rustCAbiLibrary: ReallyMeRustCAbiLibrary
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try ReallyMeRustCAbiArgon2id(library: rustCAbiLibrary)
      .deriveKey(kdfVersion: kdfVersion, secret: secret, salt: salt)
  }
}
