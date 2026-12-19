// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

private let rustCAbiBip340SchnorrSecretKeyLength = PrimitiveWidths.bip340SchnorrSecretKeyLength
private let rustCAbiBip340SchnorrPublicKeyLength = PrimitiveWidths.bip340SchnorrPublicKeyLength
private let rustCAbiBip340SchnorrMessageLength = PrimitiveWidths.bip340SchnorrMessageLength
private let rustCAbiBip340SchnorrAuxRandLength = PrimitiveWidths.bip340SchnorrAuxRandLength
private let rustCAbiBip340SchnorrSignatureLength = PrimitiveWidths.bip340SchnorrSignatureLength

/// BIP-340 Schnorr operations backed by the ReallyMe Rust C ABI.
///
/// BIP-340 signs a 32-byte message digest and takes 32 bytes of auxiliary
/// randomness. The package keeps that input explicit so callers do not confuse
/// this primitive with arbitrary-message signing.
public struct ReallyMeRustCAbiBip340Schnorr: Sendable {
  private let derivePublicKeyFunction: Bip340SchnorrDerivePublicKeyFunction
  private let signFunction: Bip340SchnorrSignFunction
  private let verifyFunction: Bip340SchnorrVerifyFunction

  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {
    derivePublicKeyFunction = try library.loadBip340SchnorrDerivePublicKey()
    signFunction = try library.loadBip340SchnorrSign()
    verifyFunction = try library.loadBip340SchnorrVerify()
  }

  public func derivePublicKey(secretKey: [UInt8]) throws(ReallyMeCryptoError) -> [UInt8] {
    guard secretKey.count == rustCAbiBip340SchnorrSecretKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var publicKey = [UInt8](repeating: 0, count: rustCAbiBip340SchnorrPublicKeyLength)
    let publicKeyCapacity = publicKey.count
    let status = secretKey.withUnsafeBufferPointer { secretBuffer in
      publicKey.withUnsafeMutableBufferPointer { publicBuffer in
        derivePublicKeyFunction(
          secretBuffer.baseAddress,
          secretKey.count,
          publicBuffer.baseAddress,
          publicKeyCapacity
        )
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
    return publicKey
  }

  public func deriveKeyPair(secretKey: [UInt8]) throws(ReallyMeCryptoError)
    -> ReallyMeSignatureKeyPair
  {
    ReallyMeSignatureKeyPair(
      publicKey: try derivePublicKey(secretKey: secretKey),
      secretKey: secretKey
    )
  }

  public func sign(message32: [UInt8], secretKey: [UInt8], auxRand32: [UInt8])
    throws(ReallyMeCryptoError) -> [UInt8]
  {
    guard secretKey.count == rustCAbiBip340SchnorrSecretKeyLength,
      message32.count == rustCAbiBip340SchnorrMessageLength,
      auxRand32.count == rustCAbiBip340SchnorrAuxRandLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    var signature = [UInt8](repeating: 0, count: rustCAbiBip340SchnorrSignatureLength)
    let signatureCapacity = signature.count
    let status = secretKey.withUnsafeBufferPointer { secretBuffer in
      message32.withUnsafeBufferPointer { messageBuffer in
        auxRand32.withUnsafeBufferPointer { auxRandBuffer in
          signature.withUnsafeMutableBufferPointer { signatureBuffer in
            signFunction(
              secretBuffer.baseAddress,
              secretKey.count,
              messageBuffer.baseAddress,
              message32.count,
              auxRandBuffer.baseAddress,
              auxRand32.count,
              signatureBuffer.baseAddress,
              signatureCapacity
            )
          }
        }
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
    return signature
  }

  public func verify(signature: [UInt8], message32: [UInt8], publicKeyXOnly: [UInt8])
    throws(ReallyMeCryptoError)
  {
    guard signature.count == rustCAbiBip340SchnorrSignatureLength,
      message32.count == rustCAbiBip340SchnorrMessageLength,
      publicKeyXOnly.count == rustCAbiBip340SchnorrPublicKeyLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    let status = signature.withUnsafeBufferPointer { signatureBuffer in
      message32.withUnsafeBufferPointer { messageBuffer in
        publicKeyXOnly.withUnsafeBufferPointer { publicKeyBuffer in
          verifyFunction(
            signatureBuffer.baseAddress,
            signature.count,
            messageBuffer.baseAddress,
            message32.count,
            publicKeyBuffer.baseAddress,
            publicKeyXOnly.count
          )
        }
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
  }
}
