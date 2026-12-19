// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

private let rustCAbiEd25519PublicKeyLength = CurveWidths.ed25519PublicKeyLength
private let rustCAbiEd25519SecretKeyLength = CurveWidths.ed25519SecretKeyLength
private let rustCAbiEd25519SignatureLength = CurveWidths.ed25519SignatureLength

/// Ed25519 operations backed by the ReallyMe Rust C ABI.
///
/// CryptoKit verification is useful, but CryptoKit signing on this target is
/// randomized and therefore cannot satisfy the repository's cross-lane KAT.
/// This explicit provider gives Swift callers deterministic RFC 8032 Ed25519
/// while keeping the default Swift facade fail-closed.
public struct ReallyMeRustCAbiEd25519: Sendable {
  private let generateKeyPairFunction: Ed25519GenerateKeyPairFunction
  private let generateKeyPairFromSeedFunction: Ed25519GenerateKeyPairFromSeedFunction
  private let signFunction: Ed25519SignFunction
  private let verifyFunction: Ed25519VerifyFunction

  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {
    generateKeyPairFunction = try library.loadEd25519GenerateKeyPair()
    generateKeyPairFromSeedFunction = try library.loadEd25519GenerateKeyPairFromSeed()
    signFunction = try library.loadEd25519Sign()
    verifyFunction = try library.loadEd25519Verify()
  }

  public func generateKeyPair() throws(ReallyMeCryptoError) -> ReallyMeSignatureKeyPair {
    var publicKey = [UInt8](repeating: 0, count: rustCAbiEd25519PublicKeyLength)
    var secretKey = [UInt8](repeating: 0, count: rustCAbiEd25519SecretKeyLength)
    let publicKeyCapacity = publicKey.count
    let secretKeyCapacity = secretKey.count

    let status = publicKey.withUnsafeMutableBufferPointer { publicBuffer in
      secretKey.withUnsafeMutableBufferPointer { secretBuffer in
        generateKeyPairFunction(
          publicBuffer.baseAddress,
          publicKeyCapacity,
          secretBuffer.baseAddress,
          secretKeyCapacity
        )
      }
    }

    do {
      try ReallyMeRustCAbiStatus.throwIfError(status)
    } catch {
      ReallyMeCryptoMemory.bestEffortClear(&secretKey)
      throw error
    }
    return ReallyMeSignatureKeyPair(publicKey: publicKey, secretKey: secretKey)
  }

  public func deriveKeyPair(secretKey: [UInt8]) throws(ReallyMeCryptoError)
    -> ReallyMeSignatureKeyPair
  {
    guard secretKey.count == rustCAbiEd25519SecretKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var publicKey = [UInt8](repeating: 0, count: rustCAbiEd25519PublicKeyLength)
    var returnedSecretKey = [UInt8](repeating: 0, count: rustCAbiEd25519SecretKeyLength)
    let publicKeyCapacity = publicKey.count
    let secretKeyCapacity = returnedSecretKey.count

    let status = secretKey.withUnsafeBufferPointer { seedBuffer in
      publicKey.withUnsafeMutableBufferPointer { publicBuffer in
        returnedSecretKey.withUnsafeMutableBufferPointer { secretBuffer in
          generateKeyPairFromSeedFunction(
            seedBuffer.baseAddress,
            secretKey.count,
            publicBuffer.baseAddress,
            publicKeyCapacity,
            secretBuffer.baseAddress,
            secretKeyCapacity
          )
        }
      }
    }

    do {
      try ReallyMeRustCAbiStatus.throwIfError(status)
    } catch {
      ReallyMeCryptoMemory.bestEffortClear(&returnedSecretKey)
      throw error
    }
    return ReallyMeSignatureKeyPair(publicKey: publicKey, secretKey: returnedSecretKey)
  }

  public func sign(message: [UInt8], secretKey: [UInt8]) throws(ReallyMeCryptoError) -> [UInt8] {
    guard secretKey.count == rustCAbiEd25519SecretKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var signature = [UInt8](repeating: 0, count: rustCAbiEd25519SignatureLength)
    let signatureCapacity = signature.count
    let status = secretKey.withUnsafeBufferPointer { secretBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        signature.withUnsafeMutableBufferPointer { signatureBuffer in
          signFunction(
            secretBuffer.baseAddress,
            secretKey.count,
            messageBuffer.baseAddress,
            message.count,
            signatureBuffer.baseAddress,
            signatureCapacity
          )
        }
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
    return signature
  }

  public func verify(signature: [UInt8], message: [UInt8], publicKey: [UInt8])
    throws(ReallyMeCryptoError)
  {
    guard publicKey.count == rustCAbiEd25519PublicKeyLength,
      signature.count == rustCAbiEd25519SignatureLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    let status = publicKey.withUnsafeBufferPointer { publicBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        signature.withUnsafeBufferPointer { signatureBuffer in
          verifyFunction(
            publicBuffer.baseAddress,
            publicKey.count,
            messageBuffer.baseAddress,
            message.count,
            signatureBuffer.baseAddress,
            signature.count
          )
        }
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
  }
}
