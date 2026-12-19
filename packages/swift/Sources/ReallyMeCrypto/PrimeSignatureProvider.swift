// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// The three suites differ only in their bound symbols and output capacities.
// Keep buffer lifetimes and failure cleanup identical across the ABI.
struct PrimeSignatureProvider: Sendable {
  let secretLength: Int
  let compressedLength: Int
  let uncompressedLength: Int
  let maximumDerLength: Int
  let generateKeyPairFunction: PrimeSignatureGenerateKeyPairFunction
  let generateKeyPairFromSecretKeyFunction: PrimeSignatureGenerateKeyPairFromSecretKeyFunction
  let signFunction: PrimeSignatureSignDerPrehashFunction
  let verifyFunction: PrimeSignatureVerifyDerPrehashFunction

  func generateKeyPair() throws(ReallyMeCryptoError) -> ReallyMeSignatureKeyPair {
    var publicKey = [UInt8](repeating: 0, count: compressedLength)
    var secretKey = [UInt8](repeating: 0, count: secretLength)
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

  func deriveKeyPair(secretKey: [UInt8]) throws(ReallyMeCryptoError)
    -> ReallyMeSignatureKeyPair
  {
    guard secretKey.count == secretLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var publicKey = [UInt8](repeating: 0, count: compressedLength)
    var returnedSecretKey = [UInt8](repeating: 0, count: secretLength)
    let publicKeyCapacity = publicKey.count
    let secretKeyCapacity = returnedSecretKey.count

    let status = secretKey.withUnsafeBufferPointer { secretBuffer in
      publicKey.withUnsafeMutableBufferPointer { publicBuffer in
        returnedSecretKey.withUnsafeMutableBufferPointer { returnedSecretBuffer in
          generateKeyPairFromSecretKeyFunction(
            secretBuffer.baseAddress,
            secretKey.count,
            publicBuffer.baseAddress,
            publicKeyCapacity,
            returnedSecretBuffer.baseAddress,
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

  func sign(message: [UInt8], secretKey: [UInt8]) throws(ReallyMeCryptoError) -> [UInt8] {
    guard secretKey.count == secretLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var signature = [UInt8](repeating: 0, count: maximumDerLength)
    var signatureLength: UInt = 0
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
            signatureCapacity,
            &signatureLength
          )
        }
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
    guard let length = Int(exactly: signatureLength),
      length > 0,
      length <= maximumDerLength
    else {
      throw ReallyMeCryptoError.providerFailure
    }
    return Array(signature.prefix(length))
  }

  func verify(signature: [UInt8], message: [UInt8], publicKey: [UInt8])
    throws(ReallyMeCryptoError)
  {
    guard
      publicKey.count == compressedLength
        || publicKey.count == uncompressedLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    let status = signature.withUnsafeBufferPointer { signatureBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        publicKey.withUnsafeBufferPointer { publicKeyBuffer in
          verifyFunction(
            signatureBuffer.baseAddress,
            signature.count,
            messageBuffer.baseAddress,
            message.count,
            publicKeyBuffer.baseAddress,
            publicKey.count
          )
        }
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
  }
}

struct P256SignatureNormalization: Sendable {
  let normalizeFunction: P256NormalizeEcdsaDerLowSFunction
  let normalizeJoseFunction: P256NormalizeEcdsaJoseLowSFunction

  /// Returns the canonical low-S representation of a canonical DER signature.
  ///
  /// This validates the representation but does not verify authenticity
  /// against a message or public key.
  func normalizeDerSignatureLowS(_ signature: [UInt8]) throws(ReallyMeCryptoError)
    -> [UInt8]
  {
    var normalized = [UInt8](repeating: 0, count: CurveWidths.p256EcdsaDerSignatureMaxLength)
    var normalizedLength: UInt = 0
    let normalizedCapacity = normalized.count
    let status = signature.withUnsafeBufferPointer { signatureBuffer in
      normalized.withUnsafeMutableBufferPointer { normalizedBuffer in
        normalizeFunction(
          signatureBuffer.baseAddress,
          signature.count,
          normalizedBuffer.baseAddress,
          normalizedCapacity,
          &normalizedLength
        )
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
    guard let length = Int(exactly: normalizedLength),
      length > 0,
      length <= CurveWidths.p256EcdsaDerSignatureMaxLength
    else {
      throw ReallyMeCryptoError.providerFailure
    }
    return Array(normalized.prefix(length))
  }

  /// Returns the canonical low-S form of an exact 64-byte JOSE `r || s`
  /// signature without transcoding through DER.
  func normalizeJoseSignatureLowS(_ signature: [UInt8]) throws(ReallyMeCryptoError)
    -> [UInt8]
  {
    guard signature.count == CurveWidths.p256EcdsaCompactSignatureLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    var normalized = [UInt8](repeating: 0, count: CurveWidths.p256EcdsaCompactSignatureLength)
    let normalizedCapacity = normalized.count
    let status = signature.withUnsafeBufferPointer { signatureBuffer in
      normalized.withUnsafeMutableBufferPointer { normalizedBuffer in
        normalizeJoseFunction(
          signatureBuffer.baseAddress,
          signature.count,
          normalizedBuffer.baseAddress,
          normalizedCapacity
        )
      }
    }
    try ReallyMeRustCAbiStatus.throwIfError(status)
    return normalized
  }
}
