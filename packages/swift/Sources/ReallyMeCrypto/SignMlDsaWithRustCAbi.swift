// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

extension ReallyMeRustCAbiMlDsa {
  public func generateKeyPair(_ algorithm: ReallyMeSignatureAlgorithm) throws(ReallyMeCryptoError)
    -> ReallyMeSignatureKeyPair
  {
    let suite = try rustSuite(for: algorithm)
    var publicKey = [UInt8](repeating: 0, count: suite.publicKeyLength)
    var secretKey = [UInt8](repeating: 0, count: LatticeWidths.mlDsaSecretSeedLength)
    let publicKeyCapacity = publicKey.count
    let secretKeyCapacity = secretKey.count
    let status = publicKey.withUnsafeMutableBufferPointer { publicBuffer in
      secretKey.withUnsafeMutableBufferPointer { secretBuffer in
        suite.generateKeyPairFunction(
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

  public func deriveKeyPair(
    _ algorithm: ReallyMeSignatureAlgorithm,
    secretKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> ReallyMeSignatureKeyPair {
    let suite = try rustSuite(for: algorithm)
    guard secretKey.count == LatticeWidths.mlDsaSecretSeedLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var publicKey = [UInt8](repeating: 0, count: suite.publicKeyLength)
    var returnedSecretKey = [UInt8](repeating: 0, count: LatticeWidths.mlDsaSecretSeedLength)
    let publicKeyCapacity = publicKey.count
    let secretKeyCapacity = returnedSecretKey.count
    let status = secretKey.withUnsafeBufferPointer { secretBuffer in
      publicKey.withUnsafeMutableBufferPointer { publicBuffer in
        returnedSecretKey.withUnsafeMutableBufferPointer { returnedSecretBuffer in
          suite.deriveKeyPairFunction(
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

  public func sign(
    _ algorithm: ReallyMeSignatureAlgorithm,
    message: [UInt8],
    secretKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let suite = try rustSuite(for: algorithm)
    guard secretKey.count == LatticeWidths.mlDsaSecretSeedLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var signature = [UInt8](repeating: 0, count: suite.signatureLength)
    let signatureCapacity = signature.count
    let status = secretKey.withUnsafeBufferPointer { secretBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        signature.withUnsafeMutableBufferPointer { signatureBuffer in
          suite.signFunction(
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

  public func verify(
    _ algorithm: ReallyMeSignatureAlgorithm,
    signature: [UInt8],
    message: [UInt8],
    publicKey: [UInt8]
  ) throws(ReallyMeCryptoError) {
    let suite = try rustSuite(for: algorithm)
    guard publicKey.count == suite.publicKeyLength,
      signature.count == suite.signatureLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    let status = publicKey.withUnsafeBufferPointer { publicBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        signature.withUnsafeBufferPointer { signatureBuffer in
          suite.verifyFunction(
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
