// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

extension ReallyMeRustCAbiMlKem {
  public func generateKeyPair(_ algorithm: ReallyMeKemAlgorithm) throws(ReallyMeCryptoError)
    -> ReallyMeKemKeyPair
  {
    let suite = try rustSuite(for: algorithm)
    var publicKey = [UInt8](repeating: 0, count: suite.publicKeyLength)
    var secretKey = [UInt8](repeating: 0, count: LatticeWidths.mlKemSecretKeyLength)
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
    return ReallyMeKemKeyPair(publicKey: publicKey, secretKey: secretKey)
  }

  public func deriveKeyPair(_ algorithm: ReallyMeKemAlgorithm, secretKey: [UInt8])
    throws(ReallyMeCryptoError)
    -> ReallyMeKemKeyPair
  {
    let suite = try rustSuite(for: algorithm)
    guard secretKey.count == LatticeWidths.mlKemSecretKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var publicKey = [UInt8](repeating: 0, count: suite.publicKeyLength)
    var returnedSecretKey = [UInt8](repeating: 0, count: LatticeWidths.mlKemSecretKeyLength)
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
    return ReallyMeKemKeyPair(publicKey: publicKey, secretKey: returnedSecretKey)
  }

  public func encapsulate(
    _ algorithm: ReallyMeKemAlgorithm,
    publicKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> ReallyMeKemEncapsulation {
    let suite = try rustSuite(for: algorithm)
    guard publicKey.count == suite.publicKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var ciphertext = [UInt8](repeating: 0, count: suite.ciphertextLength)
    var sharedSecret = [UInt8](repeating: 0, count: LatticeWidths.mlKemSharedSecretLength)
    let ciphertextCapacity = ciphertext.count
    let sharedSecretCapacity = sharedSecret.count
    let status = publicKey.withUnsafeBufferPointer { publicBuffer in
      ciphertext.withUnsafeMutableBufferPointer { ciphertextBuffer in
        sharedSecret.withUnsafeMutableBufferPointer { sharedSecretBuffer in
          suite.encapsulateFunction(
            publicBuffer.baseAddress,
            publicKey.count,
            ciphertextBuffer.baseAddress,
            ciphertextCapacity,
            sharedSecretBuffer.baseAddress,
            sharedSecretCapacity
          )
        }
      }
    }

    do {
      try ReallyMeRustCAbiStatus.throwIfError(status)
    } catch {
      ReallyMeCryptoMemory.bestEffortClear(&sharedSecret)
      throw error
    }
    return ReallyMeKemEncapsulation(sharedSecret: sharedSecret, ciphertext: ciphertext)
  }

  public func decapsulate(
    _ algorithm: ReallyMeKemAlgorithm,
    ciphertext: [UInt8],
    secretKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let suite = try rustSuite(for: algorithm)
    guard ciphertext.count == suite.ciphertextLength,
      secretKey.count == LatticeWidths.mlKemSecretKeyLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    var sharedSecret = [UInt8](repeating: 0, count: LatticeWidths.mlKemSharedSecretLength)
    let sharedSecretCapacity = sharedSecret.count
    let status = ciphertext.withUnsafeBufferPointer { ciphertextBuffer in
      secretKey.withUnsafeBufferPointer { secretBuffer in
        sharedSecret.withUnsafeMutableBufferPointer { sharedSecretBuffer in
          suite.decapsulateFunction(
            ciphertextBuffer.baseAddress,
            ciphertext.count,
            secretBuffer.baseAddress,
            secretKey.count,
            sharedSecretBuffer.baseAddress,
            sharedSecretCapacity
          )
        }
      }
    }

    do {
      try ReallyMeRustCAbiStatus.throwIfError(status)
    } catch {
      ReallyMeCryptoMemory.bestEffortClear(&sharedSecret)
      throw error
    }
    return sharedSecret
  }
}
