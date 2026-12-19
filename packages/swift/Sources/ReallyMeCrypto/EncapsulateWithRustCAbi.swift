// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

extension RustCAbiKemSuite {
  func encapsulate(
    publicKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> ReallyMeKemEncapsulation {
    guard publicKey.count == publicKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var ciphertext = [UInt8](repeating: 0, count: ciphertextLength)
    var sharedSecret = [UInt8](repeating: 0, count: sharedSecretLength)
    let ciphertextCapacity = ciphertext.count
    let sharedSecretCapacity = sharedSecret.count
    let status = publicKey.withUnsafeBufferPointer { publicBuffer in
      ciphertext.withUnsafeMutableBufferPointer { ciphertextBuffer in
        sharedSecret.withUnsafeMutableBufferPointer { sharedSecretBuffer in
          encapsulateFunction(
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

  func decapsulate(
    ciphertext: [UInt8],
    secretKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    guard ciphertext.count == ciphertextLength,
      secretKey.count == secretKeyLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    var sharedSecret = [UInt8](repeating: 0, count: sharedSecretLength)
    let sharedSecretCapacity = sharedSecret.count
    let status = ciphertext.withUnsafeBufferPointer { ciphertextBuffer in
      secretKey.withUnsafeBufferPointer { secretBuffer in
        sharedSecret.withUnsafeMutableBufferPointer { sharedSecretBuffer in
          decapsulateFunction(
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

extension RustCAbiKemSuite where Derivation == XWingGenerateKeyPairDerandFunction {
  // X-Wing keeps the caller's compact seed. Only a public key crosses the
  // output boundary, so there is no second secret allocation to transfer.
  func importSeed(_ secretKey: [UInt8]) throws(ReallyMeCryptoError) -> ReallyMeKemKeyPair {
    var publicKey = [UInt8](repeating: 0, count: publicKeyLength)
    let publicKeyCapacity = publicKey.count
    let status = secretKey.withUnsafeBufferPointer { secretBuffer in
      publicKey.withUnsafeMutableBufferPointer { publicBuffer in
        deriveKeyPairFunction(
          secretBuffer.baseAddress,
          secretKey.count,
          publicBuffer.baseAddress,
          publicKeyCapacity
        )
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
    return ReallyMeKemKeyPair(publicKey: publicKey, secretKey: secretKey)
  }
}
