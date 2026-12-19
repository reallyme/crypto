// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

extension RustCAbiMlKemSuite {
  func encapsulate(
    publicKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> ReallyMeKemEncapsulation {
    guard publicKey.count == publicKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }

    var ciphertext = [UInt8](repeating: 0, count: ciphertextLength)
    var sharedSecret = [UInt8](repeating: 0, count: LatticeWidths.mlKemSharedSecretLength)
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

    var sharedSecret = [UInt8](repeating: 0, count: LatticeWidths.mlKemSharedSecretLength)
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
