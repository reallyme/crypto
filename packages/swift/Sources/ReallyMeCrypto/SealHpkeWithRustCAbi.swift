// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Keep the native pointer lifetimes and authenticated output transfer in
// one place. The generated adapter binds each suite to its exact widths.
enum RustHpkeBuffer {
  static func sealBase(
    suite: HpkeParameters,
    recipientPublicKey: [UInt8],
    info: [UInt8],
    aad: [UInt8],
    plaintext: [UInt8],
    function: HpkeSealBaseFunction
  ) throws(ReallyMeCryptoError) -> ReallyMeHpkeSealedMessage {
    guard recipientPublicKey.count == suite.publicKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    let ciphertextLength = plaintext.count.addingReportingOverflow(HpkeParameters.tagLength)
    guard ciphertextLength.overflow == false else {
      throw ReallyMeCryptoError.invalidInput
    }

    var encapsulatedKey = [UInt8](repeating: 0, count: suite.publicKeyLength)
    var encapsulatedKeyLength = 0
    var ciphertext = [UInt8](repeating: 0, count: ciphertextLength.partialValue)
    var producedCiphertextLength = 0
    let encapsulatedKeyCapacity = encapsulatedKey.count
    let ciphertextCapacity = ciphertext.count

    let status = recipientPublicKey.withUnsafeBufferPointer { publicKeyBuffer in
      info.withUnsafeBufferPointer { infoBuffer in
        aad.withUnsafeBufferPointer { aadBuffer in
          plaintext.withUnsafeBufferPointer { plaintextBuffer in
            encapsulatedKey.withUnsafeMutableBufferPointer { encapsulatedKeyBuffer in
              ciphertext.withUnsafeMutableBufferPointer { ciphertextBuffer in
                function(
                  suite.ffiId,
                  publicKeyBuffer.baseAddress,
                  recipientPublicKey.count,
                  infoBuffer.baseAddress,
                  info.count,
                  aadBuffer.baseAddress,
                  aad.count,
                  plaintextBuffer.baseAddress,
                  plaintext.count,
                  encapsulatedKeyBuffer.baseAddress,
                  encapsulatedKeyCapacity,
                  &encapsulatedKeyLength,
                  ciphertextBuffer.baseAddress,
                  ciphertextCapacity,
                  &producedCiphertextLength
                )
              }
            }
          }
        }
      }
    }

    // Failed native writes may contain arbitrary intermediate bytes.
    guard status == ReallyMeRustCAbiStatus.ok, encapsulatedKeyLength == encapsulatedKey.count,
      producedCiphertextLength == ciphertext.count
    else {
      ReallyMeCryptoMemory.bestEffortClear(&encapsulatedKey)
      ReallyMeCryptoMemory.bestEffortClear(&ciphertext)
      try ReallyMeRustCAbiStatus.throwIfError(status)
      throw ReallyMeCryptoError.providerFailure
    }
    return ReallyMeHpkeSealedMessage(
      encapsulatedKey: encapsulatedKey,
      ciphertext: ciphertext
    )
  }

  static func openBase(
    suite: HpkeParameters,
    recipientSecretKey: [UInt8],
    encapsulatedKey: [UInt8],
    info: [UInt8],
    aad: [UInt8],
    ciphertext: [UInt8],
    function: HpkeOpenBaseFunction
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    guard recipientSecretKey.count == suite.privateKeyLength,
      encapsulatedKey.count == suite.publicKeyLength,
      ciphertext.count >= HpkeParameters.tagLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    let plaintextLengthLimit = ciphertext.count.subtractingReportingOverflow(
      HpkeParameters.tagLength)
    guard plaintextLengthLimit.overflow == false else {
      throw ReallyMeCryptoError.invalidInput
    }
    return try ReallyMeRustCAbiStatus.withAuthenticatedPlaintext(
      capacity: plaintextLengthLimit.partialValue
    ) {
      plaintextBuffer, producedLength in
      encapsulatedKey.withUnsafeBufferPointer { encapsulatedKeyBuffer in
        recipientSecretKey.withUnsafeBufferPointer { secretKeyBuffer in
          info.withUnsafeBufferPointer { infoBuffer in
            aad.withUnsafeBufferPointer { aadBuffer in
              ciphertext.withUnsafeBufferPointer { ciphertextBuffer in
                function(
                  suite.ffiId,
                  encapsulatedKeyBuffer.baseAddress,
                  encapsulatedKey.count,
                  secretKeyBuffer.baseAddress,
                  recipientSecretKey.count,
                  infoBuffer.baseAddress,
                  info.count,
                  aadBuffer.baseAddress,
                  aad.count,
                  ciphertextBuffer.baseAddress,
                  ciphertext.count,
                  plaintextBuffer.baseAddress,
                  plaintextBuffer.count,
                  &producedLength
                )
              }
            }
          }
        }
      }
    }
  }
}
