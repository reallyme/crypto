// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// HPKE Base-mode operations backed by the ReallyMe Rust C ABI.
///
/// CryptoKit HPKE is not available on the package's iOS 16 floor. The Rust ABI
/// route keeps the public SDK usable on that floor while preserving an explicit
/// provider boundary.
public struct ReallyMeRustCAbiHpke: Sendable {
  private let sealBaseFunction: HpkeSealBaseFunction
  private let openBaseFunction: HpkeOpenBaseFunction

  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {
    sealBaseFunction = try library.loadHpkeSealBase()
    openBaseFunction = try library.loadHpkeOpenBase()
  }

  public func sealBase(
    suite: ReallyMeHpkeSuite,
    recipientPublicKey: [UInt8],
    info: [UInt8],
    aad: [UInt8],
    plaintext: [UInt8]
  ) throws(ReallyMeCryptoError) -> ReallyMeHpkeSealedMessage {
    let suite = suite.parameters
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
                sealBaseFunction(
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

    try ReallyMeRustCAbiStatus.throwIfError(status)
    guard encapsulatedKeyLength == encapsulatedKey.count,
      producedCiphertextLength == ciphertext.count
    else {
      throw ReallyMeCryptoError.providerFailure
    }
    return ReallyMeHpkeSealedMessage(
      encapsulatedKey: encapsulatedKey,
      ciphertext: ciphertext
    )
  }

  public func openBase(
    suite: ReallyMeHpkeSuite,
    recipientSecretKey: [UInt8],
    encapsulatedKey: [UInt8],
    info: [UInt8],
    aad: [UInt8],
    ciphertext: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let suite = suite.parameters
    guard recipientSecretKey.count == suite.privateKeyLength,
      encapsulatedKey.count == suite.publicKeyLength,
      ciphertext.count >= HpkeParameters.tagLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    let plaintextLengthLimit = ciphertext.count.subtractingReportingOverflow(HpkeParameters.tagLength)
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
                openBaseFunction(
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
