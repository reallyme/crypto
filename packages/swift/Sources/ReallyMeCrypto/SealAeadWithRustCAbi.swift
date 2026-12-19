// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Keep buffer ownership and authenticated plaintext release common to all linked suites.
enum RustAeadBuffer {
  static func seal(
    key: [UInt8],
    expectedKeyLength: Int,
    nonce: [UInt8],
    expectedNonceLength: Int,
    aad: [UInt8],
    plaintext: [UInt8],
    function: RustCAbiAeadFunction
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try validate(
      key: key,
      expectedKeyLength: expectedKeyLength,
      nonce: nonce,
      expectedNonceLength: expectedNonceLength
    )
    let outputLength = plaintext.count.addingReportingOverflow(PrimitiveWidths.aeadTagLength)
    guard outputLength.overflow == false else {
      throw ReallyMeCryptoError.invalidInput
    }
    var ciphertext = [UInt8](repeating: 0, count: outputLength.partialValue)
    var producedLength = 0
    let capacity = ciphertext.count
    let status = key.withUnsafeBufferPointer { keyBuffer in
      nonce.withUnsafeBufferPointer { nonceBuffer in
        aad.withUnsafeBufferPointer { aadBuffer in
          plaintext.withUnsafeBufferPointer { plaintextBuffer in
            ciphertext.withUnsafeMutableBufferPointer { ciphertextBuffer in
              function(
                keyBuffer.baseAddress,
                key.count,
                nonceBuffer.baseAddress,
                nonce.count,
                aadBuffer.baseAddress,
                aad.count,
                plaintextBuffer.baseAddress,
                plaintext.count,
                ciphertextBuffer.baseAddress,
                capacity,
                &producedLength
              )
            }
          }
        }
      }
    }
    try ReallyMeRustCAbiStatus.throwIfError(status)
    guard producedLength == ciphertext.count else {
      throw ReallyMeCryptoError.providerFailure
    }
    return ciphertext
  }

  static func open(
    key: [UInt8],
    expectedKeyLength: Int,
    nonce: [UInt8],
    expectedNonceLength: Int,
    aad: [UInt8],
    ciphertextWithTag: [UInt8],
    function: RustCAbiAeadFunction
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try validate(
      key: key,
      expectedKeyLength: expectedKeyLength,
      nonce: nonce,
      expectedNonceLength: expectedNonceLength
    )
    guard ciphertextWithTag.count >= PrimitiveWidths.aeadTagLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    let outputLength = ciphertextWithTag.count - PrimitiveWidths.aeadTagLength
    return try ReallyMeRustCAbiStatus.withAuthenticatedPlaintext(capacity: outputLength) {
      plaintextBuffer, producedLength in
      key.withUnsafeBufferPointer { keyBuffer in
        nonce.withUnsafeBufferPointer { nonceBuffer in
          aad.withUnsafeBufferPointer { aadBuffer in
            ciphertextWithTag.withUnsafeBufferPointer { ciphertextBuffer in
              function(
                keyBuffer.baseAddress,
                key.count,
                nonceBuffer.baseAddress,
                nonce.count,
                aadBuffer.baseAddress,
                aad.count,
                ciphertextBuffer.baseAddress,
                ciphertextWithTag.count,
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

  private static func validate(
    key: [UInt8],
    expectedKeyLength: Int,
    nonce: [UInt8],
    expectedNonceLength: Int
  ) throws(ReallyMeCryptoError) {
    guard key.count == expectedKeyLength,
      nonce.count == expectedNonceLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }
  }
}
