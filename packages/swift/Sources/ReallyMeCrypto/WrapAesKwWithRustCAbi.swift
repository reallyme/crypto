// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

private let aesKwIntegrityLength = PrimitiveWidths.aesKwIntegrityCheckLength
private let aesKwMinKeyDataLength = PrimitiveWidths.aesKwMinKeyDataLength
private let aesKwMinWrappedKeyLength = PrimitiveWidths.aesKwMinWrappedKeyLength
private let aesKwMaxKeyDataLength = PrimitiveWidths.aesKwMaxKeyDataLength

extension AesKwSuite {
  func wrapKey(
    wrappingKey: [UInt8],
    keyToWrap: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try validateWrappingKey(wrappingKey)
    try validateKeyData(keyToWrap)

    let outputLength = keyToWrap.count.addingReportingOverflow(aesKwIntegrityLength)
    guard outputLength.overflow == false else {
      throw ReallyMeCryptoError.invalidInput
    }

    return try call(
      wrapFunction,
      wrappingKey: wrappingKey,
      input: keyToWrap,
      outputLength: outputLength.partialValue
    )
  }

  func unwrapKey(
    wrappingKey: [UInt8],
    wrappedKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try validateWrappingKey(wrappingKey)
    try validateWrappedKey(wrappedKey)

    let outputLength = wrappedKey.count - aesKwIntegrityLength
    return try call(
      unwrapFunction,
      wrappingKey: wrappingKey,
      input: wrappedKey,
      outputLength: outputLength
    )
  }

  private func call(
    _ function: AesKwWrapKeyFunction,
    wrappingKey: [UInt8],
    input: [UInt8],
    outputLength: Int
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    var output = [UInt8](repeating: 0, count: outputLength)
    let outputCapacity = output.count
    var producedLength = 0
    let status = wrappingKey.withUnsafeBufferPointer { keyBuffer in
      input.withUnsafeBufferPointer { inputBuffer in
        output.withUnsafeMutableBufferPointer { outputBuffer in
          function(
            keyBuffer.baseAddress,
            wrappingKey.count,
            inputBuffer.baseAddress,
            input.count,
            outputBuffer.baseAddress,
            outputCapacity,
            &producedLength
          )
        }
      }
    }

    do {
      try ReallyMeRustCAbiStatus.throwIfError(status)
    } catch {
      ReallyMeCryptoMemory.bestEffortClear(&output)
      throw error
    }
    guard producedLength == output.count else {
      ReallyMeCryptoMemory.bestEffortClear(&output)
      throw ReallyMeCryptoError.providerFailure
    }
    // Transfer the validated allocation directly to the caller. Creating a
    // second array would briefly duplicate unwrapped key material and add
    // another managed allocation whose lifetime cannot be controlled.
    return output
  }

  private func validateWrappingKey(_ key: [UInt8])
    throws(ReallyMeCryptoError)
  {
    guard key.count == keyLength else {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  private func validateKeyData(_ keyData: [UInt8]) throws(ReallyMeCryptoError) {
    guard keyData.count >= aesKwMinKeyDataLength,
      keyData.count <= aesKwMaxKeyDataLength,
      keyData.count.isMultiple(of: PrimitiveWidths.aesKwBlockLength)
    else {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  private func validateWrappedKey(_ wrappedKey: [UInt8]) throws(ReallyMeCryptoError) {
    guard wrappedKey.count >= aesKwMinWrappedKeyLength,
      wrappedKey.count <= PrimitiveWidths.aesKwMaxWrappedKeyLength,
      wrappedKey.count.isMultiple(of: PrimitiveWidths.aesKwBlockLength)
    else {
      throw ReallyMeCryptoError.invalidInput
    }
  }
}
