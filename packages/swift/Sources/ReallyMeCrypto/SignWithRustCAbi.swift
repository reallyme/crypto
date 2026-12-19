// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Keep the lifetime of each borrowed buffer inside the synchronous ABI
// call. Only fixed-width signatures use this path.
struct RustSignatureBuffers {
  let publicKeyLength: Int
  let secretKeyLength: Int
  let signatureLength: Int

  func sign(
    message: [UInt8],
    secretKey: [UInt8],
    write: (
      UnsafeBufferPointer<UInt8>, UnsafeBufferPointer<UInt8>, UnsafeMutableBufferPointer<UInt8>
    ) -> Int32
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    guard secretKey.count == secretKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    var signature = [UInt8](repeating: 0, count: signatureLength)
    let status = secretKey.withUnsafeBufferPointer { secretBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        signature.withUnsafeMutableBufferPointer { signatureBuffer in
          write(secretBuffer, messageBuffer, signatureBuffer)
        }
      }
    }
    do {
      try ReallyMeRustCAbiStatus.throwIfError(status)
    } catch {
      ReallyMeCryptoMemory.bestEffortClear(&signature)
      throw error
    }
    return signature
  }

  func verify(
    signature: [UInt8],
    message: [UInt8],
    publicKey: [UInt8],
    check: (UnsafeBufferPointer<UInt8>, UnsafeBufferPointer<UInt8>, UnsafeBufferPointer<UInt8>) ->
      Int32
  ) throws(ReallyMeCryptoError) {
    guard publicKey.count == publicKeyLength, signature.count == signatureLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    let status = publicKey.withUnsafeBufferPointer { publicBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        signature.withUnsafeBufferPointer { signatureBuffer in
          check(publicBuffer, messageBuffer, signatureBuffer)
        }
      }
    }
    try ReallyMeRustCAbiStatus.throwIfError(status)
  }
}
