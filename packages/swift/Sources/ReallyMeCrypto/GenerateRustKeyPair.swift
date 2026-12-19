// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// A native failure may leave either output partially populated. Transfer
// ownership only after status admission, and clear both buffers otherwise.
func rustKeyPair<Result>(
  publicKeyLength: Int, secretKeyLength: Int,
  result: ([UInt8], [UInt8]) -> Result,
  write: (UnsafeMutableBufferPointer<UInt8>, UnsafeMutableBufferPointer<UInt8>) -> Int32
) throws(ReallyMeCryptoError) -> Result {
  var publicKey = [UInt8](repeating: 0, count: publicKeyLength)
  var secretKey = [UInt8](repeating: 0, count: secretKeyLength)
  let status = publicKey.withUnsafeMutableBufferPointer { publicBuffer in
    secretKey.withUnsafeMutableBufferPointer { secretBuffer in
      write(publicBuffer, secretBuffer)
    }
  }
  do {
    try ReallyMeRustCAbiStatus.throwIfError(status)
  } catch {
    ReallyMeCryptoMemory.bestEffortClear(&secretKey)
    ReallyMeCryptoMemory.bestEffortClear(&publicKey)
    throw error
  }
  return result(publicKey, secretKey)
}
