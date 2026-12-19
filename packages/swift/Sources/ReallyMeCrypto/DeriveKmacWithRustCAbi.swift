// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Keep all borrowed inputs alive through the C call. The output stays
// owned here until the provider has reported success.
func deriveKmacOutput(
  _ deriveFunction: Kmac256DeriveFunction,
  key: [UInt8],
  context: [UInt8],
  customization: [UInt8],
  outputLength: Int
) throws(ReallyMeCryptoError) -> [UInt8] {
  var output = [UInt8](repeating: 0, count: outputLength)
  let outputCapacity = output.count
  let status = key.withUnsafeBufferPointer { keyBuffer in
    context.withUnsafeBufferPointer { contextBuffer in
      customization.withUnsafeBufferPointer { customizationBuffer in
        output.withUnsafeMutableBufferPointer { outputBuffer in
          deriveFunction(
            keyBuffer.baseAddress,
            key.count,
            contextBuffer.baseAddress,
            context.count,
            customizationBuffer.baseAddress,
            customization.count,
            outputBuffer.baseAddress,
            outputCapacity
          )
        }
      }
    }
  }

  do {
    try ReallyMeRustCAbiStatus.throwIfError(status)
  } catch {
    ReallyMeCryptoMemory.bestEffortClear(&output)
    throw error
  }
  return output
}
