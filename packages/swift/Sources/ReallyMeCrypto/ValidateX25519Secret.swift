// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit

extension PrimeAgreement {
  // X25519 must reject a non-contributory peer even when the underlying
  // provider returns success. Inspect the entire result before releasing it.
  static func x25519SharedSecret<E: Error>(
    length: Int, compute: () throws(E) -> SharedSecret
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    var bytes = try sharedSecret(length: length, compute: compute)
    guard bytes.reduce(0, |) != 0 else {
      ReallyMeCryptoMemory.bestEffortClear(&bytes)
      throw ReallyMeCryptoError.invalidInput
    }
    return bytes
  }
}
