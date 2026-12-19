// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit

enum PrimeAgreement {
  static func sharedSecret<E: Error>(
    length: Int, compute: () throws(E) -> SharedSecret
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let secret: SharedSecret
    do {
      secret = try compute()
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }
    var bytes = secret.withUnsafeBytes { Array($0) }
    guard bytes.count == length else {
      ReallyMeCryptoMemory.bestEffortClear(&bytes)
      throw ReallyMeCryptoError.providerFailure
    }
    return bytes
  }
}
