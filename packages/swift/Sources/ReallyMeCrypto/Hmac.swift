// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation

enum ReallyMeHmac {
  static func authenticate(
    _ algorithm: ReallyMeMacAlgorithm, key: [UInt8], message: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let secret = try validatedKey(key)
    switch algorithm {
    case .hmacSha256:
      return Array(HMAC<SHA256>.authenticationCode(for: message, using: secret))
    case .hmacSha384:
      return Array(HMAC<SHA384>.authenticationCode(for: message, using: secret))
    case .hmacSha512:
      return Array(HMAC<SHA512>.authenticationCode(for: message, using: secret))
    }
  }

  static func verifyMac(
    _ algorithm: ReallyMeMacAlgorithm, tag: [UInt8], key: [UInt8], message: [UInt8]
  ) throws(ReallyMeCryptoError) {
    let secret = try validatedKey(key)
    let valid: Bool
    switch algorithm {
    case .hmacSha256:
      guard tag.count == PrimitiveWidths.hmacSha256TagLength else {
        throw ReallyMeCryptoError.invalidInput
      }
      valid = HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: message, using: secret)
    case .hmacSha384:
      guard tag.count == PrimitiveWidths.hmacSha384TagLength else {
        throw ReallyMeCryptoError.invalidInput
      }
      valid = HMAC<SHA384>.isValidAuthenticationCode(tag, authenticating: message, using: secret)
    case .hmacSha512:
      guard tag.count == PrimitiveWidths.hmacSha512TagLength else {
        throw ReallyMeCryptoError.invalidInput
      }
      valid = HMAC<SHA512>.isValidAuthenticationCode(tag, authenticating: message, using: secret)
    }
    guard valid else { throw ReallyMeCryptoError.authenticationFailed }
  }

  private static func validatedKey(_ key: [UInt8]) throws(ReallyMeCryptoError) -> SymmetricKey {
    guard !key.isEmpty, key.count <= PrimitiveWidths.hmacMaxKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    return SymmetricKey(data: key)
  }
}
