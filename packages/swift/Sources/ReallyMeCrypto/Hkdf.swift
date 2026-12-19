// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation

enum ReallyMeHkdf {
  static func deriveHkdf(
    _ algorithm: ReallyMeKdfAlgorithm,
    inputKeyMaterial: [UInt8],
    salt: [UInt8],
    info: [UInt8],
    outputLength: Int
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    func derive<Hash: HashFunction>(_: Hash.Type) throws(ReallyMeCryptoError) -> [UInt8] {
      guard
        inputKeyMaterial.count >= PrimitiveWidths.hkdfMinInputKeyMaterialLength,
        inputKeyMaterial.count <= PrimitiveWidths.hkdfMaxInputLength,
        salt.count <= PrimitiveWidths.hkdfMaxInputLength,
        info.count <= PrimitiveWidths.hkdfMaxInputLength,
        (PrimitiveWidths.hkdfMinOutputLength...PrimitiveWidths.hkdfMaxOutputLength)
          .contains(outputLength)
      else {
        throw ReallyMeCryptoError.invalidInput
      }
      let key = HKDF<Hash>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: inputKeyMaterial),
        salt: salt,
        info: info,
        outputByteCount: outputLength
      )
      return key.withUnsafeBytes { Array($0) }
    }

    switch algorithm {
    case .hkdfSha256: return try derive(SHA256.self)
    case .hkdfSha384: return try derive(SHA384.self)
    case .hkdfSha512: return try derive(SHA512.self)
    case .argon2id, .kmac256, .pbkdf2HmacSha256, .pbkdf2HmacSha512, .jwaConcatKdfSha256:
      throw ReallyMeCryptoError.unsupportedAlgorithm
    }
  }
}
