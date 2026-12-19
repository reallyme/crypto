// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

extension ReallyMeCrypto {
  public static func authenticate(
    _ algorithm: ReallyMeMacAlgorithm,
    key: [UInt8],
    message: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    return try ReallyMeHmac.authenticate(algorithm, key: key, message: message)
  }

  public static func verifyMac(
    _ algorithm: ReallyMeMacAlgorithm,
    tag: [UInt8],
    key: [UInt8],
    message: [UInt8]
  ) throws(ReallyMeCryptoError) {
    try ReallyMeHmac.verifyMac(algorithm, tag: tag, key: key, message: message)
  }

  public static func deriveKey(
    _ algorithm: ReallyMeKdfAlgorithm,
    password: [UInt8],
    salt: [UInt8],
    iterations: UInt32,
    outputLength: Int
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    switch algorithm {
    case .pbkdf2HmacSha256:
      return try ReallyMePbkdf2.deriveHmacSha256(
        password: password,
        salt: salt,
        iterations: iterations,
        outputLength: outputLength
      )
    case .pbkdf2HmacSha512:
      return try ReallyMePbkdf2.deriveHmacSha512(
        password: password,
        salt: salt,
        iterations: iterations,
        outputLength: outputLength
      )
    case .hkdfSha256, .hkdfSha384, .hkdfSha512, .argon2id, .kmac256, .jwaConcatKdfSha256:
      throw ReallyMeCryptoError.unsupportedAlgorithm
    }
  }

  public static func deriveHkdf(
    _ algorithm: ReallyMeKdfAlgorithm,
    inputKeyMaterial: [UInt8],
    salt: [UInt8],
    info: [UInt8],
    outputLength: Int
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try ReallyMeHkdf.deriveHkdf(algorithm, inputKeyMaterial: inputKeyMaterial, salt: salt, info: info,
      outputLength: outputLength)
  }
}
