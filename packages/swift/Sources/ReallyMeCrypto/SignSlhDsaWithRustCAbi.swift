// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

private typealias SlhDsaGenerateKeyPairFunction =
  @convention(c) (
    UnsafeMutablePointer<UInt8>?,
    Int,
    UnsafeMutablePointer<UInt8>?,
    Int
  ) -> Int32

typealias SlhDsaSuiteGenerateKeyPairFunction =
  @convention(c) (
    Int32,
    UnsafeMutablePointer<UInt8>?,
    Int,
    UnsafeMutablePointer<UInt8>?,
    Int
  ) -> Int32

private typealias SlhDsaDeriveKeyPairFunction =
  @convention(c) (
    UnsafePointer<UInt8>?,
    Int,
    UnsafePointer<UInt8>?,
    Int,
    UnsafePointer<UInt8>?,
    Int,
    UnsafeMutablePointer<UInt8>?,
    Int,
    UnsafeMutablePointer<UInt8>?,
    Int
  ) -> Int32

typealias SlhDsaSuiteDeriveKeyPairFunction =
  @convention(c) (
    Int32,
    UnsafePointer<UInt8>?,
    Int,
    UnsafePointer<UInt8>?,
    Int,
    UnsafePointer<UInt8>?,
    Int,
    UnsafeMutablePointer<UInt8>?,
    Int,
    UnsafeMutablePointer<UInt8>?,
    Int
  ) -> Int32

private typealias SlhDsaSignFunction =
  @convention(c) (
    UnsafePointer<UInt8>?,
    Int,
    UnsafePointer<UInt8>?,
    Int,
    UnsafeMutablePointer<UInt8>?,
    Int
  ) -> Int32

typealias SlhDsaSuiteSignFunction =
  @convention(c) (
    Int32,
    UnsafePointer<UInt8>?,
    Int,
    UnsafePointer<UInt8>?,
    Int,
    UnsafeMutablePointer<UInt8>?,
    Int
  ) -> Int32

private typealias SlhDsaVerifyFunction =
  @convention(c) (
    UnsafePointer<UInt8>?,
    Int,
    UnsafePointer<UInt8>?,
    Int,
    UnsafePointer<UInt8>?,
    Int
  ) -> Int32

typealias SlhDsaSuiteVerifyFunction =
  @convention(c) (
    Int32,
    UnsafePointer<UInt8>?,
    Int,
    UnsafePointer<UInt8>?,
    Int,
    UnsafePointer<UInt8>?,
    Int
  ) -> Int32

/// Pure FIPS 205 SLH-DSA operations backed by the ReallyMe Rust C ABI.
///
/// The seed-derived keypair route is intentionally exposed because FIPS 205
/// vectors define three independent, equal-width keygen seeds. Keeping that shape
/// visible prevents package lanes from silently inventing a different private
/// key format.
public struct ReallyMeRustCAbiSlhDsa: Sendable {
  private let library: ReallyMeRustCAbiLibrary
  private let generateKeyPairFunction: SlhDsaGenerateKeyPairFunction
  private let deriveKeyPairFunction: SlhDsaDeriveKeyPairFunction
  private let signFunction: SlhDsaSignFunction
  private let verifyFunction: SlhDsaVerifyFunction

  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {
    self.library = library
    generateKeyPairFunction = try library.loadFunction(
      "rm_crypto_slh_dsa_sha2_128s_generate_keypair",
      as: SlhDsaGenerateKeyPairFunction.self
    )
    deriveKeyPairFunction = try library.loadFunction(
      "rm_crypto_slh_dsa_sha2_128s_derive_keypair",
      as: SlhDsaDeriveKeyPairFunction.self
    )
    signFunction = try library.loadFunction(
      "rm_crypto_slh_dsa_sha2_128s_sign",
      as: SlhDsaSignFunction.self
    )
    verifyFunction = try library.loadFunction(
      "rm_crypto_slh_dsa_sha2_128s_verify",
      as: SlhDsaVerifyFunction.self
    )
  }

  public func generateKeyPair(_ algorithm: ReallyMeSignatureAlgorithm) throws(ReallyMeCryptoError)
    -> ReallyMeSignatureKeyPair
  {
    let parameters = try SlhDsaParameters(algorithm)
    let suiteFunction: SlhDsaSuiteGenerateKeyPairFunction? =
      if algorithm == .slhDsaSha2_128s {
        nil
      } else {
        try library.loadFunction(
          "rm_crypto_slh_dsa_generate_keypair", as: SlhDsaSuiteGenerateKeyPairFunction.self)
      }
    let suite = Int32(parameters.suite.rawValue)

    var publicKey = [UInt8](repeating: 0, count: parameters.publicKey)
    var secretKey = [UInt8](repeating: 0, count: parameters.secretKey)
    let publicKeyCapacity = publicKey.count
    let secretKeyCapacity = secretKey.count
    let status = publicKey.withUnsafeMutableBufferPointer { publicBuffer in
      secretKey.withUnsafeMutableBufferPointer { secretBuffer in
        if let suiteFunction {
          return suiteFunction(
            suite, publicBuffer.baseAddress, publicKeyCapacity, secretBuffer.baseAddress,
            secretKeyCapacity)
        }
        return generateKeyPairFunction(
          publicBuffer.baseAddress,
          publicKeyCapacity,
          secretBuffer.baseAddress,
          secretKeyCapacity
        )
      }
    }

    do {
      try ReallyMeRustCAbiStatus.throwIfError(status)
    } catch {
      ReallyMeCryptoMemory.bestEffortClear(&secretKey)
      throw error
    }
    return ReallyMeSignatureKeyPair(publicKey: publicKey, secretKey: secretKey)
  }

  public func deriveKeyPair(
    _ algorithm: ReallyMeSignatureAlgorithm,
    skSeed: [UInt8],
    skPrf: [UInt8],
    pkSeed: [UInt8]
  ) throws(ReallyMeCryptoError) -> ReallyMeSignatureKeyPair {
    let parameters = try SlhDsaParameters(algorithm)
    let suiteFunction: SlhDsaSuiteDeriveKeyPairFunction? =
      if algorithm == .slhDsaSha2_128s {
        nil
      } else {
        try library.loadFunction(
          "rm_crypto_slh_dsa_derive_keypair", as: SlhDsaSuiteDeriveKeyPairFunction.self)
      }
    let suite = Int32(parameters.suite.rawValue)
    guard skSeed.count == parameters.seed,
      skPrf.count == parameters.seed,
      pkSeed.count == parameters.seed
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    var publicKey = [UInt8](repeating: 0, count: parameters.publicKey)
    var secretKey = [UInt8](repeating: 0, count: parameters.secretKey)
    let publicKeyCapacity = publicKey.count
    let secretKeyCapacity = secretKey.count
    let status = skSeed.withUnsafeBufferPointer { skSeedBuffer in
      skPrf.withUnsafeBufferPointer { skPrfBuffer in
        pkSeed.withUnsafeBufferPointer { pkSeedBuffer in
          publicKey.withUnsafeMutableBufferPointer { publicBuffer in
            secretKey.withUnsafeMutableBufferPointer { secretBuffer in
              if let suiteFunction {
                return suiteFunction(
                  suite, skSeedBuffer.baseAddress, skSeed.count, skPrfBuffer.baseAddress,
                  skPrf.count, pkSeedBuffer.baseAddress, pkSeed.count, publicBuffer.baseAddress,
                  publicKeyCapacity, secretBuffer.baseAddress, secretKeyCapacity)
              }
              return deriveKeyPairFunction(
                skSeedBuffer.baseAddress,
                skSeed.count,
                skPrfBuffer.baseAddress,
                skPrf.count,
                pkSeedBuffer.baseAddress,
                pkSeed.count,
                publicBuffer.baseAddress,
                publicKeyCapacity,
                secretBuffer.baseAddress,
                secretKeyCapacity
              )
            }
          }
        }
      }
    }

    do {
      try ReallyMeRustCAbiStatus.throwIfError(status)
    } catch {
      ReallyMeCryptoMemory.bestEffortClear(&secretKey)
      throw error
    }
    return ReallyMeSignatureKeyPair(publicKey: publicKey, secretKey: secretKey)
  }

  public func sign(
    _ algorithm: ReallyMeSignatureAlgorithm,
    message: [UInt8],
    secretKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let parameters = try SlhDsaParameters(algorithm)
    let suiteFunction: SlhDsaSuiteSignFunction? =
      if algorithm == .slhDsaSha2_128s {
        nil
      } else {
        try library.loadFunction("rm_crypto_slh_dsa_sign", as: SlhDsaSuiteSignFunction.self)
      }
    let suite = Int32(parameters.suite.rawValue)
    guard secretKey.count == parameters.secretKey else {
      throw ReallyMeCryptoError.invalidInput
    }

    var signature = [UInt8](repeating: 0, count: parameters.signature)
    let signatureCapacity = signature.count
    let status = secretKey.withUnsafeBufferPointer { secretBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        signature.withUnsafeMutableBufferPointer { signatureBuffer in
          if let suiteFunction {
            return suiteFunction(
              suite, secretBuffer.baseAddress, secretKey.count, messageBuffer.baseAddress,
              message.count, signatureBuffer.baseAddress, signatureCapacity)
          }
          return signFunction(
            secretBuffer.baseAddress,
            secretKey.count,
            messageBuffer.baseAddress,
            message.count,
            signatureBuffer.baseAddress,
            signatureCapacity
          )
        }
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
    return signature
  }

  public func verify(
    _ algorithm: ReallyMeSignatureAlgorithm,
    signature: [UInt8],
    message: [UInt8],
    publicKey: [UInt8]
  ) throws(ReallyMeCryptoError) {
    let parameters = try SlhDsaParameters(algorithm)
    let suiteFunction: SlhDsaSuiteVerifyFunction? =
      if algorithm == .slhDsaSha2_128s {
        nil
      } else {
        try library.loadFunction("rm_crypto_slh_dsa_verify", as: SlhDsaSuiteVerifyFunction.self)
      }
    let suite = Int32(parameters.suite.rawValue)
    guard publicKey.count == parameters.publicKey,
      signature.count == parameters.signature
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    let status = publicKey.withUnsafeBufferPointer { publicBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        signature.withUnsafeBufferPointer { signatureBuffer in
          if let suiteFunction {
            return suiteFunction(
              suite, publicBuffer.baseAddress, publicKey.count, messageBuffer.baseAddress,
              message.count, signatureBuffer.baseAddress, signature.count)
          }
          return verifyFunction(
            publicBuffer.baseAddress,
            publicKey.count,
            messageBuffer.baseAddress,
            message.count,
            signatureBuffer.baseAddress,
            signature.count
          )
        }
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
  }

}

extension ReallyMeCrypto {
  /// Derive an SLH-DSA keypair from the three exact-width FIPS 205 seed components.
  public static func deriveSlhDsaKeyPair(
    _ algorithm: ReallyMeSignatureAlgorithm,
    skSeed: [UInt8],
    skPrf: [UInt8],
    pkSeed: [UInt8],
    rustCAbiLibrary: ReallyMeRustCAbiLibrary
  ) throws(ReallyMeCryptoError) -> ReallyMeSignatureKeyPair {
    try ReallyMeRustCAbiSlhDsa(library: rustCAbiLibrary).deriveKeyPair(
      algorithm, skSeed: skSeed, skPrf: skPrf, pkSeed: pkSeed
    )
  }

  public static func deriveSlhDsaSha2_128sKeyPair(
    skSeed: [UInt8],
    skPrf: [UInt8],
    pkSeed: [UInt8],
    rustCAbiLibrary: ReallyMeRustCAbiLibrary
  ) throws(ReallyMeCryptoError) -> ReallyMeSignatureKeyPair {
    try deriveSlhDsaKeyPair(
      .slhDsaSha2_128s, skSeed: skSeed, skPrf: skPrf, pkSeed: pkSeed,
      rustCAbiLibrary: rustCAbiLibrary
    )
  }
}
