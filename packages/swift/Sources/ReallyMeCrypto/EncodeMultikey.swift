// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation
import ReallyMeCodec

enum MultikeyProvider {
  private static let mlKemModulus: UInt16 = 3329
  private static let mlKemPolynomialBytes = 384

  static func validate(_ algorithm: ReallyMeMulticodecKeyAlgorithm, _ publicKey: [UInt8])
    throws(ReallyMeCryptoError)
  {
    if let width = ReallyMeMulticodec.expectedPublicKeyLength(for: algorithm),
      publicKey.count != width
    {
      throw ReallyMeCryptoError.invalidInput
    }
    switch algorithm {
    case .ed25519PublicKey:
      try ReallyMeEd25519Identity.validate(publicKey)
    case .x25519PublicKey:
      guard ReallyMeX25519Identity.isCanonical(publicKey) else {
        throw ReallyMeCryptoError.invalidInput
      }
    case .p256PublicKey:
      guard let prefix = publicKey.first, prefix == 0x02 || prefix == 0x03 else {
        throw ReallyMeCryptoError.invalidInput
      }
      do {
        _ = try P256.Signing.PublicKey(compressedRepresentation: publicKey)
      } catch {
        throw ReallyMeCryptoError.invalidInput
      }
    case .p384PublicKey:
      guard let prefix = publicKey.first, prefix == 0x02 || prefix == 0x03 else {
        throw ReallyMeCryptoError.invalidInput
      }
      do {
        _ = try P384.Signing.PublicKey(compressedRepresentation: publicKey)
      } catch {
        throw ReallyMeCryptoError.invalidInput
      }
    case .p521PublicKey:
      guard let prefix = publicKey.first, prefix == 0x02 || prefix == 0x03 else {
        throw ReallyMeCryptoError.invalidInput
      }
      do {
        _ = try P521.Signing.PublicKey(compressedRepresentation: publicKey)
      } catch {
        throw ReallyMeCryptoError.invalidInput
      }
    case .secp256k1PublicKey:
      guard let prefix = publicKey.first, prefix == 0x02 || prefix == 0x03 else {
        throw ReallyMeCryptoError.invalidInput
      }
      _ = try ReallyMeSecp256k1.decompressPublicKey(publicKey: publicKey)
    case .mlKem512PublicKey:
      try validateMlKemEncapsulationKey(publicKey, rank: 2)
    case .mlKem768PublicKey:
      try validateMlKemEncapsulationKey(publicKey, rank: 3)
    case .mlKem1024PublicKey:
      try validateMlKemEncapsulationKey(publicKey, rank: 4)
    default:
      break
    }
  }

  private static func validateMlKemEncapsulationKey(_ publicKey: [UInt8], rank: Int)
    throws(ReallyMeCryptoError)
  {
    let tBytes = rank * mlKemPolynomialBytes
    guard publicKey.count >= tBytes else {
      throw ReallyMeCryptoError.invalidInput
    }
    var offset = 0
    while offset + 2 < tBytes {
      let b0 = UInt16(publicKey[offset])
      let b1 = UInt16(publicKey[offset + 1])
      let b2 = UInt16(publicKey[offset + 2])
      let low = b0 | ((b1 & 0x0f) << 8)
      let high = (b1 >> 4) | (b2 << 4)
      guard low < mlKemModulus && high < mlKemModulus else {
        throw ReallyMeCryptoError.invalidInput
      }
      offset += 3
    }
  }

  static func encode(
    _ algorithm: ReallyMeMulticodecKeyAlgorithm,
    publicKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> String {
    do {
      return
        try ReallyMeCryptoCodecProvider
        .requireCodec()
        .multikeyEncode(
          codecName: ReallyMeMulticodec.codecName(for: algorithm), publicKey: publicKey)
    } catch {
      throw mapCodecError(error)
    }
  }

  static func parse(_ multikey: String) throws(ReallyMeCryptoError) -> ReallyMeParsedMultikey {
    let codec = try ReallyMeCryptoCodecProvider.requireCodec()
    do {
      let parsed = try codec.multikeyParse(multikey)
      guard let algorithm = ReallyMeMulticodecKeyAlgorithm(rawValue: parsed.codecName) else {
        throw ReallyMeCryptoError.invalidInput
      }
      let expectedPublicKeyLength = ReallyMeMulticodec.expectedPublicKeyLength(for: algorithm)
      guard parsed.algorithmName == ReallyMeMulticodec.algorithmName(for: algorithm),
        parsed.expectedPublicKeyLength.map(Int64.init) == expectedPublicKeyLength.map(Int64.init)
      else { throw ReallyMeCryptoError.providerFailure }

      return ReallyMeParsedMultikey(
        algorithm: algorithm,
        algorithmName: parsed.algorithmName,
        publicKey: parsed.publicKey,
        expectedPublicKeyLength: expectedPublicKeyLength
      )
    } catch let error as ReallyMeCryptoError {
      throw error
    } catch {
      throw mapCodecError(error)
    }
  }
}
