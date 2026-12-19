// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCodec

enum MultikeyProvider {
  static func validate(_ algorithm: ReallyMeMulticodecKeyAlgorithm, _ publicKey: [UInt8]) throws(ReallyMeCryptoError) {
    if let width = ReallyMeMulticodec.expectedPublicKeyLength(for: algorithm), publicKey.count != width {
      throw ReallyMeCryptoError.invalidInput
    }
    if algorithm == .ed25519PublicKey {
      try ReallyMeEd25519Identity.validate(publicKey)
    }
    if algorithm == .x25519PublicKey
      && !ReallyMeX25519Identity.isCanonical(publicKey)
    {
      throw ReallyMeCryptoError.invalidInput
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

  static func parse(_ multikey: String) throws(ReallyMeCryptoError) -> ReallyMeParsedMultikey
  {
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
