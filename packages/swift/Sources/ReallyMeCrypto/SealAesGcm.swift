// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation

/// AES-GCM backed by CryptoKit.
///
/// The package contract uses ciphertext with the 16-byte authentication tag
/// appended and keeps the nonce separate. CryptoKit's combined representation
/// prefixes the nonce, so this wrapper performs the small shape conversion at
/// the package boundary.
extension ReallyMeAesGcm {
  static func seal(
    algorithm: ReallyMeAeadAlgorithm,
    key: [UInt8],
    nonce: [UInt8],
    aad: [UInt8],
    plaintext: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let expectedKeyLength = try keyLength(for: algorithm)
    guard key.count == expectedKeyLength,
      nonce.count == nonceLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    let symmetricKey = SymmetricKey(data: key)
    let cryptoKitNonce: AES.GCM.Nonce
    do {
      cryptoKitNonce = try AES.GCM.Nonce(data: nonce)
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }

    do {
      let sealed = try AES.GCM.seal(
        plaintext,
        using: symmetricKey,
        nonce: cryptoKitNonce,
        authenticating: aad
      )
      guard sealed.ciphertext.count == plaintext.count, sealed.tag.count == tagLength else {
        throw ReallyMeCryptoError.providerFailure
      }
      return Array(sealed.ciphertext) + Array(sealed.tag)
    } catch {
      throw ReallyMeCryptoError.providerFailure
    }
  }

  static func open(
    algorithm: ReallyMeAeadAlgorithm,
    key: [UInt8],
    nonce: [UInt8],
    aad: [UInt8],
    ciphertextWithTag: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let expectedKeyLength = try keyLength(for: algorithm)
    guard key.count == expectedKeyLength,
      nonce.count == nonceLength,
      ciphertextWithTag.count >= tagLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    let ciphertext = ciphertextWithTag.dropLast(tagLength)
    let tag = ciphertextWithTag.suffix(tagLength)
    let sealed: AES.GCM.SealedBox
    do {
      sealed = try AES.GCM.SealedBox(
        nonce: AES.GCM.Nonce(data: nonce),
        ciphertext: ciphertext,
        tag: tag
      )
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }

    do {
      var plaintext = try AES.GCM.open(
        sealed,
        using: SymmetricKey(data: key),
        authenticating: aad
      )
      return try ReallyMeCryptoMemory.takePlaintext(&plaintext, expectedCount: ciphertext.count)
    } catch CryptoKitError.authenticationFailure {
      throw ReallyMeCryptoError.authenticationFailed
    } catch {
      throw ReallyMeCryptoError.providerFailure
    }
  }
}
