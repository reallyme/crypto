// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation

extension ReallyMeChaCha20Poly1305 {
  static func sealValidated(
    key: [UInt8],
    nonce: [UInt8],
    aad: [UInt8],
    plaintext: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let cryptoKitNonce: ChaChaPoly.Nonce
    do {
      cryptoKitNonce = try ChaChaPoly.Nonce(data: nonce)
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }

    do {
      let sealed = try ChaChaPoly.seal(
        plaintext,
        using: SymmetricKey(data: key),
        nonce: cryptoKitNonce,
        authenticating: aad
      )
      guard sealed.ciphertext.count == plaintext.count, sealed.tag.count == tagLength else {
        throw ReallyMeCryptoError.providerFailure
      }
      return Array(sealed.ciphertext) + Array(sealed.tag)
    } catch let error as ReallyMeCryptoError {
      throw error
    } catch {
      throw ReallyMeCryptoError.providerFailure
    }
  }

  static func openValidated(
    key: [UInt8],
    nonce: [UInt8],
    aad: [UInt8],
    ciphertextWithTag: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    guard ciphertextWithTag.count >= tagLength else { throw ReallyMeCryptoError.invalidInput }
    let ciphertext = ciphertextWithTag.dropLast(tagLength)
    let sealed: ChaChaPoly.SealedBox
    do {
      sealed = try ChaChaPoly.SealedBox(
        nonce: ChaChaPoly.Nonce(data: nonce),
        ciphertext: ciphertext,
        tag: ciphertextWithTag.suffix(tagLength)
      )
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }

    do {
      var plaintext = try ChaChaPoly.open(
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
