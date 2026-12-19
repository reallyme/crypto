// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// P-256 ECDSA with the private key held by Secure Enclave / Keychain.
///
/// This API is intentionally handle-backed and separate from
/// `ReallyMeRustCAbiP256Ecdsa`. Secure Enclave signatures are produced by
/// Security.framework using a non-exportable key and the caller-selected access
/// control policy; they are not expected to match the deterministic Rust ECDSA
/// test vectors byte-for-byte.
extension ReallyMeP256SecureEnclaveEcdsa {
  private static let lifecycleLock = NSLock()

  static func performGenerateKeyPair(
    tag: [UInt8],
    accessControl: ReallyMeSecureEnclaveAccessControl,
    overwriteExisting: Bool
  ) throws(ReallyMeCryptoError) -> ReallyMeSignatureHandleKeyPair {
    try handleCodec.validate(tag)
    guard supportsSecureEnclaveSigning else {
      throw ReallyMeCryptoError.unsupportedPlatform
    }
    lifecycleLock.lock()
    defer { lifecycleLock.unlock() }
    if overwriteExisting {
      // Existing keys are removed only after the replacement key is created and validated.
    } else if try privateKeyExists(tag: tag) {
      throw ReallyMeCryptoError.invalidInput
    }
    let existingKeys = overwriteExisting ? try existingPrivateKeys(tag: tag) : []

    // Generate and validate the replacement key before removing any prior key
    // so a transient Secure Enclave failure never destroys an existing key.
    let privateKey = try createPrivateKey(tag: tag, accessControl: accessControl)
    do {
      let publicKey = try compressedPublicKey(for: privateKey)
      let handle = try encodePrivateKeyHandle(tag: tag)
      for oldKey in existingKeys {
        try deleteKeyRef(oldKey)
      }
      return ReallyMeSignatureHandleKeyPair(
        publicKey: publicKey,
        privateKeyHandle: handle
      )
    } catch let generationError {
      // Key generation is permanent. If any post-generation validation
      // fails, remove only the newly created entry so callers never lose
      // a prior key or inherit an orphaned key.
      do {
        try deleteKeyRef(privateKey)
      } catch {
        throw ReallyMeCryptoError.providerFailure
      }
      throw generationError
    }
  }

  static func performDerivePublicKey(privateKeyHandle: [UInt8]) throws(ReallyMeCryptoError)
    -> [UInt8]
  {
    try compressedPublicKey(for: privateKey(for: privateKeyHandle, authenticationPrompt: nil))
  }

  static func performSign(
    message: [UInt8],
    privateKeyHandle: [UInt8],
    authenticationPrompt: String?
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let privateKey = try privateKey(
      for: privateKeyHandle,
      authenticationPrompt: authenticationPrompt
    )
    guard
      SecKeyIsAlgorithmSupported(
        privateKey,
        .sign,
        SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256
      )
    else {
      throw ReallyMeCryptoError.unsupportedPlatform
    }

    var error: Unmanaged<CFError>?
    guard
      let signature = SecKeyCreateSignature(
        privateKey,
        SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256,
        Data(message) as CFData,
        &error
      ) as Data?
    else {
      throw mapKeychainError(error)
    }
    let bytes = Array(signature)
    guard bytes.isEmpty == false, bytes.count <= signatureDerMaxLength else {
      throw ReallyMeCryptoError.providerFailure
    }
    return try ReallyMeP256EcdsaSignature.normalizeDerLowS(bytes)
  }

  static func performVerify(
    signature: [UInt8],
    message: [UInt8],
    publicKey: [UInt8]
  ) throws(ReallyMeCryptoError) {
    guard publicKey.count == compressedPublicKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    do {
      guard signature.isEmpty == false, signature.count <= signatureDerMaxLength else {
        throw ReallyMeCryptoError.invalidInput
      }
      _ = try P256.Signing.ECDSASignature(derRepresentation: Data(signature))
      let verifyingKey = try secKeyPublicKey(fromCompressedP256: publicKey)
      guard
        SecKeyIsAlgorithmSupported(
          verifyingKey,
          .verify,
          SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256
        )
      else {
        throw ReallyMeCryptoError.unsupportedPlatform
      }
      var error: Unmanaged<CFError>?
      let valid = SecKeyVerifySignature(
        verifyingKey,
        SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256,
        Data(message) as CFData,
        Data(signature) as CFData,
        &error
      )
      guard valid else {
        // Release the CoreFoundation error returned by Security.framework.
        _ = error?.takeRetainedValue()
        throw ReallyMeCryptoError.invalidSignature
      }
    } catch let error as ReallyMeCryptoError {
      throw error
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  static func performDeleteKey(privateKeyHandle: [UInt8]) throws(ReallyMeCryptoError) {
    let tag = try decodePrivateKeyHandle(privateKeyHandle)
    lifecycleLock.lock()
    defer { lifecycleLock.unlock() }
    try deleteKey(tag: tag)
  }

  private static var supportsSecureEnclaveSigning: Bool {
    SecureEnclave.isAvailable
  }

  private static func existingPrivateKeys(tag: [UInt8]) throws(ReallyMeCryptoError) -> [SecKey] {
    try handleCodec.validate(tag)
    let keychainTag = handleCodec.storageTag(for: tag)
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecAttrApplicationTag as String: Data(keychainTag),
      kSecReturnRef as String: true,
      kSecMatchLimit as String: kSecMatchLimitAll,
    ]
    var items: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &items)
    if status == errSecItemNotFound {
      return []
    }
    guard status == errSecSuccess else {
      throw mapSecurityStatus(status)
    }
    guard let array = items as? [Any] else {
      throw ReallyMeCryptoError.providerFailure
    }
    var keys: [SecKey] = []
    keys.reserveCapacity(array.count)
    for element in array {
      let cfElement = element as CFTypeRef
      guard CFGetTypeID(cfElement) == SecKeyGetTypeID() else {
        throw ReallyMeCryptoError.providerFailure
      }
      let opaque = Unmanaged.passUnretained(cfElement).toOpaque()
      keys.append(Unmanaged<SecKey>.fromOpaque(opaque).takeUnretainedValue())
    }
    return keys
  }

  private static func privateKeyExists(tag: [UInt8]) throws(ReallyMeCryptoError) -> Bool {
    try !existingPrivateKeys(tag: tag).isEmpty
  }

  private static func deleteKeyRef(_ key: SecKey) throws(ReallyMeCryptoError) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecValueRef as String: key,
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw mapSecurityStatus(status)
    }
  }

  private static func createPrivateKey(
    tag: [UInt8],
    accessControl: ReallyMeSecureEnclaveAccessControl
  ) throws(ReallyMeCryptoError) -> SecKey {
    let keychainTag = handleCodec.storageTag(for: tag)
    var accessError: Unmanaged<CFError>?
    guard
      let access = SecAccessControlCreateWithFlags(
        nil,
        accessControl.accessibility,
        accessControl.accessControlFlags,
        &accessError
      )
    else {
      throw mapKeychainError(accessError)
    }

    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: Data(keychainTag),
        kSecAttrAccessControl as String: access,
      ],
    ]
    var error: Unmanaged<CFError>?
    guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
      throw mapKeychainError(error)
    }
    return privateKey
  }

  private static func privateKey(
    for privateKeyHandle: [UInt8],
    authenticationPrompt: String?
  ) throws(ReallyMeCryptoError) -> SecKey {
    let tag = try decodePrivateKeyHandle(privateKeyHandle)
    let keychainTag = handleCodec.storageTag(for: tag)
    let authenticationContext: LAContext?
    if let authenticationPrompt {
      let context = LAContext()
      context.localizedReason = authenticationPrompt
      authenticationContext = context
    } else {
      authenticationContext = nil
    }

    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecAttrApplicationTag as String: Data(keychainTag),
      kSecReturnRef as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    if let authenticationContext {
      query[kSecUseAuthenticationContext as String] = authenticationContext
    }

    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let key = item else {
      if status == errSecItemNotFound {
        throw ReallyMeCryptoError.invalidInput
      }
      throw mapSecurityStatus(status)
    }
    guard CFGetTypeID(key) == SecKeyGetTypeID() else {
      throw ReallyMeCryptoError.providerFailure
    }
    // Security.framework returns a retained CoreFoundation object through a
    // CFTypeRef slot. The type ID check above is the fail-closed validation
    // boundary; this bridge preserves ownership without using a trapping
    // Swift forced cast.
    let opaque = Unmanaged.passUnretained(key).toOpaque()
    return Unmanaged<SecKey>.fromOpaque(opaque).takeUnretainedValue()
  }

  private static func deleteKey(tag: [UInt8]) throws(ReallyMeCryptoError) {
    try handleCodec.validate(tag)
    let keychainTag = handleCodec.storageTag(for: tag)
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecAttrApplicationTag as String: Data(keychainTag),
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw mapSecurityStatus(status)
    }
  }

  private static func privateKeyExists(tag: [UInt8]) throws(ReallyMeCryptoError) -> Bool {
    let keychainTag = handleCodec.storageTag(for: tag)
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecAttrApplicationTag as String: Data(keychainTag),
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    let status = SecItemCopyMatching(query as CFDictionary, nil)
    if status == errSecSuccess {
      return true
    }
    if status == errSecItemNotFound {
      return false
    }
    throw mapSecurityStatus(status)
  }

  private static func compressedPublicKey(for privateKey: SecKey) throws(ReallyMeCryptoError)
    -> [UInt8]
  {
    guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
      throw ReallyMeCryptoError.providerFailure
    }
    var error: Unmanaged<CFError>?
    guard let publicData = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
      throw mapKeychainError(error)
    }
    return try compressedP256PublicKey(fromX963: Array(publicData))
  }

  private static func secKeyPublicKey(fromCompressedP256 publicKey: [UInt8])
    throws(ReallyMeCryptoError) -> SecKey
  {
    do {
      let cryptoKitKey = try P256.Signing.PublicKey(compressedRepresentation: Data(publicKey))
      let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        kSecAttrKeySizeInBits as String: 256,
      ]
      var error: Unmanaged<CFError>?
      guard
        let secKey = SecKeyCreateWithData(
          Data(cryptoKitKey.x963Representation) as CFData,
          attributes as CFDictionary,
          &error
        )
      else {
        throw mapKeychainError(error)
      }
      return secKey
    } catch let error as ReallyMeCryptoError {
      throw error
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  private static func compressedP256PublicKey(fromX963 publicKey: [UInt8])
    throws(ReallyMeCryptoError) -> [UInt8]
  {
    guard publicKey.count == 65, publicKey.first == 0x04 else {
      throw ReallyMeCryptoError.providerFailure
    }
    let x = publicKey[1...32]
    let yLastByte = publicKey[64]
    let prefix: UInt8 = (yLastByte & 1) == 0 ? 0x02 : 0x03
    return [prefix] + Array(x)
  }

  private static func mapKeychainError(_ error: Unmanaged<CFError>?) -> ReallyMeCryptoError {
    guard let error else {
      return ReallyMeCryptoError.providerFailure
    }
    let cfError = error.takeRetainedValue()
    if CFErrorGetDomain(cfError) as String == NSOSStatusErrorDomain,
      let status = OSStatus(exactly: CFErrorGetCode(cfError))
    {
      return mapSecurityStatus(status)
    }
    return ReallyMeCryptoError.providerFailure
  }

  internal static func mapSecurityStatus(_ status: OSStatus) -> ReallyMeCryptoError {
    switch status {
    case errSecUnimplemented:
      return ReallyMeCryptoError.unsupportedPlatform
    case errSecParam, errSecItemNotFound, errSecDuplicateItem:
      return ReallyMeCryptoError.invalidInput
    case errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed:
      return ReallyMeCryptoError.providerFailure
    default:
      return ReallyMeCryptoError.providerFailure
    }
  }
}
