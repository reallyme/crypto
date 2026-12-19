// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation
import LocalAuthentication
import Security

// Only the handle codec can supply a reserved tag. Public references always
// pass through the namespace and length checks before reaching a key operation.
struct EnclaveAgreementTag: Sendable {
  fileprivate let applicationTag: [UInt8]

  init(applicationTag: [UInt8]) throws(ReallyMeCryptoError) {
    typealias Reference = ReallyMeP256SecureEnclaveEcdhKeyReference
    guard
      (Reference.minimumApplicationTagLength...Reference.maximumApplicationTagLength).contains(
        applicationTag.count),
      !applicationTag.starts(with: Reference.reservedStoragePrefix)
    else {
      throw ReallyMeCryptoError.invalidInput
    }
    self.applicationTag = applicationTag
  }

  // Handle APIs derive this reserved, purpose-bound tag internally. Callers
  // must not use the reference API to overwrite a handle-owned key's policy.
  fileprivate init(storageTag: [UInt8]) {
    self.applicationTag = storageTag
  }
}

/// P-256 ECDH with the private key held by Secure Enclave / Keychain.
///
/// The byte-oriented ECDH APIs accept raw private keys. This type exists for
/// the different residency model used by applications: private material is
/// generated as a permanent Secure Enclave key and callers receive only a
/// small handle (`SE:` + application tag). JWE/JOSE code can use the handle to
/// derive an ECDH shared secret without exporting the private key.
///
/// The default profile supports background receive/decryption while unlocked.
/// Protocols that require an irrecoverable, explicitly local authority select
/// the passcode-and-current-biometric profile and provide the authenticated
/// `LAContext` for each ECDH operation. Secure Enclave residency alone never
/// implies user authentication.
extension ReallyMeP256SecureEnclaveEcdh {
  private static let lifecycleLock = NSLock()

  static func performGenerateKeyPair(
    tag: [UInt8],
    accessPolicy: ReallyMeSecureEnclaveEcdhAccessPolicy,
    overwriteExisting: Bool
  ) throws(ReallyMeCryptoError) -> ReallyMeKeyAgreementHandleKeyPair {
    try handleCodec.validate(tag)
    guard supportsSecureEnclaveKeyAgreement else {
      throw ReallyMeCryptoError.unsupportedPlatform
    }
    lifecycleLock.lock()
    defer { lifecycleLock.unlock() }
    if overwriteExisting {
      // Existing keys are removed only after the replacement key is created and validated.
    } else if try privateKeyExists(tag: tag) {
      throw ReallyMeCryptoError.invalidInput
    }
    let applicationTag = handleCodec.storageTag(for: tag)
    let publicKey = try generateKeyLocked(
      applicationTag: applicationTag,
      accessPolicy: accessPolicy,
      overwriteExisting: overwriteExisting
    )
    return ReallyMeKeyAgreementHandleKeyPair(
      publicKey: publicKey,
      privateKeyHandle: try encodePrivateKeyHandle(tag: tag)
    )
  }

  /// Generates a key under a caller-owned, installation-local application tag.
  ///
  /// This API exists for protocol adapters that already persisted opaque local references before
  /// delegating platform cryptography to ReallyMe Crypto. Only the public key leaves the provider.
  static func performGenerateKey(
    reference: EnclaveAgreementTag,
    accessPolicy: ReallyMeSecureEnclaveEcdhAccessPolicy,
    overwriteExisting: Bool
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    guard supportsSecureEnclaveKeyAgreement else {
      throw ReallyMeCryptoError.unsupportedPlatform
    }
    lifecycleLock.lock()
    defer { lifecycleLock.unlock() }
    return try generateKeyLocked(
      applicationTag: reference.applicationTag,
      accessPolicy: accessPolicy,
      overwriteExisting: overwriteExisting
    )
  }

  private static func generateKeyLocked(
    applicationTag: [UInt8],
    accessPolicy: ReallyMeSecureEnclaveEcdhAccessPolicy,
    overwriteExisting: Bool
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let existingKeys = try existingPrivateKeys(applicationTag: applicationTag)
    if !existingKeys.isEmpty && !overwriteExisting {
      throw ReallyMeCryptoError.invalidInput
    }
    let privateKey = try createPrivateKey(
      applicationTag: applicationTag,
      accessPolicy: accessPolicy
    )
    do {
      let publicKey = try compressedPublicKey(for: privateKey)
      for oldKey in existingKeys {
        try deleteKeyRef(oldKey)
      }
      return publicKey
    } catch let generationError {
      // Key generation is permanent. Remove only the newly created entry so
      // callers never lose a prior key or inherit an orphaned key.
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
    let tag = try decodePrivateKeyHandle(privateKeyHandle)
    let reference = EnclaveAgreementTag(
      storageTag: handleCodec.storageTag(for: tag))
    return try performDerivePublicKey(reference: reference)
  }

  static func performDerivePublicKey(
    reference: EnclaveAgreementTag
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try compressedPublicKey(
      for: privateKey(applicationTag: reference.applicationTag)
    )
  }

  /// Reports whether the local reference resolves without returning or using the private key.
  static func performKeyExists(
    reference: EnclaveAgreementTag
  ) throws(ReallyMeCryptoError) -> Bool {
    try privateKeyExists(applicationTag: reference.applicationTag)
  }

  static func performDeriveSharedSecret(
    publicKey: [UInt8],
    privateKeyHandle: [UInt8],
    authenticationContext: LAContext?
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let tag = try decodePrivateKeyHandle(privateKeyHandle)
    let reference = EnclaveAgreementTag(
      storageTag: handleCodec.storageTag(for: tag))
    return try performDeriveSharedSecret(
      publicKey: publicKey,
      reference: reference,
      authenticationContext: authenticationContext
    )
  }

  static func performDeriveSharedSecret(
    publicKey: [UInt8],
    reference: EnclaveAgreementTag,
    authenticationContext: LAContext?
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    guard publicKey.count == compressedPublicKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    let privateKey = try privateKey(
      applicationTag: reference.applicationTag,
      authenticationContext: authenticationContext
    )
    let peerPublicKey = try secKeyPublicKey(fromCompressedP256: publicKey)
    var error: Unmanaged<CFError>?
    guard
      let cfSecret = SecKeyCopyKeyExchangeResult(
        privateKey,
        SecKeyAlgorithm.ecdhKeyExchangeStandard,
        peerPublicKey,
        [:] as CFDictionary,
        &error
      )
    else {
      throw mapKeychainError(error)
    }
    // Copy directly out of the CoreFoundation buffer into an explicitly
    // clearable byte array without creating an extra unwiped Swift Data copy.
    guard CFDataGetLength(cfSecret) == sharedSecretLength,
      let rawPointer = CFDataGetBytePtr(cfSecret)
    else {
      throw ReallyMeCryptoError.providerFailure
    }
    var bytes = [UInt8](repeating: 0, count: sharedSecretLength)
    bytes.withUnsafeMutableBufferPointer { destination in
      if let base = destination.baseAddress {
        base.update(from: rawPointer, count: sharedSecretLength)
      }
    }
    var acc: UInt8 = 0
    for byte in bytes {
      acc |= byte
    }
    guard acc != 0 else {
      ReallyMeCryptoMemory.bestEffortClear(&bytes)
      throw ReallyMeCryptoError.providerFailure
    }
    return bytes
  }

  static func performDeleteKey(privateKeyHandle: [UInt8]) throws(ReallyMeCryptoError) {
    let tag = try decodePrivateKeyHandle(privateKeyHandle)
    let reference = EnclaveAgreementTag(
      storageTag: handleCodec.storageTag(for: tag))
    try performDeleteKey(reference: reference)
  }

  static func performDeleteKey(
    reference: EnclaveAgreementTag
  ) throws(ReallyMeCryptoError) {
    lifecycleLock.lock()
    defer { lifecycleLock.unlock() }
    try deleteKey(applicationTag: reference.applicationTag)
  }

  private static var supportsSecureEnclaveKeyAgreement: Bool {
    SecureEnclave.isAvailable
  }

  private static func existingPrivateKeys(applicationTag: [UInt8]) throws(ReallyMeCryptoError)
    -> [SecKey]
  {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecAttrApplicationTag as String: Data(applicationTag),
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
    try !existingPrivateKeys(applicationTag: handleCodec.storageTag(for: tag)).isEmpty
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
    applicationTag: [UInt8],
    accessPolicy: ReallyMeSecureEnclaveEcdhAccessPolicy
  ) throws(ReallyMeCryptoError) -> SecKey {
    var accessError: Unmanaged<CFError>?
    guard
      let access = SecAccessControlCreateWithFlags(
        nil,
        accessPolicy.accessibility,
        accessPolicy.accessControlFlags,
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
        kSecAttrApplicationTag as String: Data(applicationTag),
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
    applicationTag: [UInt8],
    authenticationContext: LAContext? = nil
  ) throws(ReallyMeCryptoError) -> SecKey {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecAttrApplicationTag as String: Data(applicationTag),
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

  private static func deleteKey(applicationTag: [UInt8]) throws(ReallyMeCryptoError) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecAttrApplicationTag as String: Data(applicationTag),
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw mapSecurityStatus(status)
    }
  }

  private static func deleteKey(tag: [UInt8]) throws(ReallyMeCryptoError) {
    try handleCodec.validate(tag)
    try deleteKey(applicationTag: handleCodec.storageTag(for: tag))
  }

  private static func privateKeyExists(applicationTag: [UInt8]) throws(ReallyMeCryptoError) -> Bool
  {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecAttrApplicationTag as String: Data(applicationTag),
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

  private static func privateKeyExists(tag: [UInt8]) throws(ReallyMeCryptoError) -> Bool {
    try handleCodec.validate(tag)
    return try privateKeyExists(applicationTag: handleCodec.storageTag(for: tag))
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
      let cryptoKitKey = try P256.KeyAgreement.PublicKey(
        compressedRepresentation: Data(publicKey))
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
    case errSecAuthFailed, errSecInteractionNotAllowed, errSecUserCanceled:
      return ReallyMeCryptoError.providerFailure
    case errSecParam, errSecItemNotFound, errSecDuplicateItem:
      return ReallyMeCryptoError.invalidInput
    default:
      return ReallyMeCryptoError.providerFailure
    }
  }
}
