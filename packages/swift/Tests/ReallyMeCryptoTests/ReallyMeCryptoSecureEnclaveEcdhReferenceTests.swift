// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Security
@testable import ReallyMeCrypto
import XCTest

extension ReallyMeCryptoTests {
  func testSecureEnclaveHandleLimitsAndRedaction() throws {
    let tag = [UInt8](repeating: 0x41, count: 256)
    let agreement = try ReallyMeP256SecureEnclaveEcdh.encodePrivateKeyHandle(tag: tag)
    let signing = try ReallyMeP256SecureEnclaveEcdsa.encodePrivateKeyHandle(tag: tag)
    XCTAssertEqual(try ReallyMeP256SecureEnclaveEcdh.decodePrivateKeyHandle(agreement), tag)
    XCTAssertEqual(try ReallyMeP256SecureEnclaveEcdsa.decodePrivateKeyHandle(signing), tag)
    for handle in [agreement + [0], signing + [0], Array("SE:".utf8), Array("SES:".utf8)] {
      XCTAssertThrowsError(try ReallyMeP256SecureEnclaveEcdh.decodePrivateKeyHandle(handle)) {
        XCTAssertEqual($0 as? ReallyMeCryptoError, .invalidInput)
      }
      XCTAssertThrowsError(try ReallyMeP256SecureEnclaveEcdsa.decodePrivateKeyHandle(handle)) {
        XCTAssertEqual($0 as? ReallyMeCryptoError, .invalidInput)
      }
    }

    let reference = try ReallyMeP256SecureEnclaveEcdhKeyReference(applicationTag: tag)
    XCTAssertTrue(String(reflecting: reference).contains("applicationTag: <redacted>"))
    XCTAssertEqual(Mirror(reflecting: reference).children.compactMap { $0.label }, ["description"])
    let pair = ReallyMeKeyAgreementHandleKeyPair(publicKey: [], privateKeyHandle: agreement)
    let signer = ReallyMeSignatureHandleKeyPair(publicKey: [], privateKeyHandle: signing)
    for value in [pair as Any, signer as Any] {
      XCTAssertTrue(String(reflecting: value).contains("privateKeyHandle: <redacted>"))
      XCTAssertEqual(Mirror(reflecting: value).children.compactMap { $0.label }, ["description"])
    }
  }

  func testSecureEnclavePolicyPairs() {
    let signing: [(ReallyMeSecureEnclaveAccessControl, SecAccessControlCreateFlags)] = [
      (.privateKeyUsage, [.privateKeyUsage]),
      (.userPresence, [.privateKeyUsage, .userPresence]),
      (.biometryAny, [.privateKeyUsage, .biometryAny]),
      (.biometryCurrentSet, [.privateKeyUsage, .biometryCurrentSet]),
    ]
    for (policy, flags) in signing {
      XCTAssertTrue(CFEqual(policy.accessibility, kSecAttrAccessibleWhenUnlockedThisDeviceOnly))
      XCTAssertEqual(policy.accessControlFlags, flags)
    }
    let background = ReallyMeSecureEnclaveEcdhAccessPolicy.backgroundWhenUnlocked
    XCTAssertTrue(CFEqual(background.accessibility, kSecAttrAccessibleWhenUnlockedThisDeviceOnly))
    XCTAssertEqual(background.accessControlFlags, [.privateKeyUsage])
    let protected = ReallyMeSecureEnclaveEcdhAccessPolicy.biometryCurrentSetWhenPasscodeSet
    XCTAssertTrue(CFEqual(protected.accessibility, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly))
    XCTAssertEqual(protected.accessControlFlags, [.privateKeyUsage, .biometryCurrentSet])
  }

  func testInstalledKeyNamespacesAndReferenceLimits() throws {
    let agreement = Array("me.really.crypto.secure-enclave.ecdh.v1:".utf8)
    let signing = Array("me.really.crypto.secure-enclave.signing.v1:".utf8)
    XCTAssertEqual(ReallyMeP256SecureEnclaveEcdh.storageTagPrefix, agreement)
    XCTAssertEqual(ReallyMeP256SecureEnclaveEcdsa.storageTagPrefix, signing)
    for prefix in [agreement, signing] {
      XCTAssertThrowsError(
        try ReallyMeP256SecureEnclaveEcdhKeyReference(applicationTag: prefix + [1])
      ) {
        XCTAssertEqual($0 as? ReallyMeCryptoError, .invalidInput)
      }
    }
    let tag = [UInt8](repeating: 1, count: 512)
    _ = try ReallyMeP256SecureEnclaveEcdhKeyReference(applicationTag: tag)
    XCTAssertEqual(ReallyMeP256SecureEnclaveEcdh.maxTagLength, 256)
    XCTAssertEqual(ReallyMeP256SecureEnclaveEcdsa.maxTagLength, 256)
  }

  func testP256SecureEnclaveReferenceRejectsInvalidApplicationTags() {
    XCTAssertThrowsError(
      try ReallyMeP256SecureEnclaveEcdhKeyReference(applicationTag: [])
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    XCTAssertThrowsError(
      try ReallyMeP256SecureEnclaveEcdhKeyReference(
        applicationTag: [UInt8](
          repeating: 0x41,
          count:
            ReallyMeP256SecureEnclaveEcdhKeyReference
            .maximumApplicationTagLength + 1
        )
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    XCTAssertThrowsError(
      try ReallyMeP256SecureEnclaveEcdhKeyReference(
        applicationTag: Array("me.really.crypto.secure-enclave.ecdh.v1:reserved".utf8)
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    XCTAssertNoThrow(
      try ReallyMeP256SecureEnclaveEcdhKeyReference(
        applicationTag: Array("me.really.crypto.tests.p256.reference".utf8)
      )
    )
  }

  func testSecureEnclaveStatusMappingKeepsProviderFailuresDistinctFromAuthenticationFailure() {
    for status in [errSecAuthFailed, errSecInteractionNotAllowed, errSecUserCanceled] {
      XCTAssertEqual(ReallyMeP256SecureEnclaveEcdh.mapSecurityStatus(status), .providerFailure)
      XCTAssertEqual(ReallyMeP256SecureEnclaveEcdsa.mapSecurityStatus(status), .providerFailure)
    }
  }

  func testP256SecureEnclaveReferenceRoundTripWhenAvailable() throws {
    let applicationTag = Array(
      "me.really.crypto.tests.p256.reference.\(UUID().uuidString)".utf8
    )
    let reference = try ReallyMeP256SecureEnclaveEcdhKeyReference(
      applicationTag: applicationTag
    )
    let publicKey: [UInt8]
    do {
      publicKey = try ReallyMeP256SecureEnclaveEcdh.generateKey(
        reference: reference,
        accessPolicy: .backgroundWhenUnlocked,
        overwriteExisting: false
      )
    } catch ReallyMeCryptoError.unsupportedPlatform {
      throw XCTSkip("Secure Enclave is not available on this test platform")
    } catch ReallyMeCryptoError.providerFailure {
      throw XCTSkip("Secure Enclave is not available to this test process")
    }
    defer {
      try? ReallyMeP256SecureEnclaveEcdh.deleteKey(reference: reference)
    }

    XCTAssertTrue(
      try ReallyMeP256SecureEnclaveEcdh.keyExists(reference: reference)
    )
    XCTAssertEqual(
      try ReallyMeP256SecureEnclaveEcdh.derivePublicKey(reference: reference),
      publicKey
    )
    let peer = try ReallyMeP256Ecdh.generateKeyPair()
    let enclaveSecret = try ReallyMeP256SecureEnclaveEcdh.deriveSharedSecret(
      publicKey: peer.publicKey,
      reference: reference
    )
    let peerSecret = try ReallyMeP256Ecdh.deriveSharedSecret(
      publicKey: publicKey,
      secretKey: peer.secretKey
    )
    XCTAssertEqual(enclaveSecret, peerSecret)

    try ReallyMeP256SecureEnclaveEcdh.deleteKey(reference: reference)
    XCTAssertFalse(
      try ReallyMeP256SecureEnclaveEcdh.keyExists(reference: reference)
    )
    XCTAssertThrowsError(
      try ReallyMeP256SecureEnclaveEcdh.derivePublicKey(reference: reference)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    XCTAssertNoThrow(
      try ReallyMeP256SecureEnclaveEcdh.deleteKey(reference: reference)
    )
  }
}
