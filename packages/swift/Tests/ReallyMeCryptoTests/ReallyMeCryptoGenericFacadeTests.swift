// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCrypto
import XCTest

struct AesGcmVector: Decodable {
  let alg: String
  let key: String
  let nonce: String
  let aad: String
  let plaintext: String
  let ciphertextWithTag: String

  private enum CodingKeys: String, CodingKey {
    case alg
    case key
    case nonce
    case aad
    case plaintext
    case ciphertextWithTag = "ciphertext_with_tag"
  }
}

struct ConcatKdfVector: Decodable {
  let sharedSecret: String
  let algorithmId: String
  let partyUInfo: String
  let partyVInfo: String
  let outputLen: Int
  let derivedKey: String

  private enum CodingKeys: String, CodingKey {
    case sharedSecret = "shared_secret"
    case algorithmId = "algorithm_id"
    case partyUInfo = "party_u_info"
    case partyVInfo = "party_v_info"
    case outputLen = "output_len"
    case derivedKey = "derived_key"
  }
}

extension ReallyMeCryptoTests {
  func testProviderCatalogIsExplicit() {
    XCTAssertEqual(
      ReallyMeCryptoProviderCatalog.compiledProviders,
      [
        .cryptoKit,
        .secureEnclaveKeychain,
        .cSecp256k1,
        .digest,
        .rustCAbi,
      ]
    )
  }

  func testExplicitProviderStatesKeepDiagnosticsSeparateFromLoadedLibraries() {
    let disabled = ReallyMeCryptoProviders()
    XCTAssertNil(disabled.rustCAbiLibrary)
    XCTAssertNil(disabled.rustCAbiDiagnostic)
    let failed = ReallyMeCryptoProviders(rustCAbiDiagnostic: .bundledProviderLoadFailed)
    XCTAssertNil(failed.rustCAbiLibrary)
    XCTAssertEqual(failed.rustCAbiDiagnostic, .bundledProviderLoadFailed)
  }

  func testDefaultProviderReportsBundledRustCAbiState() {
    let providers = ReallyMeCryptoProviders.default

    if ReallyMeRustCAbiLibrary.isBundledProviderAvailable {
      XCTAssertNotNil(providers.rustCAbiLibrary)
      XCTAssertNil(providers.rustCAbiDiagnostic)
    } else {
      XCTAssertNil(providers.rustCAbiLibrary)
      XCTAssertEqual(providers.rustCAbiDiagnostic, .bundledProviderNotLinked)
      XCTAssertThrowsError(try ReallyMeRustCAbiLibrary.bundledProvider()) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
      }
    }
  }

  func testExplicitProviderContextFailsClosedWithoutRustProvider() {
    let crypto = ReallyMeCrypto(providers: ReallyMeCryptoProviders())
    let empty = [UInt8]()
    let key = [UInt8](repeating: 0, count: 32)
    let nonce = [UInt8](repeating: 0, count: 12)

    XCTAssertThrowsError(
      try crypto.seal(.aes256GcmSiv, key: key, nonce: nonce, aad: empty, plaintext: empty)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }
    XCTAssertThrowsError(
      try crypto.open(
        .aes256GcmSiv, key: key, nonce: nonce, aad: empty,
        ciphertextWithTag: [UInt8](repeating: 0, count: 16)
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }
    XCTAssertThrowsError(try crypto.processOperationResponse(empty)) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }
    XCTAssertThrowsError(try crypto.processOperationResponseJson(Array("{}".utf8))) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }
    XCTAssertThrowsError(
      try crypto.wrapKey(.aes256Kw, wrappingKey: empty, keyToWrap: empty)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }
    XCTAssertThrowsError(
      try crypto.deriveKey(.argon2id, password: empty, salt: empty, iterations: 1, outputLength: 32)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .unsupportedAlgorithm)
    }
    XCTAssertThrowsError(
      try crypto.deriveArgon2idKey(kdfVersion: .v1, secret: empty, salt: empty)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }
    XCTAssertThrowsError(
      try crypto.verify(
        .rsaPkcs1v15Sha256,
        signature: empty,
        message: empty,
        publicKeyDer: empty,
        publicKeyEncoding: .pkcs1
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }
    XCTAssertThrowsError(
      try crypto.sign(.bip340SchnorrSecp256k1Sha256, message: empty, secretKey: empty)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .unsupportedAlgorithm)
    }
    XCTAssertThrowsError(
      try crypto.sign(
        .bip340SchnorrSecp256k1Sha256,
        message32: empty,
        secretKey: empty,
        auxRand32: empty
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }
    XCTAssertThrowsError(
      try crypto.deriveKeyPair(.ed25519, secretKey: empty)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }
    XCTAssertThrowsError(
      try crypto.deriveKemKeyPair(.xWing768, secretKey: empty)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }

    let brokenProvider = ReallyMeCrypto(
      providers: ReallyMeCryptoProviders(rustCAbiDiagnostic: .bundledProviderLoadFailed))
    XCTAssertThrowsError(
      try brokenProvider.seal(.aes256GcmSiv, key: key, nonce: nonce, aad: empty, plaintext: empty)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .providerFailure)
    }
  }

  func testConfiguredProviderContextPreservesAppleNativeSemantics() throws {
    let crypto = ReallyMeCrypto()
    let key = try Self.base64UrlBytes(Self.aes256GcmKeyBase64Url)
    let nonce = try Self.base64UrlBytes(Self.aes256GcmNonceBase64Url)
    let aad = try Self.base64UrlBytes(Self.aes256GcmAadBase64Url)
    let plaintext = try Self.base64UrlBytes(Self.aes256GcmPlaintextBase64Url)
    let ciphertext = try Self.base64UrlBytes(Self.aes256GcmCiphertextWithTagBase64Url)

    XCTAssertEqual(
      try crypto.seal(.aes256Gcm, key: key, nonce: nonce, aad: aad, plaintext: plaintext),
      try ReallyMeCrypto.seal(.aes256Gcm, key: key, nonce: nonce, aad: aad, plaintext: plaintext)
    )
    XCTAssertEqual(
      try crypto.open(.aes256Gcm, key: key, nonce: nonce, aad: aad, ciphertextWithTag: ciphertext),
      plaintext
    )

    XCTAssertThrowsError(
      try crypto.seal(.aes256Gcm, key: [0x00], nonce: nonce, aad: aad, plaintext: plaintext)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    var tampered = ciphertext
    tampered[0] ^= 0x01
    XCTAssertThrowsError(
      try crypto.open(.aes256Gcm, key: key, nonce: nonce, aad: aad, ciphertextWithTag: tampered)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .authenticationFailed)
    }
  }

  func testConfiguredProviderContextRoutesRustBackedAlgorithmsWhenConfigured() throws {
    let library = try ReallyMeCryptoRustCAbiTests.configuredRustCAbiLibrary()
    let crypto = ReallyMeCrypto(providers: ReallyMeCryptoProviders(rustCAbiLibrary: library))
    let key = try Self.base64UrlBytes("MDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk8")
    let nonce = try Self.base64UrlBytes("0NHS09TV1tfY2drb")
    let aad = try Self.base64UrlBytes("cmVhbGx5bWUtY3J5cHRvLWdjbS1zaXYtdmVjdG9yLWFhZA")
    let plaintext = try Self.base64UrlBytes(
      "UmVhbGx5TWUgQUVTLTI1Ni1HQ00tU0lWIGNvbmZvcm1hbmNlIHZlY3Rvcg")
    let ciphertext = try Self.base64UrlBytes(
      "830aIA-5lFFihlRNK2QIUHoFRAQXaaBqX2nDndhvyVq-EcnpsGqtqHVZC1bTdM8kugkvV_o3Ve9HQq4"
    )

    XCTAssertEqual(
      try crypto.seal(.aes256GcmSiv, key: key, nonce: nonce, aad: aad, plaintext: plaintext),
      ciphertext
    )
    XCTAssertEqual(
      try crypto.seal(.aes256GcmSiv, key: key, nonce: nonce, aad: aad, plaintext: plaintext),
      try ReallyMeCrypto.seal(
        .aes256GcmSiv,
        key: key,
        nonce: nonce,
        aad: aad,
        plaintext: plaintext,
        rustCAbiLibrary: library
      )
    )
    XCTAssertEqual(
      try crypto.open(
        .aes256GcmSiv, key: key, nonce: nonce, aad: aad, ciphertextWithTag: ciphertext),
      plaintext
    )
    XCTAssertThrowsError(
      try crypto.seal(
        .aes256GcmSiv, key: Array(key.dropLast()), nonce: nonce, aad: aad, plaintext: plaintext)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    var tampered = ciphertext
    tampered[0] ^= 0x01
    XCTAssertThrowsError(
      try crypto.open(.aes256GcmSiv, key: key, nonce: nonce, aad: aad, ciphertextWithTag: tampered)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .authenticationFailed)
    }
    XCTAssertEqual(
      try crypto.deriveArgon2idKey(
        kdfVersion: .v1,
        secret: Array("password".utf8),
        salt: Array("somesaltvalue1234".utf8)
      ),
      Self.bytes("53334265f014b5a46f2b3fce4de2c965669b6cd3a4879366385dfc301c234757")
    )

    let rsaPublicKeyDer = try Self.base64UrlBytes(
      ReallyMeCryptoRustCAbiTests.rsaPublicKeyDerBase64Url)
    let rsaMessage = try Self.base64UrlBytes("UmVhbGx5TWUgc2lnbmF0dXJlIGNvbmZvcm1hbmNlIHZlY3Rvcg")
    let rsaSignature = try Self.base64UrlBytes(
      ReallyMeCryptoRustCAbiTests.rsaPkcs1Sha256SignatureBase64Url)
    try crypto.verify(
      .rsaPkcs1v15Sha256,
      signature: rsaSignature,
      message: rsaMessage,
      publicKeyDer: rsaPublicKeyDer,
      publicKeyEncoding: .pkcs1
    )
    var tamperedRsaSignature = rsaSignature
    tamperedRsaSignature[0] ^= 0x01
    XCTAssertThrowsError(
      try crypto.verify(
        .rsaPkcs1v15Sha256,
        signature: tamperedRsaSignature,
        message: rsaMessage,
        publicKeyDer: rsaPublicKeyDer,
        publicKeyEncoding: .pkcs1
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidSignature)
    }

    let bip340SecretKey = try Self.base64UrlBytes(
      ReallyMeCryptoRustCAbiTests.bip340SecretKeyBase64Url)
    let bip340PublicKey = try Self.base64UrlBytes(
      ReallyMeCryptoRustCAbiTests.bip340PublicKeyBase64Url)
    let bip340Message = try Self.base64UrlBytes(ReallyMeCryptoRustCAbiTests.bip340MessageBase64Url)
    let bip340AuxRand = try Self.base64UrlBytes(ReallyMeCryptoRustCAbiTests.bip340AuxRandBase64Url)
    let bip340Signature = try Self.base64UrlBytes(
      ReallyMeCryptoRustCAbiTests.bip340SignatureBase64Url)
    XCTAssertEqual(
      try crypto.deriveBip340SchnorrPublicKey(secretKey: bip340SecretKey), bip340PublicKey)
    XCTAssertEqual(
      try crypto.sign(
        .bip340SchnorrSecp256k1Sha256,
        message32: bip340Message,
        secretKey: bip340SecretKey,
        auxRand32: bip340AuxRand
      ),
      bip340Signature
    )
    try crypto.verify(
      .bip340SchnorrSecp256k1Sha256,
      signature: bip340Signature,
      message: bip340Message,
      publicKey: bip340PublicKey
    )

    let ed25519SecretKey = Self.bytes(
      "9b712355c46a089f4182701852cdef4322116da07e394abcd85f132692a1be77"
    )
    let ed25519PublicKey = Self.bytes(
      "6ddffbec369caae216a5fb99080a6ce013799d8bea00d39804d7a90d73502d82"
    )
    let ed25519KeyPair = try crypto.deriveKeyPair(.ed25519, secretKey: ed25519SecretKey)
    XCTAssertEqual(ed25519KeyPair.publicKey, ed25519PublicKey)
    XCTAssertEqual(ed25519KeyPair.secretKey, ed25519SecretKey)

    let p384Vector = try ReallyMeCryptoRustCAbiTests.loadEcdsaCurveVector("p384.json")
    let p521Vector = try ReallyMeCryptoRustCAbiTests.loadEcdsaCurveVector("p521.json")
    let ecdsaCases: [(ReallyMeSignatureAlgorithm, [UInt8], [UInt8], [UInt8], [UInt8], Int, Int)] = [
      (
        .ecdsaP256Sha256,
        ReallyMeCryptoRustCAbiTests.p256EcdsaSecretKey,
        ReallyMeCryptoRustCAbiTests.p256EcdsaPublicKey,
        ReallyMeCryptoRustCAbiTests.p256EcdsaMessage,
        ReallyMeCryptoRustCAbiTests.p256EcdsaSignatureDer,
        33,
        32
      ),
      (
        .ecdsaP384Sha384,
        try Self.base64UrlBytes(p384Vector.secretKey),
        try Self.base64UrlBytes(p384Vector.publicKeyCompressed),
        try Self.base64UrlBytes(p384Vector.message),
        try Self.base64UrlBytes(p384Vector.signatureDer),
        49,
        48
      ),
      (
        .ecdsaP521Sha512,
        try Self.base64UrlBytes(p521Vector.secretKey),
        try Self.base64UrlBytes(p521Vector.publicKeyCompressed),
        try Self.base64UrlBytes(p521Vector.message),
        try Self.base64UrlBytes(p521Vector.signatureDer),
        67,
        66
      ),
    ]

    for ecdsaCase in ecdsaCases {
      let (
        algorithm, secretKey, publicKey, message, expectedSignature, publicKeyLength,
        secretKeyLength
      ) =
        ecdsaCase
      let derivedKeyPair = try crypto.deriveKeyPair(algorithm, secretKey: secretKey)
      XCTAssertEqual(derivedKeyPair.publicKey, publicKey, algorithm.rawValue)
      XCTAssertEqual(derivedKeyPair.secretKey, secretKey, algorithm.rawValue)
      let signature = try crypto.sign(algorithm, message: message, secretKey: secretKey)
      XCTAssertEqual(signature, expectedSignature, algorithm.rawValue)
      XCTAssertEqual(signature.first, UInt8(0x30), algorithm.rawValue)
      try crypto.verify(algorithm, signature: signature, message: message, publicKey: publicKey)

      let generatedKeyPair = try crypto.generateKeyPair(algorithm)
      XCTAssertEqual(generatedKeyPair.publicKey.count, publicKeyLength, algorithm.rawValue)
      XCTAssertEqual(generatedKeyPair.secretKey.count, secretKeyLength, algorithm.rawValue)
      let generatedSignature = try crypto.sign(
        algorithm,
        message: message,
        secretKey: generatedKeyPair.secretKey
      )
      XCTAssertEqual(generatedSignature.first, UInt8(0x30), algorithm.rawValue)
      try crypto.verify(
        algorithm,
        signature: generatedSignature,
        message: message,
        publicKey: generatedKeyPair.publicKey
      )
    }

    let xWingVector = try ReallyMeCryptoRustCAbiTests.loadXWingVectors().xWing768
    let xWingSecretKey = try Self.base64UrlBytes(xWingVector.secretKey)
    let xWingPublicKey = try Self.base64UrlBytes(xWingVector.publicKey)
    let xWingCiphertext = try Self.base64UrlBytes(xWingVector.ciphertext)
    let xWingSharedSecret = try Self.base64UrlBytes(xWingVector.sharedSecret)
    let xWingKeyPair = try crypto.deriveKemKeyPair(.xWing768, secretKey: xWingSecretKey)
    XCTAssertEqual(xWingKeyPair.publicKey, xWingPublicKey)
    XCTAssertEqual(xWingKeyPair.secretKey, xWingSecretKey)

    XCTAssertEqual(
      try crypto.decapsulate(
        .xWing768,
        ciphertext: xWingCiphertext,
        secretKey: xWingSecretKey
      ),
      xWingSharedSecret
    )
    let xWingEncapsulation = try crypto.encapsulate(.xWing768, publicKey: xWingPublicKey)
    XCTAssertEqual(
      try crypto.decapsulate(
        .xWing768,
        ciphertext: xWingEncapsulation.ciphertext,
        secretKey: xWingSecretKey
      ),
      xWingEncapsulation.sharedSecret
    )
  }

  func testSha256KnownAnswer() {
    let digest = ReallyMeDigest.sha256(Array("abc".utf8))
    XCTAssertEqual(
      digest.map { String(format: "%02x", $0) }.joined(),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
  }

  func testGenericFacadeHashesSupportedSha2() throws {
    let bytes = Array("abc".utf8)

    XCTAssertEqual(
      try ReallyMeCrypto.hash(.sha2_256, bytes),
      ReallyMeDigest.sha256(bytes)
    )
    XCTAssertEqual(
      try ReallyMeCrypto.hash(.sha2_384, bytes),
      ReallyMeDigest.sha384(bytes)
    )
    XCTAssertEqual(
      try ReallyMeCrypto.hash(.sha2_512, bytes),
      ReallyMeDigest.sha512(bytes)
    )
  }

  func testGenericFacadeHashesSupportedSha3KnownAnswers() throws {
    let bytes = Array("abc".utf8)

    XCTAssertEqual(
      try ReallyMeCrypto.hash(.sha3_224, bytes).map { String(format: "%02x", $0) }.joined(),
      "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"
    )
    XCTAssertEqual(
      try ReallyMeCrypto.hash(.sha3_256, bytes).map { String(format: "%02x", $0) }.joined(),
      "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    )
    XCTAssertEqual(
      try ReallyMeCrypto.hash(.sha3_384, bytes).map { String(format: "%02x", $0) }.joined(),
      "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"
        + "98d88cea927ac7f539f1edf228376d25"
    )
    XCTAssertEqual(
      try ReallyMeCrypto.hash(.sha3_512, bytes).map { String(format: "%02x", $0) }.joined(),
      "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
        + "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    )
  }

  // HMAC key/message/tags are vectors/hmac.json (RFC 4231 test case 1) —
  // the same KAT the conformance lanes prove.
  func testGenericFacadeHmacKnownAnswers() throws {
    let key = Self.bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    let message = Self.bytes("4869205468657265")
    let sha256Tag = try ReallyMeCrypto.authenticate(
      .hmacSha256,
      key: key,
      message: message
    )
    let sha384Tag = try ReallyMeCrypto.authenticate(
      .hmacSha384,
      key: key,
      message: message
    )
    let sha512Tag = try ReallyMeCrypto.authenticate(
      .hmacSha512,
      key: key,
      message: message
    )

    XCTAssertEqual(
      sha384Tag,
      Self.bytes(
        "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c"
          + "faea9ea9076ede7f4af152e8b2fa9cb6"
      )
    )
    XCTAssertEqual(
      sha256Tag,
      Self.bytes("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    )
    XCTAssertEqual(
      sha512Tag,
      Self.bytes(
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cd"
          + "edaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
      )
    )
    try ReallyMeCrypto.verifyMac(.hmacSha384, tag: sha384Tag, key: key, message: message)
    try ReallyMeCrypto.verifyMac(.hmacSha256, tag: sha256Tag, key: key, message: message)
    try ReallyMeCrypto.verifyMac(.hmacSha512, tag: sha512Tag, key: key, message: message)
  }

  func testGenericFacadeHmacRejectsInvalidInputAndTampering() throws {
    let key = Self.bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    let message = Self.bytes("4869205468657265")
    for algorithm in [
      ReallyMeMacAlgorithm.hmacSha256, .hmacSha384, .hmacSha512,
    ] {
      var tag = try ReallyMeCrypto.authenticate(algorithm, key: key, message: message)
      tag[0] ^= 0x01
      XCTAssertThrowsError(
        try ReallyMeCrypto.verifyMac(algorithm, tag: tag, key: key, message: message)
      ) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .authenticationFailed)
      }
    }
    XCTAssertThrowsError(
      try ReallyMeCrypto.authenticate(.hmacSha256, key: [], message: message)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    XCTAssertThrowsError(
      try ReallyMeCrypto.verifyMac(.hmacSha256, tag: [0x00], key: key, message: message)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }

  func testGenericFacadeAes256GcmKnownAnswerAndTampering() throws {
    let key = try Self.base64UrlBytes(Self.aes256GcmKeyBase64Url)
    let nonce = try Self.base64UrlBytes(Self.aes256GcmNonceBase64Url)
    let aad = try Self.base64UrlBytes(Self.aes256GcmAadBase64Url)
    let plaintext = try Self.base64UrlBytes(Self.aes256GcmPlaintextBase64Url)
    let ciphertext = try Self.base64UrlBytes(Self.aes256GcmCiphertextWithTagBase64Url)

    XCTAssertEqual(
      try ReallyMeCrypto.seal(
        .aes256Gcm,
        key: key,
        nonce: nonce,
        aad: aad,
        plaintext: plaintext
      ),
      ciphertext
    )
    XCTAssertEqual(
      try ReallyMeCrypto.open(
        .aes256Gcm,
        key: key,
        nonce: nonce,
        aad: aad,
        ciphertextWithTag: ciphertext
      ),
      plaintext
    )

    var tampered = ciphertext
    tampered[tampered.count - 1] ^= 0x01
    XCTAssertThrowsError(
      try ReallyMeCrypto.open(
        .aes256Gcm,
        key: key,
        nonce: nonce,
        aad: aad,
        ciphertextWithTag: tampered
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .authenticationFailed)
    }
    XCTAssertThrowsError(
      try ReallyMeCrypto.seal(
        .aes256Gcm,
        key: [0x00],
        nonce: nonce,
        aad: aad,
        plaintext: plaintext
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }

  func testGenericFacadeAes128GcmKnownAnswerAndTampering() throws {
    let data = try Data(contentsOf: reallyMeVectorURL("aes128gcm.json"))
    let vector = try JSONDecoder().decode(AesGcmVector.self, from: data)
    XCTAssertEqual(vector.alg, "AES-128-GCM")

    let key = try Self.base64UrlBytes(vector.key)
    let nonce = try Self.base64UrlBytes(vector.nonce)
    let aad = try Self.base64UrlBytes(vector.aad)
    let plaintext = try Self.base64UrlBytes(vector.plaintext)
    let ciphertext = try Self.base64UrlBytes(vector.ciphertextWithTag)

    XCTAssertEqual(
      try ReallyMeCrypto.seal(
        .aes128Gcm,
        key: key,
        nonce: nonce,
        aad: aad,
        plaintext: plaintext
      ),
      ciphertext
    )
    XCTAssertEqual(
      try ReallyMeCrypto.open(
        .aes128Gcm,
        key: key,
        nonce: nonce,
        aad: aad,
        ciphertextWithTag: ciphertext
      ),
      plaintext
    )

    var tampered = ciphertext
    tampered[0] ^= 0x01
    XCTAssertThrowsError(
      try ReallyMeCrypto.open(
        .aes128Gcm,
        key: key,
        nonce: nonce,
        aad: aad,
        ciphertextWithTag: tampered
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .authenticationFailed)
    }
    XCTAssertThrowsError(
      try ReallyMeCrypto.seal(
        .aes128Gcm,
        key: [UInt8](repeating: 0, count: ReallyMeAesGcm.aes256KeyLength),
        nonce: nonce,
        aad: aad,
        plaintext: plaintext
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }

  func testGenericFacadeAes192GcmKnownAnswerAndTampering() throws {
    let data = try Data(contentsOf: reallyMeVectorURL("aes192gcm.json"))
    let vector = try JSONDecoder().decode(AesGcmVector.self, from: data)
    XCTAssertEqual(vector.alg, "AES-192-GCM")

    let key = try Self.base64UrlBytes(vector.key)
    let nonce = try Self.base64UrlBytes(vector.nonce)
    let aad = try Self.base64UrlBytes(vector.aad)
    let plaintext = try Self.base64UrlBytes(vector.plaintext)
    let ciphertext = try Self.base64UrlBytes(vector.ciphertextWithTag)

    XCTAssertEqual(
      try ReallyMeCrypto.seal(
        .aes192Gcm,
        key: key,
        nonce: nonce,
        aad: aad,
        plaintext: plaintext
      ),
      ciphertext
    )
    XCTAssertEqual(
      try ReallyMeCrypto.open(
        .aes192Gcm,
        key: key,
        nonce: nonce,
        aad: aad,
        ciphertextWithTag: ciphertext
      ),
      plaintext
    )

    var tampered = ciphertext
    tampered[0] ^= 0x01
    XCTAssertThrowsError(
      try ReallyMeCrypto.open(
        .aes192Gcm,
        key: key,
        nonce: nonce,
        aad: aad,
        ciphertextWithTag: tampered
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .authenticationFailed)
    }
    XCTAssertThrowsError(
      try ReallyMeCrypto.open(
        .aes192Gcm,
        key: key,
        nonce: nonce,
        aad: aad,
        ciphertextWithTag: [UInt8](repeating: 0, count: ReallyMeAesGcm.tagLength - 1)
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    XCTAssertThrowsError(
      try ReallyMeCrypto.seal(
        .aes192Gcm,
        key: [UInt8](repeating: 0, count: ReallyMeAesGcm.aes128KeyLength),
        nonce: nonce,
        aad: aad,
        plaintext: plaintext
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }

}
