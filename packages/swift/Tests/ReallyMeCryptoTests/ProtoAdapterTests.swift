// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import ReallyMeCrypto
import ReallyMeCryptoProto
import ReallyMeCryptoProtoAdapters
import XCTest

extension ReallyMeCryptoTests {
  func testProtoKeyPairBudgetIncludesWireFraming() throws {
    let maximum = 1_048_576
    func encode(_ count: Int) throws -> [UInt8] {
      let key = ReallyMeSignatureKeyPair(
        publicKey: [1], secretKey: Array(repeating: 7, count: count))
      return try ReallyMeCryptoProtoAdapters.signatureKeyPairToProtoBytes(
        algorithm: .ed25519, keyPair: key)
    }
    let overhead = try encode(maximum / 2).count - maximum / 2
    XCTAssertEqual(try encode(maximum - overhead).count, maximum)
    for count in [maximum - overhead + 1, maximum + 1] {
      XCTAssertThrowsError(try encode(count)) {
        XCTAssertEqual($0 as? ReallyMeCryptoError, .invalidInput)
      }
    }
  }

  func testProtoValueDecodersRejectOversizedInput() {
    let oversized = [UInt8](repeating: 0, count: 1_048_577)
    XCTAssertThrowsError(
      try ReallyMeCryptoProtoAdapters.signatureKeyPair(fromProtoBytes: oversized)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }

  func testProtoAlgorithmAdaptersRoundTripSupportedValues() throws {
    XCTAssertEqual(
      try ReallyMeCryptoProtoAdapters.fromProto(
        ReallyMeCryptoProto.ReallyMeProtoSignatureAlgorithm.ed25519
      ),
      ReallyMeSignatureAlgorithm.ed25519
    )
    XCTAssertEqual(
      ReallyMeCryptoProtoAdapters.toProto(
        ReallyMeSignatureAlgorithm.bip340SchnorrSecp256k1Sha256
      ),
      ReallyMeCryptoProto.ReallyMeProtoSignatureAlgorithm.bip340SchnorrSecp256K1Sha256
    )
    XCTAssertEqual(
      try ReallyMeCryptoProtoAdapters.fromProto(
        ReallyMeCryptoProto.ReallyMeProtoHashAlgorithm.sha2256
      ),
      ReallyMeHashAlgorithm.sha2_256
    )
    XCTAssertEqual(
      ReallyMeCryptoProtoAdapters.toProto(ReallyMeHashAlgorithm.sha3_512),
      ReallyMeCryptoProto.ReallyMeProtoHashAlgorithm.sha3512
    )
    XCTAssertEqual(
      try ReallyMeCryptoProtoAdapters.fromProto(
        ReallyMeCryptoProto.ReallyMeProtoMulticodecKeyAlgorithm.mlKem768Pub
      ),
      ReallyMeMulticodecKeyAlgorithm.mlKem768PublicKey
    )
  }

  func testProtoAlgorithmAdaptersRejectUnspecifiedAndPrivateCodecs() {
    XCTAssertThrowsError(
      try ReallyMeCryptoProtoAdapters.fromProto(
        ReallyMeCryptoProto.ReallyMeProtoHashAlgorithm.unspecified
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .unsupportedAlgorithm)
    }
    XCTAssertThrowsError(
      try ReallyMeCryptoProtoAdapters.fromProto(
        ReallyMeCryptoProto.ReallyMeProtoMulticodecKeyAlgorithm.ed25519Priv
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .unsupportedAlgorithm)
    }
    XCTAssertThrowsError(
      try ReallyMeCryptoProtoAdapters.fromProto(
        ReallyMeCryptoProto.ReallyMeProtoSignatureAlgorithm.UNRECOGNIZED(65_535)
      )
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .unsupportedAlgorithm)
    }
  }

  func testProtoErrorBytesRoundTripTypedCryptoErrors() throws {
    let encoded = try ReallyMeCryptoProtoAdapters.toProtoBytes(
      ReallyMeCryptoError.invalidSignature
    )
    let decoded = try ReallyMeCryptoProtoAdapters.fromProtoErrorBytes(encoded)
    let authenticationEncoded = try ReallyMeCryptoProtoAdapters.toProtoBytes(
      ReallyMeCryptoError.authenticationFailed
    )
    let authenticationDecoded = try ReallyMeCryptoProtoAdapters.fromProtoErrorBytes(
      authenticationEncoded
    )

    XCTAssertEqual(decoded, .invalidSignature)
    XCTAssertEqual(authenticationDecoded, .authenticationFailed)
    XCTAssertEqual(
      try ReallyMeCryptoProtoAdapters.fromProtoErrorBytes([0xff]),
      .invalidInput
    )
  }

  func testProtoWireErrorsPreserveBranchAndReason() throws {
    let wireError = try ReallyMeCryptoWireError.tryNew(
      branch: .primitive,
      reason: .primitiveInvalidPrivateKey
    )
    let encoded = try ReallyMeCryptoProtoAdapters.wireErrorToProtoBytes(wireError)
    let decoded = try ReallyMeCryptoProtoAdapters.wireError(
      fromProtoErrorBytes: encoded
    )

    XCTAssertEqual(decoded, wireError)
  }

  func testEverySwiftErrorCaseProjectsToItsDocumentedProtoReason() throws {
    let cases: [(ReallyMeCryptoError, ReallyMeProtoCryptoErrorReason, ReallyMeCryptoError)] = [
      (.unsupportedPlatform, .providerUnsupportedBackend, .unsupportedAlgorithm),
      (.dynamicLibraryNotFound, .backendInternal, .providerFailure),
      (.dynamicLibraryLoadFailed, .backendInternal, .providerFailure),
      (.symbolNotFound, .backendInternal, .providerFailure),
      (.invalidInput, .primitiveInvalidParameter, .invalidInput),
      (.invalidSignature, .primitiveInvalidSignature, .invalidSignature),
      (.authenticationFailed, .primitiveAuthenticationFailed, .authenticationFailed),
      (.providerFailure, .backendInternal, .providerFailure),
      (.unsupportedAlgorithm, .providerUnsupportedAlgorithm, .unsupportedAlgorithm),
    ]
    for (error, reason, projectedError) in cases {
      let bytes = try ReallyMeCryptoProtoAdapters.toProtoBytes(error)
      let wire = try ReallyMeCryptoProtoAdapters.wireError(fromProtoErrorBytes: bytes)
      XCTAssertEqual(wire.reason, reason)
      XCTAssertEqual(try ReallyMeCryptoProtoAdapters.fromProtoErrorBytes(bytes), projectedError)
    }
    XCTAssertThrowsError(
      try ReallyMeCryptoWireError.tryNew(branch: .provider, reason: .backendInternal)
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoWireErrorValidationError, .branchReasonMismatch)
    }
  }

  func testStandaloneErrorEnvelopeLimitsAndUnknownFields() throws {
    // Repeated scalar fields yield a small decoded message despite the wire size.
    let padding = Array(repeating: [UInt8(8), UInt8(100)], count: 509).flatMap { $0 }
    let exact: [UInt8] = [10, 253, 7] + padding + [8, 199, 1]
    XCTAssertEqual(exact.count, 1024)
    let accepted = try ReallyMeCryptoProtoAdapters.wireError(fromProtoErrorBytes: exact)
    XCTAssertEqual(accepted.reasonCode, 199)
    let rejected: [[UInt8]] = [
      [10, 254, 7] + padding + [8, 100, 8, 100],
      [10, 2, 8, 100, 32, 1],
      [10, 4, 8, 100, 16, 1],
    ]
    for bytes in rejected {
      let wire = try ReallyMeCryptoProtoAdapters.wireError(fromProtoErrorBytes: bytes)
      XCTAssertEqual(wire.reason, .primitiveMalformedProtobuf)
    }
  }

  func testProtoWireErrorsPreserveFutureBranchReasonCodes() throws {
    var error = ReallyMeCryptoProto.ReallyMeProtoCryptoError()
    var primitive = ReallyMeCryptoProto.ReallyMeProtoCryptoPrimitiveError()
    primitive.reason = .UNRECOGNIZED(199)
    error.primitive = primitive

    let wire = try ReallyMeCryptoProtoAdapters.wireError(
      fromProtoErrorBytes: error.serializedBytes()
    )
    XCTAssertEqual(wire.branch, .primitive)
    XCTAssertEqual(wire.reasonCode, 199)
    XCTAssertEqual(wire.reason, .UNRECOGNIZED(199))
    let roundTrip = try ReallyMeCryptoProtoAdapters.wireError(
      fromProtoErrorBytes: ReallyMeCryptoProtoAdapters.wireErrorToProtoBytes(wire)
    )
    XCTAssertEqual(roundTrip, wire)
  }

  func testGeneratedMessagesRedactRetainedBytes() {
    var first = ReallyMeCryptoProto.ReallyMeProtoCryptoSignatureDeriveKeyPairRequest()
    first.secretKey = Data([1, 2, 3])
    var second = ReallyMeCryptoProto.ReallyMeProtoCryptoSignatureDeriveKeyPairRequest()
    second.secretKey = Data([4, 5, 6])
    XCTAssertTrue(first.debugDescription.contains("<redacted>"))
    XCTAssertFalse(first.debugDescription.contains("AQID"))
    XCTAssertTrue(second.debugDescription.contains("<redacted>"))
    XCTAssertFalse(second.debugDescription.contains("BAUG"))
  }

  func testGeneratedOperationOwnersRedactNestedSecretMaterial() {
    var keyPair = ReallyMeCryptoProto.ReallyMeProtoCryptoKeyPair()
    keyPair.publicKey = Data([250])
    keyPair.secretKey = Data([251, 252, 253])

    var result = ReallyMeCryptoProto.ReallyMeProtoCryptoOperationResult()
    result.signatureGenerateKeyPair = keyPair
    var response = ReallyMeCryptoProto.ReallyMeProtoCryptoOperationResponse()
    response.result = result

    XCTAssertTrue(result.debugDescription.contains("<redacted>"))
    XCTAssertTrue(response.debugDescription.contains("<redacted>"))
    for encodedSecret in ["+g==", "+/z9", "\\372", "\\373\\374\\375"] {
      XCTAssertFalse(result.debugDescription.contains(encodedSecret))
      XCTAssertFalse(response.debugDescription.contains(encodedSecret))
    }

    var sign = ReallyMeCryptoProto.ReallyMeProtoCryptoSignatureSignRequest()
    sign.message = Data([250])
    sign.secretKey = Data([251, 252, 253])
    var request = ReallyMeCryptoProto.ReallyMeProtoCryptoOperationRequest()
    request.signatureSign = sign

    XCTAssertTrue(request.debugDescription.contains("<redacted>"))
    for encodedSecret in ["+g==", "+/z9", "\\372", "\\373\\374\\375"] {
      XCTAssertFalse(request.debugDescription.contains(encodedSecret))
    }
  }

  func testProtoWireErrorConstructorRejectsInvalidPairs() throws {
    XCTAssertThrowsError(
      try ReallyMeCryptoWireError.tryNew(
        branch: .primitive,
        reason: .unspecified
      )
    ) { error in
      XCTAssertEqual(
        error as? ReallyMeCryptoWireErrorValidationError,
        .unspecifiedReason
      )
    }
    XCTAssertThrowsError(
      try ReallyMeCryptoWireError.tryNew(
        branch: .provider,
        reason: .primitiveInvalidKey
      )
    ) { error in
      XCTAssertEqual(
        error as? ReallyMeCryptoWireErrorValidationError,
        .branchReasonMismatch
      )
    }
  }

  func testMalformedCryptoErrorEnvelopesBecomePrimitiveInvalidInputFailures() throws {
    let malformedBytes: [UInt8] = [0xff]
    let missingBranch = ReallyMeCryptoProto.ReallyMeProtoCryptoError()
    var unspecifiedReason = ReallyMeCryptoProto.ReallyMeProtoCryptoError()
    var unspecifiedPrimitive = ReallyMeCryptoProto.ReallyMeProtoCryptoPrimitiveError()
    unspecifiedPrimitive.reason = .unspecified
    unspecifiedReason.primitive = unspecifiedPrimitive
    var mismatchedBranch = ReallyMeCryptoProto.ReallyMeProtoCryptoError()
    var mismatchedProvider = ReallyMeCryptoProto.ReallyMeProtoCryptoProviderError()
    mismatchedProvider.reason = .primitiveInvalidKey
    mismatchedBranch.provider = mismatchedProvider

    for bytes in [
      malformedBytes,
      try missingBranch.serializedBytes(),
      try unspecifiedReason.serializedBytes(),
      try mismatchedBranch.serializedBytes(),
    ] {
      let wire = try ReallyMeCryptoProtoAdapters.wireError(fromProtoErrorBytes: bytes)
      XCTAssertEqual(wire.branch, .primitive)
      XCTAssertEqual(wire.reason, .primitiveMalformedProtobuf)
      XCTAssertEqual(
        try ReallyMeCryptoProtoAdapters.fromProtoErrorBytes(bytes),
        .invalidInput
      )
    }
  }

  func testProtoFacadeProjectionDoesNotCollapseInvalidInputToAuthentication() throws {
    let invalidReasons: [ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason] = [
      .primitiveInvalidParameter,
      .primitiveInvalidLength,
      .primitiveInvalidKey,
      .primitiveInvalidPublicKey,
      .primitiveInvalidPrivateKey,
      .primitiveInvalidNonce,
      .primitiveInvalidSalt,
      .primitiveInvalidPassword,
      .primitiveInvalidEncoding,
      .primitiveInvalidSharedSecret,
      .primitiveMalformedCiphertext,
      .primitiveInvalidTag,
    ]

    for reason in invalidReasons {
      let wireError = try ReallyMeCryptoWireError.tryNew(branch: .primitive, reason: reason)
      XCTAssertEqual(
        ReallyMeCryptoProtoAdapters.facadeError(fromWireError: wireError),
        .invalidInput
      )
    }

    XCTAssertEqual(
      ReallyMeCryptoProtoAdapters.facadeError(
        fromWireError: try ReallyMeCryptoWireError.tryNew(
          branch: .primitive,
          reason: .primitiveAuthenticationFailed
        )
      ),
      .authenticationFailed
    )

    for reason in [
      ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason.providerKeyExists,
      .providerKeyNotFound,
      .providerAccessDenied,
      .providerUserAuthenticationRequired,
      .providerUserCanceled,
      .providerHardwareRejectedKey,
    ] {
      let wireError = try ReallyMeCryptoWireError.tryNew(branch: .provider, reason: reason)
      XCTAssertEqual(
        ReallyMeCryptoProtoAdapters.facadeError(fromWireError: wireError),
        .providerFailure
      )
    }
    XCTAssertEqual(
      ReallyMeCryptoProtoAdapters.facadeError(
        fromWireError: try ReallyMeCryptoWireError.tryNew(
          branch: .provider,
          reason: .providerHardwareUnavailable
        )
      ),
      .unsupportedPlatform
    )
  }

  func testJwksByteBudgetIncludesCanonicalKeys() throws {
    try installReallyMeCodecProviderForTest()
    let publicKey = [UInt8](repeating: 0, count: 2592)
    let jwk = try ReallyMeJwk.toJwk(algorithm: .mlDsa87, publicKey: publicKey)
    let key = ReallyMeJwkKey(algorithm: .mlDsa87, publicKey: publicKey, jwk: jwk)
    let single = try ReallyMeCryptoProtoAdapters.toProtoJsonWebKeySetBytes([key])
    let count = 1_048_576 / single.count
    let keys = Array(repeating: key, count: count)
    let bytes = try ReallyMeCryptoProtoAdapters.toProtoJsonWebKeySetBytes(keys)
    XCTAssertEqual(try ReallyMeCryptoProtoAdapters.fromProtoJsonWebKeySetBytes(bytes).count, count)
    XCTAssertThrowsError(try ReallyMeCryptoProtoAdapters.toProtoJsonWebKeySetBytes(keys + [key])) {
      XCTAssertEqual($0 as? ReallyMeCryptoError, .invalidInput)
    }
  }

  func testProtoJsonWebKeyBytesRoundTripThroughCodecPackage() throws {
    try installReallyMeCodecProviderForTest()
    let publicKey = try Self.base64UrlBytes("bd_77DacquIWpfuZCAps4BN5nYvqANOYBNepDXNQLYI")
    let jwk = try ReallyMeJwk.toJwk(algorithm: .ed25519, publicKey: publicKey)
    let key = ReallyMeJwkKey(algorithm: .ed25519, publicKey: publicKey, jwk: jwk)

    var wire = try ReallyMeCryptoProtoAdapters.toProto(key)
    for length in [publicKey.count - 1, publicKey.count + 1, 65536] {
      wire.publicKey = Data(repeating: 0, count: length)
      XCTAssertThrowsError(try ReallyMeCryptoProtoAdapters.fromProto(wire)) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
    wire.publicKey = Data(publicKey)
    wire.canonicalJcs = Data([0])
    XCTAssertThrowsError(try ReallyMeCryptoProtoAdapters.fromProto(wire))
    wire.canonicalJcs = Data()
    XCTAssertEqual(try ReallyMeCryptoProtoAdapters.fromProto(wire).publicKey, publicKey)

    let other = try Self.base64UrlBytes("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
    let mismatch = ReallyMeJwkKey(algorithm: .ed25519, publicKey: other, jwk: jwk)
    XCTAssertThrowsError(try ReallyMeCryptoProtoAdapters.toProto(mismatch))
    XCTAssertThrowsError(
      try ReallyMeCryptoProtoAdapters.toProto(Array(repeating: key, count: 1025)))
    var oversized = ReallyMeCryptoProto.ReallyMeProtoJsonWebKeySet()
    oversized.keys = Array(repeating: try ReallyMeCryptoProtoAdapters.toProto(key), count: 1025)
    XCTAssertThrowsError(try ReallyMeCryptoProtoAdapters.fromProto(oversized))

    let decoded = try ReallyMeCryptoProtoAdapters.fromProtoJsonWebKeyBytes(
      try ReallyMeCryptoProtoAdapters.toProtoBytes(key)
    )
    XCTAssertEqual(decoded.algorithm, key.algorithm)
    XCTAssertEqual(decoded.publicKey, key.publicKey)
    XCTAssertEqual(try ReallyMeJwk.toJcs(decoded.jwk), try ReallyMeJwk.toJcs(key.jwk))

    let decodedSet = try ReallyMeCryptoProtoAdapters.fromProtoJsonWebKeySetBytes(
      try ReallyMeCryptoProtoAdapters.toProtoJsonWebKeySetBytes([key])
    )
    XCTAssertEqual(decodedSet.count, 1)
    XCTAssertEqual(decodedSet[0].publicKey, key.publicKey)
  }

  func testProtoMultiFieldCryptoEnvelopeBytesRoundTrip() throws {
    let publicKey: [UInt8] = [1, 2, 3, 4]
    let secretKey: [UInt8] = [5, 6, 7, 8]

    let signature = try ReallyMeCryptoProtoAdapters.signatureKeyPair(
      fromProtoBytes: ReallyMeCryptoProtoAdapters.signatureKeyPairToProtoBytes(
        algorithm: .ed25519,
        keyPair: ReallyMeSignatureKeyPair(publicKey: publicKey, secretKey: secretKey)
      )
    )
    XCTAssertEqual(signature.algorithm, .ed25519)
    XCTAssertEqual(signature.keyPair.publicKey, publicKey)
    XCTAssertEqual(signature.keyPair.secretKey, secretKey)

    let keyAgreement = try ReallyMeCryptoProtoAdapters.keyAgreementKeyPair(
      fromProtoBytes: ReallyMeCryptoProtoAdapters.keyAgreementKeyPairToProtoBytes(
        algorithm: .x25519,
        keyPair: ReallyMeKeyAgreementKeyPair(publicKey: publicKey, secretKey: secretKey)
      )
    )
    XCTAssertEqual(keyAgreement.algorithm, .x25519)
    XCTAssertEqual(keyAgreement.keyPair.publicKey, publicKey)
    XCTAssertEqual(keyAgreement.keyPair.secretKey, secretKey)

    let kem = try ReallyMeCryptoProtoAdapters.kemKeyPair(
      fromProtoBytes: ReallyMeCryptoProtoAdapters.kemKeyPairToProtoBytes(
        algorithm: .mlKem768,
        keyPair: ReallyMeKemKeyPair(publicKey: publicKey, secretKey: secretKey)
      )
    )
    XCTAssertEqual(kem.algorithm, .mlKem768)
    XCTAssertEqual(kem.keyPair.publicKey, publicKey)
    XCTAssertEqual(kem.keyPair.secretKey, secretKey)

    let encapsulation = try ReallyMeCryptoProtoAdapters.kemEncapsulation(
      fromProtoBytes: ReallyMeCryptoProtoAdapters.kemEncapsulationToProtoBytes(
        algorithm: .mlKem768,
        encapsulation: ReallyMeKemEncapsulation(
          sharedSecret: [9, 10],
          ciphertext: [11, 12]
        )
      )
    )
    XCTAssertEqual(encapsulation.algorithm, .mlKem768)
    XCTAssertEqual(encapsulation.encapsulation.sharedSecret, [9, 10])
    XCTAssertEqual(encapsulation.encapsulation.ciphertext, [11, 12])

    let sealedMessage = try ReallyMeCryptoProtoAdapters.hpkeSealedMessage(
      fromProtoBytes: ReallyMeCryptoProtoAdapters.hpkeSealedMessageToProtoBytes(
        suite: .dhkemX25519HkdfSha256HkdfSha256ChaCha20Poly1305,
        sealedMessage: ReallyMeHpkeSealedMessage(
          encapsulatedKey: [13, 14],
          ciphertext: [15, 16]
        )
      )
    )
    XCTAssertEqual(sealedMessage.suite, .dhkemX25519HkdfSha256HkdfSha256ChaCha20Poly1305)
    XCTAssertEqual(sealedMessage.sealedMessage.encapsulatedKey, [13, 14])
    XCTAssertEqual(sealedMessage.sealedMessage.ciphertext, [15, 16])
  }

  func testProtoVerificationAndProviderCapabilityEnvelopeBytesRoundTrip() throws {
    var algorithm = ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier()
    algorithm.signature = .ed25519

    let verification = try ReallyMeCryptoProtoAdapters.verificationResult(
      fromProtoBytes: ReallyMeCryptoProtoAdapters.verificationResultToProtoBytes(
        ReallyMeCryptoProtoAdapters.verificationResultToProto(
          algorithm: algorithm,
          valid: true
        )
      )
    )
    XCTAssertEqual(verification.status, .valid)

    let verificationError = try ReallyMeCryptoProtoAdapters.verificationResult(
      fromProtoBytes: ReallyMeCryptoProtoAdapters.verificationResultToProtoBytes(
        ReallyMeCryptoProtoAdapters.verificationErrorToProto(
          algorithm: algorithm,
          error: .invalidSignature
        )
      )
    )
    XCTAssertEqual(verificationError.status, .error)

    var valid = ReallyMeProtoCryptoProviderCapability()
    valid.algorithm = algorithm
    valid.family = .signature
    valid.providerNames = ["rust"]
    valid.status = .supported
    valid.usesRust = true
    var capabilities = ReallyMeProtoCryptoProviderCapabilitySet()
    capabilities.capabilities = [valid]
    let wire: [UInt8] = try capabilities.serializedBytes() + [0x78, 1]
    let decoded = try ReallyMeCryptoProtoAdapters.providerCapabilitySet(fromProtoBytes: wire)
    XCTAssertEqual(try ReallyMeCryptoProtoAdapters.providerCapabilitySetToProtoBytes(decoded), wire)
    let decodedCapabilities = decoded.capabilities
    XCTAssertEqual(decodedCapabilities.count, 1)
    XCTAssertEqual(
      decodedCapabilities[0].family,
      ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmFamily.signature
    )
    XCTAssertEqual(decodedCapabilities[0].providerNames, ["rust"])
    XCTAssertEqual(
      decodedCapabilities[0].status,
      ReallyMeCryptoProto.ReallyMeProtoCryptoProviderSupportStatus.supported
    )
    XCTAssertTrue(decodedCapabilities[0].usesRust)

    var invalidFamily = valid
    invalidFamily.family = .UNRECOGNIZED(999)
    var invalidStatus = valid
    invalidStatus.status = .UNRECOGNIZED(999)
    var emptyIdentifier = valid
    emptyIdentifier.algorithm = ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier()
    var mismatched = valid
    mismatched.family = .kem
    for invalid in [invalidFamily, mismatched, invalidStatus, emptyIdentifier] {
      var set = ReallyMeCryptoProto.ReallyMeProtoCryptoProviderCapabilitySet()
      set.capabilities = [valid, invalid]
      XCTAssertThrowsError(
        try ReallyMeCryptoProtoAdapters.providerCapabilitySet(fromProtoBytes: set.serializedBytes())
      )
      XCTAssertThrowsError(try ReallyMeCryptoProtoAdapters.providerCapabilitySetToProtoBytes(set))
    }
  }

  func testProtoVerificationDecoderRejectsAbsentAndContradictoryOutcomes() throws {
    var algorithm = ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier()
    algorithm.signature = .ed25519

    var absentAlgorithm = try ReallyMeCryptoProtoAdapters.verificationResultToProto(
      algorithm: algorithm, valid: true)
    absentAlgorithm.clearAlgorithm()

    var unspecified = try ReallyMeCryptoProtoAdapters.verificationResultToProto(
      algorithm: algorithm, valid: true)
    unspecified.status = .unspecified

    var contradictory = try ReallyMeCryptoProtoAdapters.verificationErrorToProto(
      algorithm: algorithm, error: .invalidSignature)
    contradictory.status = .valid

    var missingError = try ReallyMeCryptoProtoAdapters.verificationResultToProto(
      algorithm: algorithm, valid: true)
    missingError.status = .error

    var emptyError = missingError
    emptyError.error = ReallyMeCryptoProto.ReallyMeProtoCryptoError()

    var wrongBranch = missingError
    wrongBranch.error.primitive.reason = .providerUnavailable
    var validReport = missingError
    validReport.error.primitive.reason = .primitiveMalformedProtobuf
    let report = try ReallyMeCryptoProtoAdapters.verificationResult(
      fromProtoBytes: validReport.serializedBytes())
    XCTAssertEqual(report.error.primitive.reason, .primitiveMalformedProtobuf)

    var unknown = validReport
    unknown.algorithm.signature = .UNRECOGNIZED(999999)
    var zero = validReport
    zero.algorithm.signature = .unspecified
    var incomplete = validReport
    incomplete.algorithm.hpkeSuite = .init()
    let invalid = [
      absentAlgorithm, unspecified, contradictory, missingError, emptyError, wrongBranch,
      unknown, zero, incomplete,
    ]
    var malformed: [[UInt8]] = [[]]
    for value in invalid {
      XCTAssertThrowsError(try ReallyMeCryptoProtoAdapters.verificationResultToProtoBytes(value))
      malformed.append(try value.serializedBytes())
    }
    for wire in malformed {
      XCTAssertThrowsError(try ReallyMeCryptoProtoAdapters.verificationResult(fromProtoBytes: wire))
      {
        error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
  }
}
