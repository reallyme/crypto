// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import com.google.protobuf.ByteString
import me.really.crypto.proto.MAX_CRYPTO_PROTO_MESSAGE_BYTES
import me.really.crypto.proto.ReallyMeCryptoProtoAdapters
import me.really.crypto.proto.ReallyMeCryptoWireError
import me.really.crypto.proto.ReallyMeCryptoWireErrorBranch
import me.really.crypto.proto.ReallyMeCryptoWireErrorValidationError
import me.really.crypto.proto.ReallyMeCryptoWireErrorValidationResult
import me.really.crypto.v1.CryptoAlgorithmFamily
import me.really.crypto.v1.CryptoAlgorithmIdentifier
import me.really.crypto.v1.CryptoError
import me.really.crypto.v1.CryptoErrorReason
import me.really.crypto.v1.CryptoPrimitiveError
import me.really.crypto.v1.CryptoProviderCapability
import me.really.crypto.v1.CryptoProviderCapabilitySet
import me.really.crypto.v1.CryptoProviderError
import me.really.crypto.v1.CryptoProviderSupportStatus
import me.really.crypto.v1.CryptoSignatureDeriveKeyPairRequest
import me.really.crypto.v1.CryptoVerificationResult
import me.really.crypto.v1.CryptoVerificationStatus
import me.really.crypto.v1.HashAlgorithm
import me.really.crypto.v1.JsonWebKeySet
import me.really.crypto.v1.MulticodecKeyAlgorithm
import me.really.crypto.v1.SignatureAlgorithm
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.test.fail

class ProtoAdapterTest {
    @Test
    fun protoValueDecodersRejectOversizedInput() {
        val oversized = ByteArray(1_048_577)
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            ReallyMeCryptoProtoAdapters.signatureKeyPairFromProtoBytes(oversized)
        }
        assertTrue(
            ReallyMeCryptoProtoAdapters.fromProtoErrorBytes(oversized) is ReallyMeCryptoException.InvalidInput,
        )
    }

    @Test
    fun keyPairSizeIncludesEnvelopeAndBothFields() {
        val adapters = ReallyMeCryptoProtoAdapters
        val algorithm = ReallyMeSignatureAlgorithm.ED25519
        val publicKey = byteArrayOf(1)
        // Both payload lengths use the same varint width at this boundary.
        val probe = ByteArray(MAX_CRYPTO_PROTO_MESSAGE_BYTES / 2)
        val message = adapters.signatureKeyPairToProto(algorithm, ReallyMeSignatureKeyPair(publicKey, probe))
        val overhead = message.serializedSize - probe.size
        val exact = ByteArray(MAX_CRYPTO_PROTO_MESSAGE_BYTES - overhead)
        val encoded = adapters.signatureKeyPairToProtoBytes(algorithm, ReallyMeSignatureKeyPair(publicKey, exact))
        assertEquals(MAX_CRYPTO_PROTO_MESSAGE_BYTES, encoded.size)
        assertContentEquals(exact, adapters.signatureKeyPairFromProtoBytes(encoded).keyPair.secretKey)
        val oversized = ByteArray(exact.size + 1)
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            adapters.signatureKeyPairToProto(algorithm, ReallyMeSignatureKeyPair(publicKey, oversized))
        }
        val direct = message.toBuilder().setSecretKey(ByteString.copyFrom(oversized)).build()
        assertFailsWith<ReallyMeCryptoException.InvalidInput> { adapters.signatureKeyPairFromProto(direct) }
        assertFailsWith<ReallyMeCryptoException.InvalidInput> { adapters.kemKeyPairFromProto(message) }
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            adapters.signatureKeyPairFromProtoBytes(byteArrayOf(0))
        }
    }

    @Test
    fun supportedProtoAlgorithmsRoundTripToFacadeEnums() {
        assertEquals(
            ReallyMeSignatureAlgorithm.ED25519,
            ReallyMeCryptoProtoAdapters.fromProto(
                SignatureAlgorithm.SIGNATURE_ALGORITHM_ED25519,
            ),
        )
        assertEquals(
            SignatureAlgorithm.SIGNATURE_ALGORITHM_BIP340_SCHNORR_SECP256K1_SHA256,
            ReallyMeCryptoProtoAdapters.toProto(
                ReallyMeSignatureAlgorithm.BIP340_SCHNORR_SECP256K1_SHA256,
            ),
        )
        assertEquals(
            ReallyMeHashAlgorithm.SHA2_256,
            ReallyMeCryptoProtoAdapters.fromProto(HashAlgorithm.HASH_ALGORITHM_SHA2_256),
        )
        assertEquals(
            HashAlgorithm.HASH_ALGORITHM_SHA3_512,
            ReallyMeCryptoProtoAdapters.toProto(ReallyMeHashAlgorithm.SHA3_512),
        )
        assertEquals(
            ReallyMeMulticodecKeyAlgorithm.ML_KEM_768_PUBLIC_KEY,
            ReallyMeCryptoProtoAdapters.fromProto(
                MulticodecKeyAlgorithm.MULTICODEC_KEY_ALGORITHM_ML_KEM_768_PUB,
            ),
        )
    }

    @Test
    fun adaptersRejectUnspecifiedAndPrivateCodecs() {
        assertFailsWith<ReallyMeCryptoException.UnsupportedAlgorithm> {
            ReallyMeCryptoProtoAdapters.fromProto(HashAlgorithm.HASH_ALGORITHM_UNSPECIFIED)
        }
        assertFailsWith<ReallyMeCryptoException.UnsupportedAlgorithm> {
            ReallyMeCryptoProtoAdapters.fromProto(
                MulticodecKeyAlgorithm.MULTICODEC_KEY_ALGORITHM_ED25519_PRIV,
            )
        }
        assertFailsWith<ReallyMeCryptoException.UnsupportedAlgorithm> {
            ReallyMeCryptoProtoAdapters.fromProto(SignatureAlgorithm.UNRECOGNIZED)
        }
    }

    @Test
    fun protoErrorBytesRoundTripTypedCryptoErrors() {
        val decoded =
            ReallyMeCryptoProtoAdapters.fromProtoErrorBytes(
                ReallyMeCryptoProtoAdapters.toProtoBytes(
                    ReallyMeCryptoException.InvalidSignature(),
                ),
            )
        val authenticationFailure =
            ReallyMeCryptoProtoAdapters.fromProtoErrorBytes(
                ReallyMeCryptoProtoAdapters.toProtoBytes(
                    ReallyMeCryptoException.AuthenticationFailed(),
                ),
            )

        assertTrue(decoded is ReallyMeCryptoException.InvalidSignature)
        assertTrue(authenticationFailure is ReallyMeCryptoException.AuthenticationFailed)
        assertTrue(
            ReallyMeCryptoProtoAdapters.fromProtoErrorBytes(
                byteArrayOf(0xff.toByte()),
            ) is ReallyMeCryptoException.InvalidInput,
        )
    }

    @Test
    fun platformKeyErrorsPreserveExactProviderReasons() {
        val cases =
            listOf(
                ReallyMeCryptoException.UnsupportedPlatform() to
                    CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_UNSUPPORTED_BACKEND,
                ReallyMeCryptoException.PlatformKeyAlreadyExists() to
                    CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_KEY_EXISTS,
                ReallyMeCryptoException.PlatformKeyNotFound() to
                    CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_KEY_NOT_FOUND,
                ReallyMeCryptoException.PlatformAuthenticationRequired() to
                    CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_USER_AUTHENTICATION_REQUIRED,
                ReallyMeCryptoException.HardwareUnavailable() to
                    CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_HARDWARE_UNAVAILABLE,
                ReallyMeCryptoException.HardwareRejectedKey() to
                    CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_HARDWARE_REJECTED_KEY,
            )

        for ((facadeError, expectedReason) in cases) {
            val encoded = ReallyMeCryptoProtoAdapters.toProtoBytes(facadeError)
            val wireError = CryptoError.parseFrom(encoded)
            val decoded = ReallyMeCryptoProtoAdapters.fromProtoErrorBytes(encoded)

            assertEquals(expectedReason, wireError.provider.reason)
            assertEquals(facadeError::class, decoded::class)
        }
    }

    @Test
    fun protoWireErrorsPreserveBranchAndReason() {
        val wireError =
            ReallyMeCryptoWireError
                .tryNew(
                    ReallyMeCryptoWireErrorBranch.PRIMITIVE,
                    CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PRIVATE_KEY,
                ).let(::validatedWireError)
        val encoded = ReallyMeCryptoProtoAdapters.wireErrorToProtoBytes(wireError)
        val decoded = ReallyMeCryptoProtoAdapters.wireErrorFromProtoBytes(encoded)

        assertEquals(wireError, decoded)
    }

    @Test
    fun everyGeneratedErrorReasonRoundTripsOnItsDeclaredBranch() {
        for (reason in CryptoErrorReason.entries) {
            if (reason == CryptoErrorReason.UNRECOGNIZED ||
                reason == CryptoErrorReason.CRYPTO_ERROR_REASON_UNSPECIFIED
            ) {
                continue
            }

            val branch =
                when {
                    reason.name.startsWith("CRYPTO_ERROR_REASON_PRIMITIVE_") -> ReallyMeCryptoWireErrorBranch.PRIMITIVE
                    reason.name.startsWith("CRYPTO_ERROR_REASON_PROVIDER_") -> ReallyMeCryptoWireErrorBranch.PROVIDER
                    reason.name.startsWith("CRYPTO_ERROR_REASON_BACKEND_") -> ReallyMeCryptoWireErrorBranch.BACKEND
                    else -> fail("error reason is missing a schema branch")
                }
            val wire = ReallyMeCryptoWireError.tryNew(branch, reason).let(::validatedWireError)
            val bytes = ReallyMeCryptoProtoAdapters.wireErrorToProtoBytes(wire)
            assertEquals(wire, ReallyMeCryptoProtoAdapters.wireErrorFromProtoBytes(bytes))
        }
    }

    @Test
    fun standaloneErrorEnvelopeLimitsAndUnknownFields() {
        // Repeated scalar fields yield a small decoded message despite the wire size.
        val padding = ByteArray(509 * 2) { if (it % 2 == 0) 8 else 100 }
        val exact = byteArrayOf(10, 253.toByte(), 7) + padding + byteArrayOf(8, 199.toByte(), 1)
        assertEquals(1024, exact.size)
        assertEquals(199, ReallyMeCryptoProtoAdapters.wireErrorFromProtoBytes(exact).reasonCode)
        val rejected =
            listOf(
                byteArrayOf(10, 254.toByte(), 7) + padding + byteArrayOf(8, 100, 8, 100),
                byteArrayOf(10, 2, 8, 100, 32, 1),
                byteArrayOf(10, 4, 8, 100, 16, 1),
            )
        for (bytes in rejected) {
            val wire = ReallyMeCryptoProtoAdapters.wireErrorFromProtoBytes(bytes)
            assertEquals(CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_MALFORMED_PROTOBUF, wire.reason)
        }
    }

    @Test
    fun protoWireErrorsPreserveFutureBranchReasonCodes() {
        val encoded =
            CryptoError
                .newBuilder()
                .setPrimitive(CryptoPrimitiveError.newBuilder().setReasonValue(199))
                .build()
                .toByteArray()
        val wire = ReallyMeCryptoProtoAdapters.wireErrorFromProtoBytes(encoded)

        assertEquals(ReallyMeCryptoWireErrorBranch.PRIMITIVE, wire.branch)
        assertEquals(199, wire.reasonCode)
        assertEquals(null, wire.knownReason)
        assertEquals(
            wire,
            ReallyMeCryptoProtoAdapters.wireErrorFromProtoBytes(
                ReallyMeCryptoProtoAdapters.wireErrorToProtoBytes(wire),
            ),
        )
    }

    @Test
    fun generatedMessagesRedactRetainedBytes() {
        val first =
            CryptoSignatureDeriveKeyPairRequest
                .newBuilder()
                .setSecretKey(
                    com.google.protobuf.ByteString
                        .copyFrom(byteArrayOf(1, 2, 3)),
                ).build()
        val second =
            CryptoSignatureDeriveKeyPairRequest
                .newBuilder()
                .setSecretKey(
                    com.google.protobuf.ByteString
                        .copyFrom(byteArrayOf(4, 5, 6)),
                ).build()
        assertTrue(first.toString().contains("<redacted>"))
        assertTrue(second.toString().contains("<redacted>"))
    }

    @Test
    fun protoWireErrorConstructorRejectsInvalidPairs() {
        val branch = ReallyMeCryptoWireErrorBranch.PROVIDER
        val invalid =
            listOf(
                CryptoErrorReason.CRYPTO_ERROR_REASON_UNSPECIFIED to
                    ReallyMeCryptoWireErrorValidationError.UNSPECIFIED_REASON,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_KEY to
                    ReallyMeCryptoWireErrorValidationError.BRANCH_REASON_MISMATCH,
            )
        for ((reason, error) in invalid) {
            val failure = ReallyMeCryptoWireErrorValidationResult.Failure(error)
            assertEquals(failure, ReallyMeCryptoWireError.tryNew(branch, reason))
            assertEquals(failure, ReallyMeCryptoWireError.tryFromReasonCode(branch, reason.number))
        }
        val outside =
            ReallyMeCryptoWireErrorValidationResult.Failure(
                ReallyMeCryptoWireErrorValidationError.REASON_CODE_OUT_OF_RANGE,
            )
        assertEquals(outside, ReallyMeCryptoWireError.tryNew(branch, CryptoErrorReason.UNRECOGNIZED))
        assertEquals(outside, ReallyMeCryptoWireError.tryFromReasonCode(branch, Int.MAX_VALUE))
    }

    @Test
    fun malformedCryptoErrorEnvelopesBecomePrimitiveInvalidInputFailures() {
        val malformedBytes = byteArrayOf(0xff.toByte())
        val missingBranch = CryptoError.newBuilder().build().toByteArray()
        val unspecifiedReason =
            CryptoError
                .newBuilder()
                .setPrimitive(
                    CryptoPrimitiveError
                        .newBuilder()
                        .setReason(CryptoErrorReason.CRYPTO_ERROR_REASON_UNSPECIFIED),
                ).build()
                .toByteArray()
        val mismatchedBranch =
            CryptoError
                .newBuilder()
                .setProvider(
                    CryptoProviderError
                        .newBuilder()
                        .setReason(CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_KEY),
                ).build()
                .toByteArray()

        for (bytes in listOf(malformedBytes, missingBranch, unspecifiedReason, mismatchedBranch)) {
            val wire = ReallyMeCryptoProtoAdapters.wireErrorFromProtoBytes(bytes)
            assertEquals(ReallyMeCryptoWireErrorBranch.PRIMITIVE, wire.branch)
            assertEquals(CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_MALFORMED_PROTOBUF, wire.reason)
            assertTrue(
                ReallyMeCryptoProtoAdapters.fromProtoErrorBytes(bytes) is
                    ReallyMeCryptoException.InvalidInput,
            )
        }
    }

    @Test
    fun protoFacadeProjectionDoesNotCollapseInvalidInputToAuthentication() {
        val invalidReasons =
            listOf(
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PARAMETER,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_LENGTH,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_KEY,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PUBLIC_KEY,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PRIVATE_KEY,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_NONCE,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_SALT,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PASSWORD,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_ENCODING,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_SHARED_SECRET,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_MALFORMED_CIPHERTEXT,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_TAG,
            )

        for (reason in invalidReasons) {
            assertTrue(
                ReallyMeCryptoProtoAdapters.facadeErrorFromWireError(
                    ReallyMeCryptoWireError
                        .tryNew(
                            ReallyMeCryptoWireErrorBranch.PRIMITIVE,
                            reason,
                        ).let(::validatedWireError),
                ) is ReallyMeCryptoException.InvalidInput,
            )
        }
        assertTrue(
            ReallyMeCryptoProtoAdapters.facadeErrorFromWireError(
                ReallyMeCryptoWireError
                    .tryNew(
                        ReallyMeCryptoWireErrorBranch.PRIMITIVE,
                        CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_AUTHENTICATION_FAILED,
                    ).let(::validatedWireError),
            ) is ReallyMeCryptoException.AuthenticationFailed,
        )
        for (
        reason in listOf(
            CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_ACCESS_DENIED,
            CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_USER_CANCELED,
        )
        ) {
            assertTrue(
                ReallyMeCryptoProtoAdapters.facadeErrorFromWireError(
                    ReallyMeCryptoWireError
                        .tryNew(
                            ReallyMeCryptoWireErrorBranch.PROVIDER,
                            reason,
                        ).let(::validatedWireError),
                ) is ReallyMeCryptoException.ProviderFailure,
            )
        }
    }

    private fun validatedWireError(result: ReallyMeCryptoWireErrorValidationResult): ReallyMeCryptoWireError =
        when (result) {
            is ReallyMeCryptoWireErrorValidationResult.Success -> result.value
            is ReallyMeCryptoWireErrorValidationResult.Failure -> {
                fail("expected a valid wire error")
            }
        }

    @Test
    fun protoJsonWebKeyBytesRoundTripThroughCodecPackage() {
        val publicKey = ReallyMeEd25519.derivePublicKey(ByteArray(32) { index -> index.toByte() })
        val jwk = ReallyMeJwk.toJwk(ReallyMeJwkAlgorithm.ED25519, publicKey)
        val key = ReallyMeJwkKey(ReallyMeJwkAlgorithm.ED25519, publicKey, jwk)

        val other = ReallyMeEd25519.derivePublicKey(ByteArray(32) { 7 })
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            ReallyMeCryptoProtoAdapters.toProto(ReallyMeJwkKey(key.algorithm, other, jwk))
        }
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            ReallyMeCryptoProtoAdapters.toProtoJsonWebKeySet(List(1025) { key })
        }
        val proto = ReallyMeCryptoProtoAdapters.toProto(key)
        val oversized = JsonWebKeySet.newBuilder().addAllKeys(List(1025) { proto }).build()
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            ReallyMeCryptoProtoAdapters.fromProto(oversized)
        }

        val decoded =
            ReallyMeCryptoProtoAdapters.fromProtoJsonWebKeyBytes(
                ReallyMeCryptoProtoAdapters.toProtoBytes(key),
            )
        assertEquals(key.algorithm, decoded.algorithm)
        assertContentEquals(key.publicKey, decoded.publicKey)
        assertEquals(ReallyMeJwk.toJcs(key.jwk), ReallyMeJwk.toJcs(decoded.jwk))

        val decodedSet =
            ReallyMeCryptoProtoAdapters.fromProtoJsonWebKeySetBytes(
                ReallyMeCryptoProtoAdapters.toProtoJsonWebKeySetBytes(listOf(key)),
            )
        assertEquals(1, decodedSet.size)
        assertContentEquals(key.publicKey, decodedSet[0].publicKey)
    }

    @Test
    fun jwksWireBudgetIncludesNestedKeyAndCanonicalBytes() {
        val algorithm = ReallyMeJwkAlgorithm.ML_DSA_87
        val bytes = ByteArray(algorithm.spec.publicKeyLength)
        val key = ReallyMeJwkKey(algorithm, bytes, ReallyMeJwk.toJwk(algorithm, bytes))
        val single = ReallyMeCryptoProtoAdapters.toProtoJsonWebKeySetBytes(listOf(key))
        val count = MAX_CRYPTO_PROTO_MESSAGE_BYTES / single.size
        assertTrue(count in 1 until JwkLimits.MAX_KEYS)
        val encoded = ReallyMeCryptoProtoAdapters.toProtoJsonWebKeySetBytes(List(count) { key })
        assertEquals(count, ReallyMeCryptoProtoAdapters.fromProtoJsonWebKeySetBytes(encoded).size)
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            ReallyMeCryptoProtoAdapters.toProtoJsonWebKeySetBytes(List(count + 1) { key })
        }
    }

    @Test
    fun multiFieldCryptoEnvelopeBytesRoundTrip() {
        val publicKey = byteArrayOf(1, 2, 3, 4)
        val secretKey = byteArrayOf(5, 6, 7, 8)

        val signature =
            ReallyMeCryptoProtoAdapters.signatureKeyPairFromProtoBytes(
                ReallyMeCryptoProtoAdapters.signatureKeyPairToProtoBytes(
                    ReallyMeSignatureAlgorithm.ED25519,
                    ReallyMeSignatureKeyPair(publicKey, secretKey),
                ),
            )
        assertEquals(ReallyMeSignatureAlgorithm.ED25519, signature.algorithm)
        assertContentEquals(publicKey, signature.keyPair.publicKey)
        assertContentEquals(secretKey, signature.keyPair.secretKey)

        val keyAgreement =
            ReallyMeCryptoProtoAdapters.keyAgreementKeyPairFromProtoBytes(
                ReallyMeCryptoProtoAdapters.keyAgreementKeyPairToProtoBytes(
                    ReallyMeKeyAgreementAlgorithm.X25519,
                    ReallyMeKeyAgreementKeyPair(publicKey, secretKey),
                ),
            )
        assertEquals(ReallyMeKeyAgreementAlgorithm.X25519, keyAgreement.algorithm)
        assertContentEquals(publicKey, keyAgreement.keyPair.publicKey)
        assertContentEquals(secretKey, keyAgreement.keyPair.secretKey)

        val kem =
            ReallyMeCryptoProtoAdapters.kemKeyPairFromProtoBytes(
                ReallyMeCryptoProtoAdapters.kemKeyPairToProtoBytes(
                    ReallyMeKemAlgorithm.ML_KEM_768,
                    ReallyMeKemKeyPair(publicKey, secretKey),
                ),
            )
        assertEquals(ReallyMeKemAlgorithm.ML_KEM_768, kem.algorithm)
        assertContentEquals(publicKey, kem.keyPair.publicKey)
        assertContentEquals(secretKey, kem.keyPair.secretKey)

        val encapsulation =
            ReallyMeCryptoProtoAdapters.kemEncapsulationFromProtoBytes(
                ReallyMeCryptoProtoAdapters.kemEncapsulationToProtoBytes(
                    ReallyMeKemAlgorithm.ML_KEM_768,
                    ReallyMeKemEncapsulation(
                        sharedSecret = byteArrayOf(9, 10),
                        ciphertext = byteArrayOf(11, 12),
                    ),
                ),
            )
        assertEquals(ReallyMeKemAlgorithm.ML_KEM_768, encapsulation.algorithm)
        assertContentEquals(byteArrayOf(9, 10), encapsulation.encapsulation.sharedSecret)
        assertContentEquals(byteArrayOf(11, 12), encapsulation.encapsulation.ciphertext)

        val sealedMessage =
            ReallyMeCryptoProtoAdapters.hpkeSealedMessageFromProtoBytes(
                ReallyMeCryptoProtoAdapters.hpkeSealedMessageToProtoBytes(
                    ReallyMeHpkeSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305,
                    ReallyMeHpkeSealedMessage(
                        encapsulatedKey = byteArrayOf(13, 14),
                        ciphertext = byteArrayOf(15, 16),
                    ),
                ),
            )
        assertEquals(
            ReallyMeHpkeSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305,
            sealedMessage.suite,
        )
        assertContentEquals(byteArrayOf(13, 14), sealedMessage.sealedMessage.encapsulatedKey)
        assertContentEquals(byteArrayOf(15, 16), sealedMessage.sealedMessage.ciphertext)
    }

    @Test
    fun verificationAndProviderCapabilityEnvelopeBytesRoundTrip() {
        val algorithm =
            CryptoAlgorithmIdentifier
                .newBuilder()
                .setSignature(SignatureAlgorithm.SIGNATURE_ALGORITHM_ED25519)
                .build()

        val verification =
            ReallyMeCryptoProtoAdapters.verificationResultFromProtoBytes(
                ReallyMeCryptoProtoAdapters.verificationResultToProtoBytes(
                    ReallyMeCryptoProtoAdapters.verificationResultToProto(algorithm, true),
                ),
            )
        assertEquals(
            CryptoVerificationStatus.CRYPTO_VERIFICATION_STATUS_VALID,
            verification.status,
        )

        val verificationError =
            ReallyMeCryptoProtoAdapters.verificationResultFromProtoBytes(
                ReallyMeCryptoProtoAdapters.verificationResultToProtoBytes(
                    ReallyMeCryptoProtoAdapters.verificationErrorToProto(
                        algorithm,
                        ReallyMeCryptoException.InvalidSignature(),
                    ),
                ),
            )
        assertEquals(
            CryptoVerificationStatus.CRYPTO_VERIFICATION_STATUS_ERROR,
            verificationError.status,
        )

        val validCapability =
            CryptoProviderCapability
                .newBuilder()
                .setAlgorithm(algorithm)
                .setFamily(CryptoAlgorithmFamily.CRYPTO_ALGORITHM_FAMILY_SIGNATURE)
                .addProviderNames("rust")
                .setStatus(CryptoProviderSupportStatus.CRYPTO_PROVIDER_SUPPORT_STATUS_SUPPORTED)
                .setUsesRust(true)
                .build()
        val set = CryptoProviderCapabilitySet.newBuilder().addCapabilities(validCapability).build()
        // Preserve an unknown field on the outer message across a checked round trip.
        val wire = set.toByteArray() + byteArrayOf(0x78, 1)
        val decoded = ReallyMeCryptoProtoAdapters.providerCapabilitySetFromProtoBytes(wire)
        assertContentEquals(wire, ReallyMeCryptoProtoAdapters.providerCapabilitySetToProtoBytes(decoded))
        val decodedCapabilities = decoded.capabilitiesList
        assertEquals(1, decodedCapabilities.size)
        assertEquals(
            CryptoAlgorithmFamily.CRYPTO_ALGORITHM_FAMILY_SIGNATURE,
            decodedCapabilities[0].family,
        )
        assertEquals(listOf("rust"), decodedCapabilities[0].providerNamesList)
        assertEquals(
            CryptoProviderSupportStatus.CRYPTO_PROVIDER_SUPPORT_STATUS_SUPPORTED,
            decodedCapabilities[0].status,
        )
        assertTrue(decodedCapabilities[0].usesRust)

        for (invalid in listOf(
            validCapability.toBuilder().setFamilyValue(999).build(),
            validCapability.toBuilder().setFamily(CryptoAlgorithmFamily.CRYPTO_ALGORITHM_FAMILY_KEM).build(),
            validCapability.toBuilder().setStatusValue(999).build(),
            validCapability.toBuilder().setAlgorithm(CryptoAlgorithmIdentifier.getDefaultInstance()).build(),
        )) {
            val mixed = set.toBuilder().addCapabilities(invalid).build()
            assertFailsWith<ReallyMeCryptoException.InvalidInput> {
                ReallyMeCryptoProtoAdapters.providerCapabilitySetFromProtoBytes(mixed.toByteArray())
            }
            assertFailsWith<ReallyMeCryptoException.InvalidInput> {
                ReallyMeCryptoProtoAdapters.providerCapabilitySetToProtoBytes(mixed)
            }
        }
    }

    @Test
    fun verificationDecoderRejectsAbsentAndContradictoryOutcomes() {
        val algorithm =
            CryptoAlgorithmIdentifier
                .newBuilder()
                .setSignature(SignatureAlgorithm.SIGNATURE_ALGORITHM_ED25519)
                .build()
        val valid = ReallyMeCryptoProtoAdapters.verificationResultToProto(algorithm, true)
        for (bad in listOf(
            algorithm.toBuilder().setSignatureValue(0).build(),
            algorithm.toBuilder().setSignatureValue(999999).build(),
            algorithm
                .toBuilder()
                .setHpkeSuite(
                    me.really.crypto.v1.HpkeSuiteIdentifier
                        .getDefaultInstance(),
                ).build(),
        )) {
            val forged = valid.toBuilder().setAlgorithm(bad).build()
            assertFailsWith<ReallyMeCryptoException.InvalidInput> {
                ReallyMeCryptoProtoAdapters.verificationResultToProto(bad, true)
            }
            assertFailsWith<ReallyMeCryptoException.InvalidInput> {
                ReallyMeCryptoProtoAdapters.verificationResultToProtoBytes(forged)
            }
            assertFailsWith<ReallyMeCryptoException.InvalidInput> {
                ReallyMeCryptoProtoAdapters.verificationResultFromProtoBytes(forged.toByteArray())
            }
        }
        val error =
            ReallyMeCryptoProtoAdapters.verificationErrorToProto(
                algorithm,
                ReallyMeCryptoException.InvalidSignature(),
            )

        fun report(reason: CryptoErrorReason): ByteArray =
            error
                .toBuilder()
                .setError(CryptoError.newBuilder().setPrimitive(CryptoPrimitiveError.newBuilder().setReason(reason)))
                .build()
                .toByteArray()

        val reported = CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_MALFORMED_PROTOBUF
        val decoded = ReallyMeCryptoProtoAdapters.verificationResultFromProtoBytes(report(reported))
        assertEquals(reported, decoded.error.primitive.reason)
        val malformed =
            listOf(
                report(CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_UNAVAILABLE),
                byteArrayOf(),
                valid
                    .toBuilder()
                    .clearAlgorithm()
                    .build()
                    .toByteArray(),
                valid
                    .toBuilder()
                    .setStatus(CryptoVerificationStatus.CRYPTO_VERIFICATION_STATUS_UNSPECIFIED)
                    .build()
                    .toByteArray(),
                error
                    .toBuilder()
                    .setStatus(CryptoVerificationStatus.CRYPTO_VERIFICATION_STATUS_VALID)
                    .build()
                    .toByteArray(),
                valid
                    .toBuilder()
                    .setStatus(CryptoVerificationStatus.CRYPTO_VERIFICATION_STATUS_ERROR)
                    .build()
                    .toByteArray(),
                CryptoVerificationResult
                    .newBuilder()
                    .setAlgorithm(algorithm)
                    .setStatus(CryptoVerificationStatus.CRYPTO_VERIFICATION_STATUS_ERROR)
                    .setError(CryptoError.getDefaultInstance())
                    .build()
                    .toByteArray(),
            )
        malformed.forEach { wire ->
            assertFailsWith<ReallyMeCryptoException.InvalidInput> {
                ReallyMeCryptoProtoAdapters.verificationResultFromProtoBytes(wire)
            }
        }
    }
}
