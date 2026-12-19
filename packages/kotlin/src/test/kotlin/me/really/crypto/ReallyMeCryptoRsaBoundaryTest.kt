// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import java.security.KeyPairGenerator
import kotlin.test.Test
import kotlin.test.assertFailsWith

class ReallyMeCryptoRsaBoundaryTest {
    @Test
    fun rsaVerifyRejectsMalformedLengthsModulusOverflowAndNonRsaAlgorithms() {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048)
        val spki = generator.generateKeyPair().public.encoded
        val message = "rsa-boundary-check".encodeToByteArray()

        // Shortened, oversized, and >= modulus signatures must fail with InvalidSignature (never ProviderFailure).
        for (signature in listOf(ByteArray(255) { 0x01 }, ByteArray(257) { 0x01 }, ByteArray(256) { 0xff.toByte() })) {
            assertFailsWith<ReallyMeCryptoException.InvalidSignature> {
                ReallyMeCrypto.verify(
                    ReallyMeSignatureAlgorithm.RSA_PKCS1V15_SHA256,
                    signature,
                    message,
                    spki,
                    ReallyMeRsaPublicKeyDerEncoding.SPKI,
                )
            }
            assertFailsWith<ReallyMeCryptoException.InvalidSignature> {
                ReallyMeCrypto.verify(
                    ReallyMeSignatureAlgorithm.RSA_PSS_SHA256_MGF1_SHA256,
                    signature,
                    message,
                    spki,
                    ReallyMeRsaPublicKeyDerEncoding.SPKI,
                )
            }
        }

        // Non-RSA algorithm must fail with UnsupportedAlgorithm before key/signature validation.
        assertFailsWith<ReallyMeCryptoException.UnsupportedAlgorithm> {
            ReallyMeCrypto.verify(
                ReallyMeSignatureAlgorithm.ED25519,
                ByteArray(0),
                message,
                ByteArray(0),
                ReallyMeRsaPublicKeyDerEncoding.SPKI,
            )
        }
    }

    @Test
    fun multikeyRejectsInvalidEcPointsNonReducedMlKemAndLowOrderX25519() {
        // Non-compressed prefix and off-curve compressed SEC1 points must fail for all EC curves.
        val ecCases =
            listOf(
                ReallyMeMulticodecKeyAlgorithm.P256_PUBLIC_KEY to 33,
                ReallyMeMulticodecKeyAlgorithm.P384_PUBLIC_KEY to 49,
                ReallyMeMulticodecKeyAlgorithm.P521_PUBLIC_KEY to 67,
                ReallyMeMulticodecKeyAlgorithm.SECP256K1_PUBLIC_KEY to 33,
            )
        for ((algorithm, width) in ecCases) {
            val badPrefix = ByteArray(width).apply { this[0] = 0x04 }
            assertFailsWith<ReallyMeCryptoException.InvalidInput>(algorithm.codecName) {
                ReallyMeMultikey.encode(algorithm, badPrefix)
            }
            val allFf = ByteArray(width) { 0xff.toByte() }.apply { this[0] = 0x02 }
            assertFailsWith<ReallyMeCryptoException.InvalidInput>(algorithm.codecName) {
                ReallyMeMultikey.encode(algorithm, allFf)
            }
        }

        // FIPS 203 ML-KEM encapsulation keys with 12-bit coefficients >= 3329 must fail.
        for ((algorithm, width) in listOf(
            ReallyMeMulticodecKeyAlgorithm.ML_KEM_512_PUBLIC_KEY to 800,
            ReallyMeMulticodecKeyAlgorithm.ML_KEM_768_PUBLIC_KEY to 1184,
            ReallyMeMulticodecKeyAlgorithm.ML_KEM_1024_PUBLIC_KEY to 1568,
        )) {
            assertFailsWith<ReallyMeCryptoException.InvalidInput>(algorithm.codecName) {
                ReallyMeMultikey.encode(algorithm, ByteArray(width) { 0xff.toByte() })
            }
        }

        // Low-order Curve25519 u-coordinates (0 and 1) must fail for X25519 Multikey.
        for (lowOrder in listOf(ByteArray(32), ByteArray(32).apply { this[0] = 1 })) {
            assertFailsWith<ReallyMeCryptoException.InvalidInput> {
                ReallyMeMultikey.encode(ReallyMeMulticodecKeyAlgorithm.X25519_PUBLIC_KEY, lowOrder)
            }
        }
    }
}
