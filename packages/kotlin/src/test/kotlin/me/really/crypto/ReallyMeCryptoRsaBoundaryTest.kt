// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import org.junit.Test
import java.security.KeyPairGenerator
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
}
