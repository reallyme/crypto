// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

class ReallyMeCryptoJwaConcatKdfTest : ReallyMeCryptoTestSupport() {
    @Test
    fun genericFacadeJwaConcatKdfMatchesSharedVector() {
        val sharedSecret = vectorField("concat_kdf.json", "shared_secret")
        val algorithmId = vectorField("concat_kdf.json", "algorithm_id")
        val partyUInfo = vectorField("concat_kdf.json", "party_u_info")
        val partyVInfo = vectorField("concat_kdf.json", "party_v_info")
        val outputLength = vectorNumber("concat_kdf.json", "output_len")
        val derivedKey = vectorField("concat_kdf.json", "derived_key")

        assertContentEquals(
            derivedKey,
            ReallyMeJwaConcatKdf.deriveSha256(
                sharedSecret,
                algorithmId,
                partyUInfo,
                partyVInfo,
                outputLength,
            ),
        )
        assertContentEquals(
            derivedKey,
            ReallyMeCrypto.deriveJwaConcatKdfSha256(
                ReallyMeKdfAlgorithm.JWA_CONCAT_KDF_SHA256,
                sharedSecret,
                algorithmId,
                partyUInfo,
                partyVInfo,
                outputLength,
            ),
        )
    }

    @Test
    fun genericFacadeJwaConcatKdfRejectsInvalidInputsAndUnsupportedKdf() {
        val sharedSecret = vectorField("concat_kdf.json", "shared_secret")
        val algorithmId = vectorField("concat_kdf.json", "algorithm_id")
        val partyUInfo = vectorField("concat_kdf.json", "party_u_info")
        val partyVInfo = vectorField("concat_kdf.json", "party_v_info")
        val outputLength = vectorNumber("concat_kdf.json", "output_len")

        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            ReallyMeCrypto.deriveJwaConcatKdfSha256(
                ReallyMeKdfAlgorithm.JWA_CONCAT_KDF_SHA256,
                ByteArray(0),
                algorithmId,
                partyUInfo,
                partyVInfo,
                outputLength,
            )
        }
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            ReallyMeCrypto.deriveJwaConcatKdfSha256(
                ReallyMeKdfAlgorithm.JWA_CONCAT_KDF_SHA256,
                sharedSecret,
                ByteArray(0),
                partyUInfo,
                partyVInfo,
                outputLength,
            )
        }
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            ReallyMeCrypto.deriveJwaConcatKdfSha256(
                ReallyMeKdfAlgorithm.JWA_CONCAT_KDF_SHA256,
                sharedSecret,
                algorithmId,
                partyUInfo,
                partyVInfo,
                0,
            )
        }
        assertFailsWith<ReallyMeCryptoException.UnsupportedAlgorithm> {
            ReallyMeCrypto.deriveJwaConcatKdfSha256(
                ReallyMeKdfAlgorithm.HKDF_SHA256,
                sharedSecret,
                algorithmId,
                partyUInfo,
                partyVInfo,
                outputLength,
            )
        }
    }

    @Test
    fun providerRejectsInvalidLengthsBeforeAllocating() {
        val one = byteArrayOf(1)
        val empty = ByteArray(0)
        for (length in listOf(-1, 0, ReallyMeJwaConcatKdf.MAX_OUTPUT_LENGTH + 1)) {
            assertFailsWith<ReallyMeCryptoException.InvalidInput> {
                JwaConcatProvider.deriveSha256(one, one, empty, empty, length)
            }
        }
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            JwaConcatProvider.deriveSha256(one, one, empty, ByteArray(ReallyMeJwaConcatKdf.MAX_INFO_LENGTH + 1), 32)
        }
    }
}
