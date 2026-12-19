// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters

internal object ReallyMeHkdf {
    internal fun deriveHkdf(
        algorithm: ReallyMeKdfAlgorithm,
        inputKeyMaterial: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        outputLength: Int,
    ): ByteArray {
        val digest =
            when (algorithm) {
                ReallyMeKdfAlgorithm.HKDF_SHA256 -> SHA256Digest()
                ReallyMeKdfAlgorithm.HKDF_SHA384 -> SHA384Digest()
                ReallyMeKdfAlgorithm.HKDF_SHA512 -> SHA512Digest()
                ReallyMeKdfAlgorithm.ARGON2ID,
                ReallyMeKdfAlgorithm.KMAC256,
                ReallyMeKdfAlgorithm.PBKDF2_HMAC_SHA256,
                ReallyMeKdfAlgorithm.PBKDF2_HMAC_SHA512,
                ReallyMeKdfAlgorithm.JWA_CONCAT_KDF_SHA256,
                -> throw ReallyMeCryptoException.UnsupportedAlgorithm()
            }
        val maxInput = PrimitiveWidths.HKDF_MAX_INPUT_LENGTH
        if (inputKeyMaterial.size !in PrimitiveWidths.HKDF_MIN_INPUT_KEY_MATERIAL_LENGTH..maxInput ||
            salt.size > maxInput ||
            info.size > maxInput ||
            outputLength !in PrimitiveWidths.HKDF_MIN_OUTPUT_LENGTH..PrimitiveWidths.HKDF_MAX_OUTPUT_LENGTH
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val output = ByteArray(outputLength)
        var complete = false
        try {
            val generator = HKDFBytesGenerator(digest)
            generator.init(HKDFParameters(inputKeyMaterial, salt, info))
            complete = generator.generateBytes(output, 0, output.size) == output.size
        } catch (_: org.bouncycastle.crypto.RuntimeCryptoException) {
            throw ReallyMeCryptoException.ProviderFailure()
        } catch (_: IllegalArgumentException) {
            throw ReallyMeCryptoException.ProviderFailure()
        } finally {
            // A failed or short provider write still leaves key material in the buffer.
            if (!complete) output.fill(0)
        }
        if (!complete) throw ReallyMeCryptoException.ProviderFailure()
        return output
    }
}
