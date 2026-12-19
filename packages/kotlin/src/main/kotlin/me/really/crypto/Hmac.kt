// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal object ReallyMeHmac {
    internal fun authenticate(algorithm: ReallyMeMacAlgorithm, key: ByteArray, message: ByteArray): ByteArray {
        if (key.isEmpty() || key.size > PrimitiveWidths.HMAC_MAX_KEY_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val name =
            when (algorithm) {
                ReallyMeMacAlgorithm.HMAC_SHA256 -> "HmacSHA256"
                ReallyMeMacAlgorithm.HMAC_SHA384 -> "HmacSHA384"
                ReallyMeMacAlgorithm.HMAC_SHA512 -> "HmacSHA512"
            }
        return try {
            val mac = Mac.getInstance(name)
            mac.init(SecretKeySpec(key, name))
            mac.doFinal(message)
        } catch (_: GeneralSecurityException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    internal fun verifyMac(algorithm: ReallyMeMacAlgorithm, tag: ByteArray, key: ByteArray, message: ByteArray) {
        val length =
            when (algorithm) {
                ReallyMeMacAlgorithm.HMAC_SHA256 -> PrimitiveWidths.HMAC_SHA256_TAG_LENGTH
                ReallyMeMacAlgorithm.HMAC_SHA384 -> PrimitiveWidths.HMAC_SHA384_TAG_LENGTH
                ReallyMeMacAlgorithm.HMAC_SHA512 -> PrimitiveWidths.HMAC_SHA512_TAG_LENGTH
            }
        if (tag.size != length) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val expectedTag = authenticate(algorithm, key, message)
        try {
            if (!MessageDigest.isEqual(expectedTag, tag)) {
                throw ReallyMeCryptoException.AuthenticationFailed()
            }
        } finally {
            // JCE returns a fresh managed array containing key-derived data.
            expectedTag.fill(0)
        }
    }
}
