// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import org.bouncycastle.crypto.digests.SHA3Digest
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.ProviderException

internal object DigestProvider {
    internal fun sha2(bytes: ByteArray, length: Int): ByteArray =
        try {
            val digest = MessageDigest.getInstance("SHA-" + length * Byte.SIZE_BITS)
            checkedDigest(bytes, digest.digest(bytes), length)
        } catch (_: NoSuchAlgorithmException) {
            throw ReallyMeCryptoException.ProviderFailure()
        } catch (_: ProviderException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }

    // The installed JCA provider controls the result. Reject aliases before
    // clearing malformed output so caller-owned bytes always survive.
    internal fun checkedDigest(input: ByteArray, result: ByteArray?, length: Int): ByteArray {
        if (result == null || result === input) throw ReallyMeCryptoException.ProviderFailure()
        if (result.size != length) {
            result.fill(0)
            throw ReallyMeCryptoException.ProviderFailure()
        }
        return result
    }

    internal fun sha3(bytes: ByteArray, length: Int): ByteArray {
        val digest = SHA3Digest(length * Byte.SIZE_BITS)
        if (digest.digestSize != length) throw ReallyMeCryptoException.ProviderFailure()
        digest.update(bytes, 0, bytes.size)
        val result = ByteArray(length)
        if (digest.doFinal(result, 0) != length) {
            result.fill(0)
            throw ReallyMeCryptoException.ProviderFailure()
        }
        return result
    }
}
