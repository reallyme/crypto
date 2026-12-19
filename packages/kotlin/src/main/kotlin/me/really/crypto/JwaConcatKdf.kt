// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.ProviderException

internal object JwaConcatProvider {
    internal fun deriveSha256(
        sharedSecret: ByteArray,
        algorithmId: ByteArray,
        partyUInfo: ByteArray,
        partyVInfo: ByteArray,
        outputLength: Int,
    ): ByteArray {
        ReallyMeJwaConcatKdf.validate(sharedSecret, algorithmId, partyUInfo, partyVInfo, outputLength)
        val outputBits = checkedOutputBits(outputLength)
        val otherInfo = buildOtherInfo(algorithmId, partyUInfo, partyVInfo, outputBits)
        try {
            val digest = sha256Digest()
            val derived = ByteArray(outputLength)
            var complete = false
            try {
                var offset = 0
                var counter = 1
                while (offset < outputLength) {
                    digest.update(uint32be(counter))
                    digest.update(sharedSecret)
                    digest.update(otherInfo)
                    val block = digest.digest()
                    try {
                        if (block.size != PrimitiveWidths.JWA_CONCAT_KDF_SHA256_DIGEST_LENGTH) {
                            throw ReallyMeCryptoException.ProviderFailure()
                        }
                        val count = minOf(block.size, outputLength - offset)
                        block.copyInto(derived, destinationOffset = offset, endIndex = count)
                        offset += count
                        counter++
                    } finally {
                        block.fill(0)
                    }
                }
                complete = true
                return derived
            } finally {
                if (!complete) derived.fill(0)
            }
        } catch (_: ProviderException) {
            throw ReallyMeCryptoException.ProviderFailure()
        } finally {
            otherInfo.fill(0)
        }
    }

    private fun checkedOutputBits(outputLength: Int): Int {
        val outputBits = outputLength.toLong() * Byte.SIZE_BITS.toLong()
        if (outputBits > Int.MAX_VALUE.toLong()) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return outputBits.toInt()
    }

    private fun buildOtherInfo(
        algorithmId: ByteArray,
        partyUInfo: ByteArray,
        partyVInfo: ByteArray,
        outputBits: Int,
    ): ByteArray {
        val totalLength =
            lengthPrefixedCapacity(algorithmId) +
                lengthPrefixedCapacity(partyUInfo) +
                lengthPrefixedCapacity(partyVInfo) +
                UINT32_LENGTH
        val output = ByteArray(totalLength)
        var offset = appendLengthPrefixed(output, 0, algorithmId)
        offset = appendLengthPrefixed(output, offset, partyUInfo)
        offset = appendLengthPrefixed(output, offset, partyVInfo)
        uint32be(outputBits).copyInto(output, destinationOffset = offset)
        return output
    }

    private fun lengthPrefixedCapacity(bytes: ByteArray): Int = UINT32_LENGTH + bytes.size

    private fun appendLengthPrefixed(output: ByteArray, offset: Int, bytes: ByteArray): Int {
        uint32be(bytes.size).copyInto(output, destinationOffset = offset)
        val valueOffset = offset + UINT32_LENGTH
        bytes.copyInto(output, destinationOffset = valueOffset)
        return valueOffset + bytes.size
    }

    private fun uint32be(value: Int): ByteArray =
        byteArrayOf(
            ((value ushr 24) and 0xff).toByte(),
            ((value ushr 16) and 0xff).toByte(),
            ((value ushr 8) and 0xff).toByte(),
            (value and 0xff).toByte(),
        )

    private fun sha256Digest(): MessageDigest =
        try {
            MessageDigest.getInstance("SHA-256")
        } catch (_: NoSuchAlgorithmException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }

    private const val UINT32_LENGTH = 4
}
