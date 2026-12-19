// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.codec.ReallyMeCodec
import me.really.codec.ReallyMeCodecException

internal object MultikeyProvider {
    internal fun checkedInput(algorithm: ReallyMeMulticodecKeyAlgorithm, publicKey: ByteArray): ByteArray {
        // Check the fixed width before copying. Identity validation and Codec
        // must see the same bytes even if the caller mutates its array.
        val width = algorithm.expectedPublicKeyLength ?: return publicKey
        if (publicKey.size != width) throw ReallyMeCryptoException.InvalidInput()
        return publicKey.copyOf().also { validate(algorithm, it) }
    }

    internal fun validate(algorithm: ReallyMeMulticodecKeyAlgorithm, publicKey: ByteArray) {
        val width = algorithm.expectedPublicKeyLength
        if (width != null && publicKey.size != width) throw ReallyMeCryptoException.InvalidInput()
        if (algorithm == ReallyMeMulticodecKeyAlgorithm.ED25519_PUBLIC_KEY) {
            Ed25519Provider.validatePublicKeyIdentity(publicKey)
        }
        if (
            algorithm == ReallyMeMulticodecKeyAlgorithm.X25519_PUBLIC_KEY &&
            !isCanonicalX25519Identity(publicKey)
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }

    internal fun encode(algorithm: ReallyMeMulticodecKeyAlgorithm, publicKey: ByteArray): String {
        return codecOperation { ReallyMeCodec.multikeyEncode(algorithm.codecName, publicKey) }
    }

    internal fun parse(multikey: String): ReallyMeParsedMultikey {
        val parsed =
            codecOperation {
                ReallyMeCodec.multikeyParse(multikey)
            }
        val algorithm =
            try {
                ReallyMeMulticodec.algorithmForCodecName(parsed.codecName)
            } catch (_: ReallyMeCryptoException.UnsupportedAlgorithm) {
                throw ReallyMeCryptoException.InvalidInput()
            }
        val expectedPublicKeyLength = algorithm.expectedPublicKeyLength
        if (
            parsed.algorithmName != algorithm.algorithmName ||
            parsed.expectedPublicKeyLength != expectedPublicKeyLength?.toLong()
        ) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
        return ReallyMeParsedMultikey(
            algorithm = algorithm,
            algorithmName = parsed.algorithmName,
            publicKey = parsed.publicKey(),
            expectedPublicKeyLength = expectedPublicKeyLength,
        )
    }

    private inline fun <T> codecOperation(operation: () -> T): T =
        try {
            operation()
        } catch (_: ReallyMeCodecException.InvalidInput) {
            throw ReallyMeCryptoException.InvalidInput()
        } catch (_: ReallyMeCodecException.ProviderFailure) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
}
