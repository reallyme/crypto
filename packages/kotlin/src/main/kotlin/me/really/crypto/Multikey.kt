// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.codec.ReallyMeCodec
import me.really.codec.ReallyMeCodecException

public object ReallyMeMultikey {
    public fun encode(algorithm: ReallyMeMulticodecKeyAlgorithm, publicKey: ByteArray): String {
        if (algorithm == ReallyMeMulticodecKeyAlgorithm.ED25519_PUBLIC_KEY) {
            Ed25519Provider.validatePublicKeyIdentity(publicKey)
        }
        if (
            algorithm == ReallyMeMulticodecKeyAlgorithm.X25519_PUBLIC_KEY &&
            !isCanonicalX25519Identity(publicKey)
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return codecOperation { ReallyMeCodec.multikeyEncode(algorithm.codecName, publicKey) }
    }

    public fun parse(multikey: String): ReallyMeParsedMultikey {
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
        val publicKey = parsed.publicKey()
        if (algorithm == ReallyMeMulticodecKeyAlgorithm.ED25519_PUBLIC_KEY) {
            Ed25519Provider.validatePublicKeyIdentity(publicKey)
        }
        if (
            algorithm == ReallyMeMulticodecKeyAlgorithm.X25519_PUBLIC_KEY &&
            !isCanonicalX25519Identity(publicKey)
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val expectedPublicKeyLength =
            parsed.expectedPublicKeyLength?.let { length ->
                if (length < 0 || length > Int.MAX_VALUE.toLong()) {
                    throw ReallyMeCryptoException.ProviderFailure()
                }
                // The explicit range check above makes the SDK-width conversion
                // deterministic and prevents a future codec value from wrapping.
                length.toInt()
            }

        return ReallyMeParsedMultikey(
            algorithm = algorithm,
            algorithmName = parsed.algorithmName,
            publicKey = publicKey,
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
