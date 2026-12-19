// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.codec.ReallyMeCodec
import me.really.codec.ReallyMeCodecException
import org.bouncycastle.asn1.sec.SECNamedCurves

internal object MultikeyProvider {
    private const val ML_KEM_MODULUS: Int = 3329
    private const val ML_KEM_POLYNOMIAL_BYTES: Int = 384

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
        when (algorithm) {
            ReallyMeMulticodecKeyAlgorithm.ED25519_PUBLIC_KEY ->
                Ed25519Provider.validatePublicKeyIdentity(publicKey)
            ReallyMeMulticodecKeyAlgorithm.X25519_PUBLIC_KEY -> {
                if (!isCanonicalX25519Identity(publicKey)) {
                    throw ReallyMeCryptoException.InvalidInput()
                }
            }
            ReallyMeMulticodecKeyAlgorithm.P256_PUBLIC_KEY ->
                validateCompressedEcPoint("secp256r1", publicKey)
            ReallyMeMulticodecKeyAlgorithm.P384_PUBLIC_KEY ->
                validateCompressedEcPoint("secp384r1", publicKey)
            ReallyMeMulticodecKeyAlgorithm.P521_PUBLIC_KEY ->
                validateCompressedEcPoint("secp521r1", publicKey)
            ReallyMeMulticodecKeyAlgorithm.SECP256K1_PUBLIC_KEY ->
                validateCompressedEcPoint("secp256k1", publicKey)
            ReallyMeMulticodecKeyAlgorithm.ML_KEM_512_PUBLIC_KEY ->
                validateMlKemEncapsulationKey(publicKey, rank = 2)
            ReallyMeMulticodecKeyAlgorithm.ML_KEM_768_PUBLIC_KEY ->
                validateMlKemEncapsulationKey(publicKey, rank = 3)
            ReallyMeMulticodecKeyAlgorithm.ML_KEM_1024_PUBLIC_KEY ->
                validateMlKemEncapsulationKey(publicKey, rank = 4)
            else -> Unit
        }
    }

    private fun validateCompressedEcPoint(curveName: String, publicKey: ByteArray) {
        val tag = publicKey.firstOrNull()?.toInt()?.and(0xff)
        if (tag != 0x02 && tag != 0x03) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val params = SECNamedCurves.getByName(curveName) ?: throw ReallyMeCryptoException.ProviderFailure()
        val point =
            try {
                params.curve.decodePoint(publicKey).normalize()
            } catch (_: IllegalArgumentException) {
                throw ReallyMeCryptoException.InvalidInput()
            }
        if (point.isInfinity || !point.isValid) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }

    private fun validateMlKemEncapsulationKey(publicKey: ByteArray, rank: Int) {
        val tBytes = rank * ML_KEM_POLYNOMIAL_BYTES
        if (publicKey.size < tBytes) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        var offset = 0
        while (offset + 2 < tBytes) {
            val b0 = publicKey[offset].toInt() and 0xff
            val b1 = publicKey[offset + 1].toInt() and 0xff
            val b2 = publicKey[offset + 2].toInt() and 0xff
            val low = b0 or ((b1 and 0x0f) shl 8)
            val high = (b1 ushr 4) or (b2 shl 4)
            if (low >= ML_KEM_MODULUS || high >= ML_KEM_MODULUS) {
                throw ReallyMeCryptoException.InvalidInput()
            }
            offset += 3
        }
    }

    internal fun encode(algorithm: ReallyMeMulticodecKeyAlgorithm, publicKey: ByteArray): String =
        codecOperation { ReallyMeCodec.multikeyEncode(algorithm.codecName, publicKey) }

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
