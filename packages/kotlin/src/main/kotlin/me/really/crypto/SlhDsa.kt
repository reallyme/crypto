// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

/** Pure FIPS 205 SLH-DSA, executed by the configured Rust provider. */
public object ReallyMeSlhDsa {
    public const val KEYGEN_SEED_LENGTH: Int = 16
    public const val PUBLIC_KEY_LENGTH: Int = 32
    public const val SECRET_KEY_LENGTH: Int = 64
    public const val SIGNATURE_LENGTH: Int = 7_856

    public fun generateKeyPair(algorithm: ReallyMeSignatureAlgorithm): Pair<ByteArray, ByteArray> {
        val sizes = sizes(algorithm)
        return ReallyMeRustProtocols.signatureKeyPair(algorithm, null, sizes.publicKey, sizes.secretKey)
    }

    public fun deriveKeyPair(
        algorithm: ReallyMeSignatureAlgorithm,
        skSeed: ByteArray,
        skPrf: ByteArray,
        pkSeed: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val sizes = sizes(algorithm)
        requireLength(skSeed, sizes.seed)
        requireLength(skPrf, sizes.seed)
        requireLength(pkSeed, sizes.seed)
        // The schema carries three consecutive, equally sized seed components.
        val pkSeedOffset = Math.multiplyExact(sizes.seed, 2)
        val seeds = ByteArray(Math.addExact(pkSeedOffset, sizes.seed))
        try {
            skSeed.copyInto(seeds)
            skPrf.copyInto(seeds, sizes.seed)
            pkSeed.copyInto(seeds, pkSeedOffset)
            return ReallyMeRustProtocols.signatureKeyPair(algorithm, seeds, sizes.publicKey, sizes.secretKey)
        } finally {
            seeds.fill(0)
        }
    }

    public fun sign(algorithm: ReallyMeSignatureAlgorithm, message: ByteArray, secretKey: ByteArray): ByteArray {
        val sizes = sizes(algorithm)
        requireLength(secretKey, sizes.secretKey)
        val signature = ReallyMeRustProtocols.sign(algorithm, secretKey, message)
        if (signature.size != sizes.signature) {
            signature.fill(0)
            throw ReallyMeCryptoException.ProviderFailure()
        }
        return signature
    }

    public fun verify(
        algorithm: ReallyMeSignatureAlgorithm,
        signature: ByteArray,
        message: ByteArray,
        publicKey: ByteArray,
    ) {
        val sizes = sizes(algorithm)
        requireLength(publicKey, sizes.publicKey)
        requireLength(signature, sizes.signature)
        ReallyMeRustProtocols.verify(algorithm, publicKey, message, signature)
    }

    private data class Sizes(val seed: Int, val publicKey: Int, val secretKey: Int, val signature: Int)

    private fun sizes(algorithm: ReallyMeSignatureAlgorithm): Sizes =
        when (algorithm) {
            ReallyMeSignatureAlgorithm.SLH_DSA_SHA2_128S,
            ReallyMeSignatureAlgorithm.SLH_DSA_SHAKE_128S,
            -> Sizes(16, 32, 64, 7_856)
            ReallyMeSignatureAlgorithm.SLH_DSA_SHA2_128F,
            ReallyMeSignatureAlgorithm.SLH_DSA_SHAKE_128F,
            -> Sizes(16, 32, 64, 17_088)
            ReallyMeSignatureAlgorithm.SLH_DSA_SHA2_192S,
            ReallyMeSignatureAlgorithm.SLH_DSA_SHAKE_192S,
            -> Sizes(24, 48, 96, 16_224)
            ReallyMeSignatureAlgorithm.SLH_DSA_SHA2_192F,
            ReallyMeSignatureAlgorithm.SLH_DSA_SHAKE_192F,
            -> Sizes(24, 48, 96, 35_664)
            ReallyMeSignatureAlgorithm.SLH_DSA_SHA2_256S,
            ReallyMeSignatureAlgorithm.SLH_DSA_SHAKE_256S,
            -> Sizes(32, 64, 128, 29_792)
            ReallyMeSignatureAlgorithm.SLH_DSA_SHA2_256F,
            ReallyMeSignatureAlgorithm.SLH_DSA_SHAKE_256F,
            -> Sizes(32, 64, 128, 49_856)
            else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()
        }

    private fun requireLength(bytes: ByteArray, length: Int) {
        if (bytes.size != length) throw ReallyMeCryptoException.InvalidInput()
    }
}
