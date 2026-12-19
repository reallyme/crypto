// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

private fun requireLength(bytes: ByteArray, expected: Int) {
    if (bytes.size != expected) throw ReallyMeCryptoException.InvalidInput()
}

// The JNI key-pair ABI also returns the private component for public-only
// derivation. Dispose of it before the public key leaves the provider.
private fun Pair<ByteArray, ByteArray>.takePublicKey(): ByteArray {
    second.fill(0)
    return first
}

internal class PostQuantumKem(
    private val algorithm: ReallyMeKemAlgorithm,
    private val publicLength: Int,
    private val secretLength: Int,
    private val ciphertextLength: Int,
    private val sharedLength: Int,
) {
    internal fun generateKeyPair(): Pair<ByteArray, ByteArray> =
        ReallyMeRustProtocols.kemKeyPair(algorithm, null, publicLength, secretLength)

    internal fun deriveKeyPair(secretKey: ByteArray): Pair<ByteArray, ByteArray> {
        requireLength(secretKey, secretLength)
        return ReallyMeRustProtocols.kemKeyPair(algorithm, secretKey, publicLength, secretLength)
    }

    internal fun derivePublicKey(secretKey: ByteArray): ByteArray = deriveKeyPair(secretKey).takePublicKey()

    internal fun encapsulate(publicKey: ByteArray): ReallyMeKemEncapsulation {
        requireLength(publicKey, publicLength)
        return ReallyMeRustProtocols.encapsulate(algorithm, publicKey, ciphertextLength, sharedLength)
    }

    internal fun decapsulate(ciphertext: ByteArray, secretKey: ByteArray): ByteArray {
        requireLength(ciphertext, ciphertextLength)
        requireLength(secretKey, secretLength)
        return ReallyMeRustProtocols.decapsulate(algorithm, ciphertext, secretKey, sharedLength)
    }
}

internal class PostQuantumSignature(
    private val algorithm: ReallyMeSignatureAlgorithm,
    private val publicLength: Int,
    private val secretLength: Int,
    private val signatureLength: Int,
) {
    internal fun generateKeyPair(): Pair<ByteArray, ByteArray> =
        ReallyMeRustProtocols.signatureKeyPair(algorithm, null, publicLength, secretLength)

    internal fun deriveKeyPair(secretSeed: ByteArray): Pair<ByteArray, ByteArray> {
        requireLength(secretSeed, secretLength)
        return ReallyMeRustProtocols.signatureKeyPair(algorithm, secretSeed, publicLength, secretLength)
    }

    internal fun derivePublicKey(secretSeed: ByteArray): ByteArray = deriveKeyPair(secretSeed).takePublicKey()

    internal fun sign(message: ByteArray, secretKey: ByteArray): ByteArray {
        requireLength(secretKey, secretLength)
        val signature = ReallyMeRustProtocols.sign(algorithm, secretKey, message)
        if (signature.size != signatureLength) {
            signature.fill(0)
            throw ReallyMeCryptoException.ProviderFailure()
        }
        return signature
    }

    internal fun verify(signature: ByteArray, message: ByteArray, publicKey: ByteArray) {
        requireLength(publicKey, publicLength)
        requireLength(signature, signatureLength)
        ReallyMeRustProtocols.verify(algorithm, publicKey, message, signature)
    }
}

internal fun deriveSlhDsaKeyPair(
    algorithm: ReallyMeSignatureAlgorithm,
    skSeed: ByteArray,
    skPrf: ByteArray,
    pkSeed: ByteArray,
): Pair<ByteArray, ByteArray> {
    val sizes = SlhDsaParameters.sizes(algorithm)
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
