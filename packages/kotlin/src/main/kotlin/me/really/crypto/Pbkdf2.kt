// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.crypto.ReallyMePbkdf2.MAX_INPUT_LENGTH
import me.really.crypto.ReallyMePbkdf2.MAX_ITERATIONS
import me.really.crypto.ReallyMePbkdf2.MAX_OUTPUT_LENGTH
import me.really.crypto.ReallyMePbkdf2.MIN_INPUT_LENGTH
import me.really.crypto.ReallyMePbkdf2.MIN_ITERATIONS
import me.really.crypto.ReallyMePbkdf2.MIN_OUTPUT_LENGTH
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.KeyParameter

internal object Pbkdf2Provider {
    internal fun derive(
        algorithm: ReallyMeKdfAlgorithm,
        password: ByteArray,
        salt: ByteArray,
        iterations: UInt,
        outputLength: Int,
    ): ByteArray {
        val (digest, expectedLength) =
            when (algorithm) {
                ReallyMeKdfAlgorithm.PBKDF2_HMAC_SHA256 -> SHA256Digest() to ReallyMePbkdf2.SHA256_OUTPUT_LENGTH
                ReallyMeKdfAlgorithm.PBKDF2_HMAC_SHA512 -> SHA512Digest() to ReallyMePbkdf2.SHA512_OUTPUT_LENGTH
                else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()
            }
        // Use the same digest for work accounting and derivation. A provider
        // with an unexpected block output must fail before password admission.
        if (digest.digestSize != expectedLength) throw ReallyMeCryptoException.ProviderFailure()
        val providerIterations = validate(password, salt, iterations, outputLength, digest.digestSize)
        val generator = PKCS5S2ParametersGenerator(digest)
        generator.init(password, salt, providerIterations)

        val bitLength = outputLength.checkedMultiply(Byte.SIZE_BITS)
        val parameters = generator.generateDerivedParameters(bitLength)
        if (parameters !is KeyParameter) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
        val derived = parameters.key
        return try {
            derived.copyOf()
        } finally {
            derived.fill(0)
        }
    }

    private fun validate(
        password: ByteArray,
        salt: ByteArray,
        iterations: UInt,
        outputLength: Int,
        digestLength: Int,
    ): Int {
        if (password.size !in MIN_INPUT_LENGTH..MAX_INPUT_LENGTH ||
            salt.size !in MIN_INPUT_LENGTH..MAX_INPUT_LENGTH ||
            outputLength !in MIN_OUTPUT_LENGTH..MAX_OUTPUT_LENGTH
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val providerIterations = checkedIterationCount(iterations)
        val blockCount = ((outputLength - 1) / digestLength) + 1
        val evaluations =
            try {
                Math.multiplyExact(providerIterations.toLong(), blockCount.toLong())
            } catch (_: ArithmeticException) {
                throw ReallyMeCryptoException.InvalidInput()
            }
        if (evaluations > ReallyMePbkdf2.MAX_HMAC_EVALUATIONS) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return providerIterations
    }

    internal fun checkedIterationCount(iterations: UInt): Int {
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        // The policy range also proves this conversion cannot wrap negative.
        return iterations.toInt()
    }

    private fun Int.checkedMultiply(multiplier: Int): Int {
        val result = this.toLong() * multiplier.toLong()
        if (result > Int.MAX_VALUE) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return result.toInt()
    }
}
