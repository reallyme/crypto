// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import java.security.ProviderException
import java.security.SecureRandom

private const val MAX_SECRET_KEY_GENERATION_ATTEMPTS: Int = 1_024

/**
 * Rejection-samples a secret and clears the internal candidate on every exit.
 *
 * [prepareCandidate] may mask unused representation bits before validation;
 * it must not reduce modulo an order, which would bias the distribution.
 * [buildResult] must copy any secret bytes that the caller needs to retain.
 * Keeping ownership of the sampling buffer here prevents a second accepted
 * scalar from remaining reachable until a later JVM garbage collection.
 */
internal fun <Result> withRandomSecretCandidate(
    length: Int,
    random: SecureRandom = SecureRandom(),
    prepareCandidate: (ByteArray) -> Unit = {},
    isValid: (ByteArray) -> Boolean,
    buildResult: (ByteArray) -> Result,
): Result {
    val candidate = ByteArray(length)
    try {
        repeat(MAX_SECRET_KEY_GENERATION_ATTEMPTS) {
            try {
                random.nextBytes(candidate)
            } catch (_: ProviderException) {
                throw ReallyMeCryptoException.ProviderFailure()
            }
            prepareCandidate(candidate)
            if (isValid(candidate)) {
                return buildResult(candidate)
            }
        }
        throw ReallyMeCryptoException.ProviderFailure()
    } finally {
        candidate.fill(0)
    }
}

// Derive from the exact snapshot returned to the caller, even if the input
// changes concurrently. Only a complete pair transfers ownership of the copy.
internal fun deriveOwnedKeyPair(
    secretKey: ByteArray,
    expectedLength: Int,
    derivePublicKey: (ByteArray) -> ByteArray,
): Pair<ByteArray, ByteArray> {
    if (secretKey.size != expectedLength) throw ReallyMeCryptoException.InvalidInput()
    val owned = secretKey.copyOf()
    var transferred = false
    try {
        val pair = Pair(derivePublicKey(owned), owned)
        transferred = true
        return pair
    } finally {
        if (!transferred) owned.fill(0)
    }
}
