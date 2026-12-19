// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

private const val SCALAR_HIGH_BYTE_MASK: Int = 0x01

internal fun ReallyMeP521Ecdh.generateKeyPair(random: java.security.SecureRandom): Pair<ByteArray, ByteArray> =
    withRandomSecretCandidate(
        length = SECRET_KEY_LENGTH,
        random = random,
        prepareCandidate = { secretKey ->
            // Mask representation bits before rejection, without reduction.
            secretKey[0] = (secretKey[0].toInt() and SCALAR_HIGH_BYTE_MASK).toByte()
        },
        isValid = { ReallyMeRustKeyAgreement.isValidSecret(ReallyMeKeyAgreementAlgorithm.P521_ECDH, it) },
    ) { secretKey -> deriveKeyPair(secretKey) }
