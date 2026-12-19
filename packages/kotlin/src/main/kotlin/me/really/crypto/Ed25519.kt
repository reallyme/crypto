// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.crypto.ReallyMeEd25519.PUBLIC_KEY_LENGTH
import me.really.crypto.ReallyMeEd25519.SECRET_KEY_LENGTH
import me.really.crypto.ReallyMeEd25519.SIGNATURE_LENGTH
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.math.ec.rfc8032.Ed25519
import java.security.SecureRandom

internal object Ed25519Provider {
    private val identityPoint: ByteArray = ByteArray(PUBLIC_KEY_LENGTH).also { it[0] = 1 }
    private val secureRandom = SecureRandom()

    /** Identity envelopes require the same canonical prime-subgroup key as verification. */
    internal fun validatePublicKeyIdentity(publicKey: ByteArray) {
        if (publicKey.size != PUBLIC_KEY_LENGTH || publicKey.contentEquals(identityPoint)) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val valid =
            try {
                Ed25519.validatePublicKeyFull(publicKey, 0)
            } catch (_: IllegalArgumentException) {
                false
            }
        if (!valid) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }

    /** Generates a random Ed25519 keypair: 32-byte public key, 32-byte seed. */
    internal fun generateKeyPair(): Pair<ByteArray, ByteArray> =
        withRandomSecretCandidate(
            length = SECRET_KEY_LENGTH,
            random = secureRandom,
            isValid = { true },
            buildResult = ReallyMeEd25519::deriveKeyPair,
        )

    /** Derives the 32-byte Ed25519 public key from a 32-byte seed. */
    internal fun derivePublicKey(secretKey: ByteArray): ByteArray {
        if (secretKey.size != SECRET_KEY_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return Ed25519PrivateKeyParameters(secretKey, 0).generatePublicKey().encoded
    }

    /** Signs the full message using plain deterministic Ed25519. */
    internal fun sign(message: ByteArray, secretKey: ByteArray): ByteArray {
        if (secretKey.size != SECRET_KEY_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(secretKey, 0))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    internal fun verify(signature: ByteArray, message: ByteArray, publicKey: ByteArray) {
        if (signature.size != SIGNATURE_LENGTH || publicKey.size != PUBLIC_KEY_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        if (!Ed25519.validatePublicKeyPartial(publicKey, 0)) {
            throw ReallyMeCryptoException.InvalidSignature()
        }
        if (!Ed25519.validatePublicKeyPartial(signature, 0) ||
            !Ed25519.validatePublicKeyFull(publicKey, 0) ||
            !Ed25519.validatePublicKeyFull(signature, 0) ||
            publicKey.contentEquals(identityPoint) ||
            signature.copyOfRange(0, PUBLIC_KEY_LENGTH).contentEquals(identityPoint)
        ) {
            // BC accepts some torsion-bearing signatures rejected by the
            // Rust lane. Subgroup validation gives every lane one policy.
            throw ReallyMeCryptoException.InvalidSignature()
        }
        val verifier = Ed25519Signer()
        try {
            verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
        } catch (_: IllegalArgumentException) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        verifier.update(message, 0, message.size)
        val valid =
            try {
                verifier.verifySignature(signature)
            } catch (_: IllegalArgumentException) {
                false
            }
        if (!valid) {
            throw ReallyMeCryptoException.InvalidSignature()
        }
    }
}
