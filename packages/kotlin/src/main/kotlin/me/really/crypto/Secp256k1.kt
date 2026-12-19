// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import fr.acinq.secp256k1.Secp256k1
import fr.acinq.secp256k1.Secp256k1Exception
import me.really.crypto.ReallyMeSecp256k1.COMPRESSED_PUBLIC_KEY_LENGTH
import me.really.crypto.ReallyMeSecp256k1.SECRET_KEY_LENGTH
import me.really.crypto.ReallyMeSecp256k1.SIGNATURE_LENGTH
import java.security.MessageDigest

internal object Secp256k1Provider {
    /** Generates a random keypair: 33-byte compressed public, 32-byte secret. */
    internal fun generateKeyPair(): Pair<ByteArray, ByteArray> {
        val secp = provider()
        return withRandomSecretCandidate(
            length = SECRET_KEY_LENGTH,
            isValid = secp::secKeyVerify,
        ) { secretKey ->
            ReallyMeSecp256k1.deriveKeyPair(secretKey)
        }
    }

    /** Derives the 33-byte compressed SEC1 public key for a 32-byte secret. */
    internal fun derivePublicKey(secretKey: ByteArray): ByteArray {
        val secp = provider()
        validateSecretKey(secp, secretKey)
        return try {
            secp.pubKeyCompress(secp.pubkeyCreate(secretKey))
        } catch (_: Secp256k1Exception) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }

    /**
     * Signs `message` with deterministic (RFC 6979) ECDSA over
     * SHA-256(message), returning the 64-byte compact low-S signature.
     */
    internal fun sign(message: ByteArray, secretKey: ByteArray): ByteArray {
        val secp = provider()
        validateSecretKey(secp, secretKey)
        val digest = MessageDigest.getInstance("SHA-256").digest(message)

        val signature =
            try {
                secp.sign(digest, secretKey, null)
            } catch (_: Secp256k1Exception) {
                throw ReallyMeCryptoException.ProviderFailure()
            } finally {
                digest.fill(0)
            }
        if (signature.size != SIGNATURE_LENGTH) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
        return normalizedSignature(secp, signature)
    }

    internal fun verify(signature: ByteArray, message: ByteArray, publicKey: ByteArray) {
        if (signature.size != SIGNATURE_LENGTH ||
            publicKey.size != COMPRESSED_PUBLIC_KEY_LENGTH
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val secp = provider()
        validatePublicKey(secp, publicKey)

        // Reject the malleated high-S twin (BIP 0062). libsecp256k1 exposes
        // normalization as an explicit check; accepting the normalized twin
        // would make verification more permissive than the workspace contract.
        if (!signature.contentEquals(normalizedSignature(secp, signature))) {
            throw ReallyMeCryptoException.InvalidSignature()
        }

        val digest = MessageDigest.getInstance("SHA-256").digest(message)
        val valid =
            try {
                secp.verify(signature, digest, publicKey)
            } catch (_: Secp256k1Exception) {
                throw ReallyMeCryptoException.InvalidSignature()
            } finally {
                digest.fill(0)
            }
        if (!valid) {
            throw ReallyMeCryptoException.InvalidSignature()
        }
    }

    private fun provider(): Secp256k1 =
        try {
            Secp256k1.get()
        } catch (_: LinkageError) {
            throw ReallyMeCryptoException.ProviderFailure()
        } catch (_: RuntimeException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }

    private fun validateSecretKey(secp: Secp256k1, secretKey: ByteArray) {
        if (secretKey.size != SECRET_KEY_LENGTH || !secp.secKeyVerify(secretKey)) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }

    private fun validatePublicKey(secp: Secp256k1, publicKey: ByteArray) {
        try {
            secp.pubkeyParse(publicKey)
        } catch (_: Secp256k1Exception) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }

    private fun normalizedSignature(secp: Secp256k1, signature: ByteArray): ByteArray {
        val normalized =
            try {
                secp.signatureNormalize(signature)
            } catch (_: Secp256k1Exception) {
                throw ReallyMeCryptoException.InvalidSignature()
            }
        val normalizedSignature = normalized.first
        if (normalizedSignature.size != SIGNATURE_LENGTH) {
            throw ReallyMeCryptoException.InvalidSignature()
        }
        return normalizedSignature
    }
}
