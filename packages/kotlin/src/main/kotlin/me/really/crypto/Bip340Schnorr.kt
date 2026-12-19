// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import fr.acinq.secp256k1.Secp256k1
import fr.acinq.secp256k1.Secp256k1Exception
import me.really.crypto.ReallyMeBip340Schnorr.AUX_RAND_LENGTH
import me.really.crypto.ReallyMeBip340Schnorr.MESSAGE_LENGTH
import me.really.crypto.ReallyMeBip340Schnorr.PUBLIC_KEY_LENGTH
import me.really.crypto.ReallyMeBip340Schnorr.SECRET_KEY_LENGTH
import me.really.crypto.ReallyMeBip340Schnorr.SIGNATURE_LENGTH

internal object Bip340SchnorrProvider {
    private const val COMPRESSED_PUBLIC_KEY_LENGTH: Int = CurveWidths.SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH
    private const val EVEN_Y_PREFIX: Byte = 0x02

    internal fun generateKeyPair(): Pair<ByteArray, ByteArray> {
        val secp = provider()
        return withRandomSecretCandidate(
            length = SECRET_KEY_LENGTH,
            isValid = secp::secKeyVerify,
        ) { secretKey ->
            ReallyMeBip340Schnorr.deriveKeyPair(secretKey)
        }
    }

    /** Derives the 32-byte x-only BIP-340 public key for a 32-byte secret. */
    internal fun derivePublicKey(secretKey: ByteArray): ByteArray {
        val secp = provider()
        validateSecretKey(secp, secretKey)
        return try {
            xOnly(secp, secp.pubkeyCreate(secretKey))
        } catch (_: Secp256k1Exception) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }

    internal fun sign(message32: ByteArray, secretKey: ByteArray, auxRand32: ByteArray): ByteArray {
        if (message32.size != MESSAGE_LENGTH || auxRand32.size != AUX_RAND_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val secp = provider()
        validateSecretKey(secp, secretKey)
        return try {
            secp.signSchnorr(message32, secretKey, auxRand32)
        } catch (_: Secp256k1Exception) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    internal fun verify(signature: ByteArray, message32: ByteArray, publicKey: ByteArray) {
        if (
            signature.size != SIGNATURE_LENGTH ||
            message32.size != MESSAGE_LENGTH ||
            publicKey.size != PUBLIC_KEY_LENGTH
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val secp = provider()
        // A point that cannot be lifted is a bad key, rather than a bad
        // signature. Validate before libsecp256k1 folds both into false.
        val compressedKey = ByteArray(COMPRESSED_PUBLIC_KEY_LENGTH)
        compressedKey[0] = EVEN_Y_PREFIX
        publicKey.copyInto(compressedKey, destinationOffset = 1)
        try {
            secp.pubkeyParse(compressedKey)
        } catch (_: Secp256k1Exception) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val valid =
            try {
                secp.verifySchnorr(signature, message32, publicKey)
            } catch (_: Secp256k1Exception) {
                throw ReallyMeCryptoException.InvalidSignature()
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

    /** x-only public key = the X coordinate of the SEC1 compressed public key. */
    private fun xOnly(secp: Secp256k1, uncompressedPublicKey: ByteArray): ByteArray =
        secp.pubKeyCompress(uncompressedPublicKey).copyOfRange(1, 1 + PUBLIC_KEY_LENGTH)
}
