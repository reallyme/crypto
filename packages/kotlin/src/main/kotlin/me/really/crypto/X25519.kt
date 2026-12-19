// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.crypto.ReallyMeX25519.PUBLIC_KEY_LENGTH
import me.really.crypto.ReallyMeX25519.SECRET_KEY_LENGTH
import me.really.crypto.ReallyMeX25519.SHARED_SECRET_LENGTH
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.security.SecureRandom

internal object X25519Provider {
    private val secureRandom = SecureRandom()

    internal fun generateKeyPair(): Pair<ByteArray, ByteArray> =
        withRandomSecretCandidate(
            length = SECRET_KEY_LENGTH,
            random = secureRandom,
            isValid = { true },
            buildResult = ReallyMeX25519::deriveKeyPair,
        )

    /** Derives the 32-byte X25519 public key from a 32-byte secret. */
    internal fun derivePublicKey(secretKey: ByteArray): ByteArray {
        if (secretKey.size != SECRET_KEY_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return X25519PrivateKeyParameters(secretKey, 0).generatePublicKey().encoded
    }

    /** Derives the raw 32-byte X25519 shared secret. */
    internal fun deriveSharedSecret(publicKey: ByteArray, secretKey: ByteArray): ByteArray {
        if (publicKey.size != PUBLIC_KEY_LENGTH || secretKey.size != SECRET_KEY_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }

        val sharedSecret = ByteArray(SHARED_SECRET_LENGTH)
        var transferred = false
        try {
            X25519PrivateKeyParameters(secretKey, 0).generateSecret(
                X25519PublicKeyParameters(publicKey, 0),
                sharedSecret,
                0,
            )
            if (sharedSecret.fold(0) { combined, byte -> combined or byte.toInt() } == 0) {
                throw ReallyMeCryptoException.InvalidInput()
            }
            transferred = true
            return sharedSecret
        } catch (_: IllegalArgumentException) {
            throw ReallyMeCryptoException.InvalidInput()
        } catch (_: IllegalStateException) {
            throw ReallyMeCryptoException.InvalidInput()
        } finally {
            if (!transferred) sharedSecret.fill(0)
        }
    }
}
