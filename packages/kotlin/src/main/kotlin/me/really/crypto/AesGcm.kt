// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import java.security.GeneralSecurityException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AES-GCM backed by the bundled, pinned BouncyCastle provider.
 *
 * The package contract keeps the 96-bit nonce separate and returns
 * `ciphertext || tag`, matching the Rust, Swift, and TypeScript vectors. A
 * single provider is selected deliberately so provider availability or order
 * cannot silently change authentication behavior between JVM deployments.
 */
internal object AesGcmProvider {
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val KEY_ALGORITHM = "AES"
    private const val TAG_LENGTH_BITS = ReallyMeAesGcm.TAG_LENGTH * Byte.SIZE_BITS

    internal fun seal(
        algorithm: ReallyMeAeadAlgorithm,
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        validateKeyAndNonce(key, ReallyMeAesGcm.keyLength(algorithm), nonce)
        return try {
            val cipher = ReallyMeJceProviders.bouncyCastleCipher(TRANSFORMATION)
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key, KEY_ALGORITHM),
                GCMParameterSpec(TAG_LENGTH_BITS, nonce),
            )
            cipher.updateAAD(aad)
            cipher.doFinal(plaintext)
        } catch (_: GeneralSecurityException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    internal fun open(
        algorithm: ReallyMeAeadAlgorithm,
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray {
        validateKeyAndNonce(key, ReallyMeAesGcm.keyLength(algorithm), nonce)
        if (ciphertextWithTag.size < ReallyMeAesGcm.TAG_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }

        return try {
            val cipher = ReallyMeJceProviders.bouncyCastleCipher(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, KEY_ALGORITHM),
                GCMParameterSpec(TAG_LENGTH_BITS, nonce),
            )
            cipher.updateAAD(aad)
            cipher.doFinal(ciphertextWithTag)
        } catch (_: AEADBadTagException) {
            throw ReallyMeCryptoException.AuthenticationFailed()
        } catch (_: GeneralSecurityException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    private fun validateKeyAndNonce(key: ByteArray, expectedKeyLength: Int, nonce: ByteArray) {
        if (key.size != expectedKeyLength || nonce.size != ReallyMeAesGcm.NONCE_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }
}
