// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

/**
 * AEAD providers intentionally backed by the ReallyMe Rust native library.
 *
 * GCM-SIV and XChaCha are not portable JCE contracts across JVM and Android.
 * Requiring an explicit native-library load keeps provider selection visible
 * and prevents accidental downgrade to a provider with different semantics.
 */
internal object RustAead {
    private val expectedOutputLength = ThreadLocal<Int?>()

    internal fun invokeNative(operation: () -> ByteArray?): ByteArray {
        val expectedLength = expectedOutputLength.get()
        expectedOutputLength.remove()
        ReallyMeRustNativeProvider.requireLoaded()
        return try {
            val output = requireRustNativeBytes(operation())
            if (expectedLength != null && output.size != expectedLength) {
                output.fill(0)
                throw ReallyMeCryptoException.ProviderFailure()
            }
            output
        } catch (error: ReallyMeCryptoException) {
            throw error
        } catch (_: LinkageError) {
            throw ReallyMeCryptoException.ProviderFailure()
        } catch (_: RuntimeException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    internal fun validateOpenInput(
        key: ByteArray,
        nonce: ByteArray,
        expectedNonceLength: Int,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ) {
        validateKeyAndNonce(key, nonce, expectedNonceLength)
        val maximumCiphertextLength = ReallyMeRustAead.MAX_INPUT_LENGTH + ReallyMeRustAead.TAG_LENGTH
        if (
            aad.size > ReallyMeRustAead.MAX_INPUT_LENGTH ||
            ciphertextWithTag.size !in ReallyMeRustAead.TAG_LENGTH..maximumCiphertextLength
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        expectedOutputLength.set(ciphertextWithTag.size - ReallyMeRustAead.TAG_LENGTH)
    }

    internal fun validateSealInput(
        key: ByteArray,
        nonce: ByteArray,
        expectedNonceLength: Int,
        aad: ByteArray,
        plaintext: ByteArray,
    ) {
        validateKeyAndNonce(key, nonce, expectedNonceLength)
        if (aad.size > ReallyMeRustAead.MAX_INPUT_LENGTH || plaintext.size > ReallyMeRustAead.MAX_INPUT_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        expectedOutputLength.set(plaintext.size + ReallyMeRustAead.TAG_LENGTH)
    }

    private fun validateKeyAndNonce(key: ByteArray, nonce: ByteArray, expectedNonceLength: Int) {
        if (key.size != ReallyMeRustAead.KEY_LENGTH || nonce.size != expectedNonceLength) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }
}
