// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.crypto.v1.Argon2idKdfVersion

internal object ReallyMeCryptoSymmetricFacade {
    internal fun processOperationResponse(request: ByteArray): ByteArray {
        ReallyMeRustNativeProvider.requireLoaded()
        return try {
            requireNativeOperationResponse(
                ReallyMeCryptoOperationResponseNative.processOperationResponseNative(request),
            )
        } catch (_: UnsatisfiedLinkError) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    /**
     * Executes a permitted non-secret generated ProtoJSON request.
     *
     * JSON is request-only; secret-bearing selectors fail before value
     * deserialization. Returned bytes use the same binary response as
     * [processOperationResponse].
     */
    internal fun processOperationResponseJson(requestJson: ByteArray): ByteArray {
        ReallyMeRustNativeProvider.requireLoaded()
        return try {
            requireNativeOperationResponse(
                ReallyMeCryptoOperationResponseNative.processOperationResponseJsonNative(requestJson),
            )
        } catch (_: UnsatisfiedLinkError) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    internal fun seal(
        algorithm: ReallyMeAeadAlgorithm,
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray =
        when (algorithm) {
            ReallyMeAeadAlgorithm.AES_128_GCM -> ReallyMeAesGcm.sealAes128Gcm(key, nonce, aad, plaintext)
            ReallyMeAeadAlgorithm.AES_192_GCM -> ReallyMeAesGcm.sealAes192Gcm(key, nonce, aad, plaintext)
            ReallyMeAeadAlgorithm.AES_256_GCM -> ReallyMeAesGcm.seal(key, nonce, aad, plaintext)
            ReallyMeAeadAlgorithm.AES_256_GCM_SIV ->
                ReallyMeRustAead.sealAes256GcmSiv(key, nonce, aad, plaintext)
            ReallyMeAeadAlgorithm.CHACHA20_POLY1305 ->
                ReallyMeRustAead.sealChaCha20Poly1305(key, nonce, aad, plaintext)
            ReallyMeAeadAlgorithm.XCHACHA20_POLY1305 ->
                ReallyMeRustAead.sealXChaCha20Poly1305(key, nonce, aad, plaintext)
        }

    internal fun open(
        algorithm: ReallyMeAeadAlgorithm,
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray =
        when (algorithm) {
            ReallyMeAeadAlgorithm.AES_128_GCM ->
                ReallyMeAesGcm.openAes128Gcm(key, nonce, aad, ciphertextWithTag)
            ReallyMeAeadAlgorithm.AES_192_GCM ->
                ReallyMeAesGcm.openAes192Gcm(key, nonce, aad, ciphertextWithTag)
            ReallyMeAeadAlgorithm.AES_256_GCM -> ReallyMeAesGcm.open(key, nonce, aad, ciphertextWithTag)
            ReallyMeAeadAlgorithm.AES_256_GCM_SIV ->
                ReallyMeRustAead.openAes256GcmSiv(key, nonce, aad, ciphertextWithTag)
            ReallyMeAeadAlgorithm.CHACHA20_POLY1305 ->
                ReallyMeRustAead.openChaCha20Poly1305(key, nonce, aad, ciphertextWithTag)
            ReallyMeAeadAlgorithm.XCHACHA20_POLY1305 ->
                ReallyMeRustAead.openXChaCha20Poly1305(key, nonce, aad, ciphertextWithTag)
        }

    internal fun authenticate(algorithm: ReallyMeMacAlgorithm, key: ByteArray, message: ByteArray): ByteArray =
        ReallyMeHmac.authenticate(algorithm, key, message)

    internal fun verifyMac(algorithm: ReallyMeMacAlgorithm, tag: ByteArray, key: ByteArray, message: ByteArray) {
        ReallyMeHmac.verifyMac(algorithm, tag, key, message)
    }

    internal fun deriveKey(
        algorithm: ReallyMeKdfAlgorithm,
        password: ByteArray,
        salt: ByteArray,
        iterations: UInt,
        outputLength: Int,
    ): ByteArray = Pbkdf2Provider.derive(algorithm, password, salt, iterations, outputLength)

    internal fun deriveArgon2id(kdfVersion: Argon2idKdfVersion, secret: ByteArray, salt: ByteArray): ByteArray =
        ReallyMeArgon2id.deriveKey(kdfVersion, secret, salt)

    internal fun deriveHkdf(
        algorithm: ReallyMeKdfAlgorithm,
        inputKeyMaterial: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        outputLength: Int,
    ): ByteArray = ReallyMeHkdf.deriveHkdf(algorithm, inputKeyMaterial, salt, info, outputLength)

    internal fun wrapKey(
        algorithm: ReallyMeKeyWrapAlgorithm,
        wrappingKey: ByteArray,
        keyToWrap: ByteArray,
    ): ByteArray = ReallyMeAesKw.wrapKey(algorithm, wrappingKey, keyToWrap)

    internal fun unwrapKey(
        algorithm: ReallyMeKeyWrapAlgorithm,
        wrappingKey: ByteArray,
        wrappedKey: ByteArray,
    ): ByteArray = ReallyMeAesKw.unwrapKey(algorithm, wrappingKey, wrappedKey)
}
