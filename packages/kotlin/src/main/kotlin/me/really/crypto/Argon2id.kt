// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.crypto.v1.Argon2idKdfVersion

/**
 * Argon2id key derivation backed by the ReallyMe Rust native provider.
 *
 * Android/JVM do not provide a stable OS Argon2id primitive. The package routes
 * this memory-hard KDF to Rust so Swift, Kotlin, TypeScript/WASM, and Rust all
 * share the same versioned cost profiles and output contract.
 */
public object ReallyMeArgon2id {
    public const val DERIVED_KEY_LENGTH: Int = PrimitiveWidths.ARGON2ID_DERIVED_KEY_LENGTH
    public const val SALT_MIN_LENGTH: Int = PrimitiveWidths.ARGON2ID_SALT_MIN_LENGTH
    public const val SALT_MAX_LENGTH: Int = PrimitiveWidths.ARGON2ID_SALT_MAX_LENGTH
    public const val SECRET_MAX_LENGTH: Int = PrimitiveWidths.ARGON2ID_SECRET_MAX_LENGTH

    public fun deriveKey(kdfVersion: Argon2idKdfVersion, secret: ByteArray, salt: ByteArray): ByteArray {
        validate(kdfVersion, secret, salt)
        ReallyMeRustNativeProvider.requireLoaded()
        return try {
            requireRustNativeBytes(deriveKeyNative(kdfVersion.number, secret, salt))
        } catch (error: ReallyMeCryptoException) {
            throw error
        } catch (_: LinkageError) {
            throw ReallyMeCryptoException.ProviderFailure()
        } catch (_: RuntimeException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    @JvmStatic
    private external fun deriveKeyNative(kdfVersion: Int, secret: ByteArray, salt: ByteArray): ByteArray?

    private fun validate(kdfVersion: Argon2idKdfVersion, secret: ByteArray, salt: ByteArray) {
        if (
            (
                kdfVersion != Argon2idKdfVersion.ARGON2ID_KDF_VERSION_V1 &&
                    kdfVersion != Argon2idKdfVersion.ARGON2ID_KDF_VERSION_V2
            ) ||
            secret.size !in 1..SECRET_MAX_LENGTH ||
            salt.size !in SALT_MIN_LENGTH..SALT_MAX_LENGTH
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }
}
