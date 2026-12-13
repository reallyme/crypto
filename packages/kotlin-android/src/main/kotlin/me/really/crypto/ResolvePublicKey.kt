// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.crypto.v1.CryptoPlatformPrivateKeyHandle
import me.really.crypto.v1.KeyAgreementAlgorithm.KEY_AGREEMENT_ALGORITHM_P256_ECDH
import me.really.crypto.v1.PlatformKeyProvider.PLATFORM_KEY_PROVIDER_ANDROID_KEYSTORE
import me.really.crypto.v1.PlatformKeyPurpose.PLATFORM_KEY_PURPOSE_KEY_AGREEMENT
import me.really.crypto.v1.PlatformKeyPurpose.PLATFORM_KEY_PURPOSE_SIGNING
import me.really.crypto.v1.PlatformKeySecurityLevel.PLATFORM_KEY_SECURITY_LEVEL_STRONGBOX
import me.really.crypto.v1.PlatformKeySecurityLevel.PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT
import me.really.crypto.v1.SignatureAlgorithm.SIGNATURE_ALGORITHM_ECDSA_P256_SHA256

internal fun resolvePublicKeyHandle(handle: CryptoPlatformPrivateKeyHandle): ResolvedHandle {
    if (handle.provider != PLATFORM_KEY_PROVIDER_ANDROID_KEYSTORE ||
        handle.opaqueHandle.size() != HANDLE_LENGTH ||
        handle.publicKey.size() != ReallyMeAndroidPlatformKeys.COMPRESSED_PUBLIC_KEY_LENGTH
    ) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    val purpose =
        when {
            handle.purpose == PLATFORM_KEY_PURPOSE_SIGNING &&
                handle.algorithm.signature == SIGNATURE_ALGORITHM_ECDSA_P256_SHA256 ->
                ReallyMeAndroidPlatformKeyPurpose.SIGNING
            handle.purpose == PLATFORM_KEY_PURPOSE_KEY_AGREEMENT &&
                handle.algorithm.keyAgreement == KEY_AGREEMENT_ALGORITHM_P256_ECDH ->
                ReallyMeAndroidPlatformKeyPurpose.KEY_AGREEMENT
            else -> throw ReallyMeCryptoException.InvalidInput()
        }
    val bytes = handle.opaqueHandle.toByteArray()
    val resolved =
        try {
            resolveHandle(bytes, purpose)
        } finally {
            bytes.fill(0)
        }
    val level =
        when (resolved.actualSecurityLevel) {
            ReallyMeAndroidPlatformKeySecurityLevel.STRONGBOX -> PLATFORM_KEY_SECURITY_LEVEL_STRONGBOX
            ReallyMeAndroidPlatformKeySecurityLevel.TRUSTED_ENVIRONMENT ->
                PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT
        }
    val requested = handle.requestedSecurityLevel
    val permitted = requested == level || requested == PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT
    if (handle.actualSecurityLevel != level || !permitted) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    return resolved
}
