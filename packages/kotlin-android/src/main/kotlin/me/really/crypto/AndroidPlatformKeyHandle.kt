// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

internal const val HANDLE_VERSION: Byte = 1
private const val HANDLE_VERSION_OFFSET: Int = 4
private const val HANDLE_PURPOSE_OFFSET: Int = HANDLE_VERSION_OFFSET + 1
private const val HANDLE_SECURITY_LEVEL_OFFSET: Int = HANDLE_PURPOSE_OFFSET + 1
private const val HANDLE_DIGEST_OFFSET: Int = HANDLE_SECURITY_LEVEL_OFFSET + 1
internal const val DIGEST_LENGTH: Int = 32
internal const val HANDLE_LENGTH: Int = HANDLE_DIGEST_OFFSET + DIGEST_LENGTH
internal const val ALIAS_PREFIX: String = "me.really.crypto.platform-key.v1"
private val handleMagic: ByteArray = byteArrayOf(0x52, 0x4d, 0x41, 0x4b)
private val aliasDomain: ByteArray =
    "me.really.crypto.android-platform-key.v1".toByteArray(Charsets.US_ASCII)

internal fun applicationTagDigest(applicationTag: ByteArray, purpose: ReallyMeAndroidPlatformKeyPurpose): ByteArray =
    java.security.MessageDigest.getInstance("SHA-256").run {
        update(aliasDomain)
        update(0.toByte())
        update(purpose.handleCode)
        digest(applicationTag)
    }

internal fun encodeHandle(
    digest: ByteArray,
    purpose: ReallyMeAndroidPlatformKeyPurpose,
    actualSecurityLevel: ReallyMeAndroidPlatformKeySecurityLevel,
): ByteArray {
    if (digest.size != DIGEST_LENGTH) {
        throw ReallyMeCryptoException.ProviderFailure()
    }
    val handle = ByteArray(HANDLE_LENGTH)
    System.arraycopy(handleMagic, 0, handle, 0, handleMagic.size)
    handle[HANDLE_VERSION_OFFSET] = HANDLE_VERSION
    handle[HANDLE_PURPOSE_OFFSET] = purpose.handleCode
    handle[HANDLE_SECURITY_LEVEL_OFFSET] = actualSecurityLevel.handleCode
    System.arraycopy(digest, 0, handle, HANDLE_DIGEST_OFFSET, digest.size)
    return handle
}

internal fun resolveHandle(
    privateKeyHandle: ByteArray,
    expectedPurpose: ReallyMeAndroidPlatformKeyPurpose? = null,
): ResolvedHandle {
    if (privateKeyHandle.size != HANDLE_LENGTH ||
        !privateKeyHandle.copyOfRange(0, handleMagic.size).contentEquals(handleMagic) ||
        privateKeyHandle[HANDLE_VERSION_OFFSET] != HANDLE_VERSION
    ) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    val purpose = purposeFromCode(privateKeyHandle[HANDLE_PURPOSE_OFFSET])
    val actualSecurityLevel =
        securityLevelFromCode(
            privateKeyHandle[HANDLE_SECURITY_LEVEL_OFFSET],
        )
    if (expectedPurpose != null && purpose != expectedPurpose) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    val digest = privateKeyHandle.copyOfRange(HANDLE_DIGEST_OFFSET, HANDLE_LENGTH)
    return try {
        ResolvedHandle(aliasFor(digest, purpose), purpose, actualSecurityLevel)
    } finally {
        digest.fill(0)
    }
}

internal fun aliasSuffix(digest: ByteArray): String {
    if (digest.size != DIGEST_LENGTH) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    val alphabet = "0123456789abcdef"
    val encoded = CharArray(digest.size * 2)
    digest.forEachIndexed { index, byte ->
        val value = byte.toInt() and 0xff
        encoded[index * 2] = alphabet[value ushr 4]
        encoded[index * 2 + 1] = alphabet[value and 0x0f]
    }
    return String(encoded)
}

internal fun aliasFor(digest: ByteArray, purpose: ReallyMeAndroidPlatformKeyPurpose): String {
    val purposeLabel =
        when (purpose) {
            ReallyMeAndroidPlatformKeyPurpose.SIGNING -> "signing"
            ReallyMeAndroidPlatformKeyPurpose.KEY_AGREEMENT -> "agreement"
        }
    return "$ALIAS_PREFIX.$purposeLabel.${aliasSuffix(digest)}"
}
