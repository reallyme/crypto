// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import android.annotation.TargetApi
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import me.really.crypto.v1.PlatformKeyCapabilityOperation
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import java.security.Key
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

private val hardwareStoreLock = Any()

// Separate every purpose and requested level, including when the caller
// deliberately reuses an application tag across the TEE and StrongBox.
private fun hardwareAlias(
    operation: PlatformKeyCapabilityOperation,
    tag: ByteArray,
    level: ReallyMeAndroidPlatformKeySecurityLevel,
): String {
    validateApplicationTag(tag)
    val digest = MessageDigest.getInstance("SHA-256").digest(tag)
    try {
        val suffix = aliasSuffix(digest)
        return "me.really.crypto.hardware.v1.${operation.number}.${level.handleCode}.$suffix"
    } finally {
        digest.fill(0)
    }
}

@TargetApi(31)
private fun checkHardware(
    key: Key,
    alias: String,
    spec: HardwareKeySpec,
    level: ReallyMeAndroidPlatformKeySecurityLevel,
) {
    requireNonExportable(key)
    val info =
        when (key) {
            is PrivateKey ->
                KeyFactory
                    .getInstance(key.algorithm, ANDROID_KEYSTORE)
                    .getKeySpec(key, KeyInfo::class.java)
            is SecretKey ->
                SecretKeyFactory
                    .getInstance(key.algorithm, ANDROID_KEYSTORE)
                    .getKeySpec(key, KeyInfo::class.java) as? KeyInfo
            else -> null
        } ?: throw ReallyMeCryptoException.HardwareRejectedKey()
    if (exactHardwareSecurityLevel(info) != level ||
        info.origin != KeyProperties.ORIGIN_GENERATED ||
        info.keystoreAlias != alias || info.purposes != spec.purposes ||
        (spec.bits != null && info.keySize != spec.bits) ||
        (spec.signatureOid == null && !key.algorithm.equals(spec.algorithm, ignoreCase = true))
    ) {
        throw ReallyMeCryptoException.HardwareRejectedKey()
    }
    when (spec.algorithm) {
        KeyProperties.KEY_ALGORITHM_AES -> {
            if (!info.blockModes.contentEquals(arrayOf(KeyProperties.BLOCK_MODE_GCM)) ||
                !info.encryptionPaddings.contentEquals(arrayOf(KeyProperties.ENCRYPTION_PADDING_NONE))
            ) {
                throw ReallyMeCryptoException.HardwareRejectedKey()
            }
        }
        KeyProperties.KEY_ALGORITHM_HMAC_SHA256 -> {
            if (!info.digests.contentEquals(arrayOf(KeyProperties.DIGEST_SHA256))) {
                throw ReallyMeCryptoException.HardwareRejectedKey()
            }
        }
        KeyProperties.KEY_ALGORITHM_RSA -> {
            val valid =
                if (spec.purposes == KeyProperties.PURPOSE_SIGN) {
                    info.signaturePaddings.contentEquals(arrayOf(KeyProperties.SIGNATURE_PADDING_RSA_PSS))
                } else {
                    info.encryptionPaddings.contentEquals(arrayOf(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP))
                }
            if (!valid || !info.digests.contentEquals(arrayOf(KeyProperties.DIGEST_SHA256))) {
                throw ReallyMeCryptoException.HardwareRejectedKey()
            }
        }
    }
}

private fun checkedPair(
    pair: KeyPair,
    alias: String,
    spec: HardwareKeySpec,
    level: ReallyMeAndroidPlatformKeySecurityLevel,
): KeyPair {
    checkHardware(pair.private, alias, spec, level)
    // A family name alone cannot distinguish ML-DSA parameter sets.
    if (spec.signatureOid != null &&
        SubjectPublicKeyInfo.getInstance(pair.public.encoded).algorithm.algorithm != spec.signatureOid
    ) {
        throw ReallyMeCryptoException.HardwareRejectedKey()
    }
    return pair
}

private inline fun <T> withEntry(
    operation: PlatformKeyCapabilityOperation,
    tag: ByteArray,
    level: ReallyMeAndroidPlatformKeySecurityLevel,
    action: (KeyStore, String, HardwareKeySpec) -> T,
): T =
    withMappedPlatformErrors {
        requirePlatformKeyApi()
        val spec = hardwareKeySpec(operation)
        val alias = hardwareAlias(operation, tag, level)
        synchronized(hardwareStoreLock) {
            action(loadKeyStore(), alias, spec)
        }
    }

private inline fun <T> createEntry(store: KeyStore, alias: String, generate: () -> T): T {
    if (store.containsAlias(alias)) throw ReallyMeCryptoException.PlatformKeyAlreadyExists()
    var accepted = false
    try {
        val result = generate()
        accepted = true
        return result
    } finally {
        // A provider may persist a key before failing the final hardware check.
        if (!accepted) bestEffortDelete(alias)
    }
}

internal fun generateHardwareKeyPair(
    operation: PlatformKeyCapabilityOperation,
    tag: ByteArray,
    policy: ReallyMeAndroidPlatformKeyPolicy,
): KeyPair =
    withEntry(operation, tag, policy.requestedSecurityLevel) { store, alias, spec ->
        val generator = KeyPairGenerator.getInstance(spec.algorithm, ANDROID_KEYSTORE)
        generator.initialize(spec.parameters(alias, policy))
        createEntry(store, alias) {
            checkedPair(generator.generateKeyPair(), alias, spec, policy.requestedSecurityLevel)
        }
    }

internal fun generateHardwareSecretKey(
    operation: PlatformKeyCapabilityOperation,
    tag: ByteArray,
    policy: ReallyMeAndroidPlatformKeyPolicy,
): SecretKey =
    withEntry(operation, tag, policy.requestedSecurityLevel) { store, alias, spec ->
        if (policy.attestationChallenge != null) throw ReallyMeCryptoException.InvalidInput()
        val generator = KeyGenerator.getInstance(spec.algorithm, ANDROID_KEYSTORE)
        generator.init(spec.parameters(alias, policy))
        createEntry(store, alias) {
            generator.generateKey().also { checkHardware(it, alias, spec, policy.requestedSecurityLevel) }
        }
    }

internal fun loadHardwareKeyPair(
    operation: PlatformKeyCapabilityOperation,
    tag: ByteArray,
    level: ReallyMeAndroidPlatformKeySecurityLevel,
): KeyPair =
    withEntry(operation, tag, level) { store, alias, spec ->
        val entry =
            store.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                ?: throw ReallyMeCryptoException.PlatformKeyNotFound()
        checkedPair(KeyPair(entry.certificate.publicKey, entry.privateKey), alias, spec, level)
    }

internal fun loadHardwareSecretKey(
    operation: PlatformKeyCapabilityOperation,
    tag: ByteArray,
    level: ReallyMeAndroidPlatformKeySecurityLevel,
): SecretKey =
    withEntry(operation, tag, level) { store, alias, spec ->
        val key = store.getKey(alias, null) as? SecretKey ?: throw ReallyMeCryptoException.PlatformKeyNotFound()
        checkHardware(key, alias, spec, level)
        key
    }

internal fun deleteHardwareKey(
    operation: PlatformKeyCapabilityOperation,
    tag: ByteArray,
    level: ReallyMeAndroidPlatformKeySecurityLevel,
): Unit =
    withEntry(operation, tag, level) { store, alias, _ ->
        store.deleteEntry(alias)
    }
