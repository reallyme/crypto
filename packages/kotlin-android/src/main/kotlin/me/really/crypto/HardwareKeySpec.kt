// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import android.annotation.TargetApi
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import me.really.crypto.v1.PlatformKeyCapabilityOperation
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_AES_128_GCM
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_AES_256_GCM
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_HMAC_SHA256
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_ML_DSA_44_SIGNING
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_ML_DSA_65_SIGNING
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_ML_DSA_87_SIGNING
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_RSA_2048_OAEP_SHA256_DECRYPTION
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_RSA_2048_PSS_SHA256_SIGNING
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers

private const val RSA_BITS = 2048
private const val HMAC_BITS = 256
private const val AES_SHORT_BITS = 128
private const val AES_LONG_BITS = 256

internal class HardwareKeySpec(
    val algorithm: String,
    val purposes: Int,
    val bits: Int? = null,
    val signatureOid: ASN1ObjectIdentifier? = null,
) {
    @TargetApi(31)
    fun parameters(alias: String, policy: ReallyMeAndroidPlatformKeyPolicy): KeyGenParameterSpec {
        validateHardwarePolicy(
            policy,
            purposes == KeyProperties.PURPOSE_SIGN && algorithm != KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
        )
        val builder = KeyGenParameterSpec.Builder(alias, purposes)
        if (bits != null) builder.setKeySize(bits)
        when (algorithm) {
            KeyProperties.KEY_ALGORITHM_AES -> {
                builder.setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                builder.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                builder.setRandomizedEncryptionRequired(true)
            }
            KeyProperties.KEY_ALGORITHM_RSA -> {
                builder.setDigests(KeyProperties.DIGEST_SHA256)
                if (purposes == KeyProperties.PURPOSE_SIGN) {
                    builder.setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PSS)
                } else {
                    if (Build.VERSION.SDK_INT < 35) throw ReallyMeCryptoException.UnsupportedPlatform()
                    builder.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                    builder.setMgf1Digests(KeyProperties.DIGEST_SHA256)
                }
            }
            KeyProperties.KEY_ALGORITHM_HMAC_SHA256 -> builder.setDigests(KeyProperties.DIGEST_SHA256)
            // The exact ML-DSA parameter set is selected by the generator name.
            else -> if (signatureOid == null) throw ReallyMeCryptoException.UnsupportedAlgorithm()
        }
        return applyHardwarePolicy(builder, policy)
    }
}

internal fun hardwareKeySpec(operation: PlatformKeyCapabilityOperation): HardwareKeySpec {
    val profile = hardwareProfiles[operation] ?: throw ReallyMeCryptoException.UnsupportedAlgorithm()
    if (Build.VERSION.SDK_INT < profile.minimumApi) throw ReallyMeCryptoException.UnsupportedPlatform()
    val sign = KeyProperties.PURPOSE_SIGN
    val aead = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
    return when (operation) {
        PLATFORM_KEY_CAPABILITY_OPERATION_ML_DSA_44_SIGNING ->
            HardwareKeySpec("ML-DSA-44", sign, signatureOid = NISTObjectIdentifiers.id_ml_dsa_44)
        PLATFORM_KEY_CAPABILITY_OPERATION_ML_DSA_65_SIGNING ->
            HardwareKeySpec("ML-DSA-65", sign, signatureOid = NISTObjectIdentifiers.id_ml_dsa_65)
        PLATFORM_KEY_CAPABILITY_OPERATION_ML_DSA_87_SIGNING ->
            HardwareKeySpec("ML-DSA-87", sign, signatureOid = NISTObjectIdentifiers.id_ml_dsa_87)
        PLATFORM_KEY_CAPABILITY_OPERATION_AES_128_GCM ->
            HardwareKeySpec(KeyProperties.KEY_ALGORITHM_AES, aead, AES_SHORT_BITS)
        PLATFORM_KEY_CAPABILITY_OPERATION_AES_256_GCM ->
            HardwareKeySpec(KeyProperties.KEY_ALGORITHM_AES, aead, AES_LONG_BITS)
        PLATFORM_KEY_CAPABILITY_OPERATION_HMAC_SHA256 ->
            HardwareKeySpec(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, sign, HMAC_BITS)
        PLATFORM_KEY_CAPABILITY_OPERATION_RSA_2048_PSS_SHA256_SIGNING ->
            HardwareKeySpec(KeyProperties.KEY_ALGORITHM_RSA, sign, RSA_BITS)
        PLATFORM_KEY_CAPABILITY_OPERATION_RSA_2048_OAEP_SHA256_DECRYPTION ->
            HardwareKeySpec(KeyProperties.KEY_ALGORITHM_RSA, KeyProperties.PURPOSE_DECRYPT, RSA_BITS)
        else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()
    }
}
