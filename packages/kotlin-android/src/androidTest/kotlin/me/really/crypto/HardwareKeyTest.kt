// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import android.content.pm.PackageManager
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

@RunWith(AndroidJUnit4::class)
class HardwareKeyTest {
    private val keys = ReallyMeAndroidHardwareKeys
    private val tag = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private val message = byteArrayOf(1, 2, 3)
    private val strongBox = ReallyMeAndroidPlatformKeySecurityLevel.STRONGBOX
    private val tee = ReallyMeAndroidPlatformKeySecurityLevel.TRUSTED_ENVIRONMENT
    private val features = InstrumentationRegistry.getInstrumentation().targetContext.packageManager

    private fun requireStrongBox(version: Int) {
        assumeTrue(Build.VERSION.SDK_INT >= 31)
        assumeTrue(features.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, version))
    }

    private fun verify(pair: KeyPair, algorithm: String) {
        assertNull(pair.private.encoded)
        val signer = Signature.getInstance(algorithm)
        signer.initSign(pair.private)
        signer.update(message)
        val signature = signer.sign()
        val verifier = Signature.getInstance(algorithm)
        verifier.initVerify(pair.public)
        verifier.update(message)
        assertTrue(verifier.verify(signature))
        verifier.update(byteArrayOf(0))
        assertFalse(verifier.verify(signature))
    }

    @Test
    fun strongBoxSecretKeysAreNonExportableAndIsolated() {
        requireStrongBox(40)
        val policy = ReallyMeAndroidPlatformKeyPolicy(strongBox)
        for (bits in listOf(128, 256)) {
            val key = if (bits == 128) keys.generateAes128Gcm(tag, policy) else keys.generateAes256Gcm(tag, policy)
            try {
                assertNull(key.encoded)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, key)
                val ciphertext = cipher.doFinal(message)
                val parameters = GCMParameterSpec(128, cipher.iv)
                val stored = if (bits == 128) keys.loadAes128Gcm(tag, strongBox) else keys.loadAes256Gcm(tag, strongBox)
                cipher.init(Cipher.DECRYPT_MODE, stored, parameters)
                assertArrayEquals(message, cipher.doFinal(ciphertext))
            } finally {
                if (bits == 128) keys.deleteAes128Gcm(tag, strongBox) else keys.deleteAes256Gcm(tag, strongBox)
            }
        }
        val macKey = keys.generateHmacSha256(tag, policy)
        try {
            assertNull(macKey.encoded)
            assertThrows(ReallyMeCryptoException.PlatformKeyAlreadyExists::class.java) {
                keys.generateHmacSha256(tag, policy)
            }
            assertThrows(ReallyMeCryptoException.PlatformKeyNotFound::class.java) {
                keys.loadHmacSha256(tag, tee)
            }
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(macKey)
            val expected = mac.doFinal(message)
            mac.init(keys.loadHmacSha256(tag, strongBox))
            assertArrayEquals(expected, mac.doFinal(message))
        } finally {
            keys.deleteHmacSha256(tag, strongBox)
        }
        assertThrows(ReallyMeCryptoException.PlatformKeyNotFound::class.java) {
            keys.loadHmacSha256(tag, strongBox)
        }
    }

    @Test
    fun strongBoxPss() {
        requireStrongBox(40)
        keys.generateRsa2048PssSha256Signing(tag, ReallyMeAndroidPlatformKeyPolicy(strongBox))
        try {
            verify(keys.loadRsa2048PssSha256Signing(tag, strongBox), "SHA256withRSA/PSS")
        } finally {
            keys.deleteRsa2048PssSha256Signing(tag, strongBox)
        }
    }

    @Test
    fun strongBoxOaepUsesSha256ForBothDigests() {
        assumeTrue(Build.VERSION.SDK_INT >= 35)
        requireStrongBox(400)
        val pair = keys.generateRsa2048OaepSha256Decryption(tag, ReallyMeAndroidPlatformKeyPolicy(strongBox))
        try {
            val params = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
            val cipher = Cipher.getInstance("RSA/ECB/OAEPPadding")
            cipher.init(Cipher.ENCRYPT_MODE, pair.public, params)
            val ciphertext = cipher.doFinal(message)
            val decrypt = Cipher.getInstance("RSA/ECB/OAEPPadding")
            decrypt.init(Cipher.DECRYPT_MODE, keys.loadRsa2048OaepSha256Decryption(tag, strongBox).private, params)
            assertArrayEquals(message, decrypt.doFinal(ciphertext))
        } finally {
            keys.deleteRsa2048OaepSha256Decryption(tag, strongBox)
        }
    }

    @Test
    fun keyMintSignatures() {
        assumeTrue(Build.VERSION.SDK_INT >= 37)
        assumeTrue(features.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 500))
        val policy = ReallyMeAndroidPlatformKeyPolicy(tee)
        keys.generateMlDsa65Signing(tag, policy)
        try {
            verify(keys.loadMlDsa65Signing(tag, tee), "ML-DSA-65")
        } finally {
            keys.deleteMlDsa65Signing(tag, tee)
        }
        keys.generateMlDsa87Signing(tag, policy)
        try {
            verify(keys.loadMlDsa87Signing(tag, tee), "ML-DSA-87")
        } finally {
            keys.deleteMlDsa87Signing(tag, tee)
        }
        if (features.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 600)) {
            keys.generateMlDsa44Signing(tag, policy)
            try {
                verify(keys.loadMlDsa44Signing(tag, tee), "ML-DSA-44")
            } finally {
                keys.deleteMlDsa44Signing(tag, tee)
            }
        }
    }
}
