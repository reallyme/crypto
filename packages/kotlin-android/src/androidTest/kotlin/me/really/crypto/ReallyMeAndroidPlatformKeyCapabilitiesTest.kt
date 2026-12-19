// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import android.content.pm.PackageManager
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import me.really.crypto.v1.CryptoPlatformKeyCapabilitiesResult
import me.really.crypto.v1.PlatformKeyAvailability.PLATFORM_KEY_AVAILABILITY_AVAILABLE
import me.really.crypto.v1.PlatformKeyAvailability.PLATFORM_KEY_AVAILABILITY_UNAVAILABLE
import me.really.crypto.v1.PlatformKeyAvailability.PLATFORM_KEY_AVAILABILITY_UNKNOWN
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_P256_ATTESTATION
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_P256_KEY_AGREEMENT
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_P256_SIGNING
import me.really.crypto.v1.PlatformKeyProvider.PLATFORM_KEY_PROVIDER_ANDROID_KEYSTORE
import me.really.crypto.v1.PlatformKeySecurityLevel.PLATFORM_KEY_SECURITY_LEVEL_STRONGBOX
import me.really.crypto.v1.PlatformKeySecurityLevel.PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ReallyMeAndroidPlatformKeyCapabilitiesTest {
    @Test
    fun versionedHardwareAdvertisesOperationsIndependentlyForTeeAndStrongBox() {
        val result =
            androidPlatformKeyCapabilities(Build.VERSION_CODES.S) { feature, minimumVersion ->
                when (feature) {
                    PackageManager.FEATURE_HARDWARE_KEYSTORE -> minimumVersion <= 100
                    PackageManager.FEATURE_STRONGBOX_KEYSTORE -> minimumVersion <= 41
                    else -> false
                }
            }
        val (tee, strongBox) = result.providersList
        assertEquals(PLATFORM_KEY_AVAILABILITY_AVAILABLE, tee.hardwareAvailability)
        assertEquals(PLATFORM_KEY_AVAILABILITY_AVAILABLE, strongBox.hardwareAvailability)
        assertTrue(tee.operationsList.take(3).all { it.availability == PLATFORM_KEY_AVAILABILITY_AVAILABLE })
        assertEquals(
            listOf(
                PLATFORM_KEY_AVAILABILITY_AVAILABLE,
                PLATFORM_KEY_AVAILABILITY_UNAVAILABLE,
                PLATFORM_KEY_AVAILABILITY_AVAILABLE,
            ),
            strongBox.operationsList.take(3).map { it.availability },
        )
    }

    @Test
    fun missingTeeMetadataAndUnversionedStrongBoxDoNotImplyOperationSupport() {
        val result =
            androidPlatformKeyCapabilities(Build.VERSION_CODES.S) { feature, minimumVersion ->
                feature == PackageManager.FEATURE_STRONGBOX_KEYSTORE && minimumVersion == 0
            }
        val (tee, strongBox) = result.providersList
        assertEquals(PLATFORM_KEY_AVAILABILITY_UNKNOWN, tee.hardwareAvailability)
        assertEquals(PLATFORM_KEY_AVAILABILITY_AVAILABLE, strongBox.hardwareAvailability)
        val operations = result.providersList.flatMap { it.operationsList }
        assertTrue(
            operations.all {
                val api = hardwareProfiles[it.operation]?.minimumApi ?: Build.VERSION_CODES.S
                it.availability ==
                    if (api >
                        Build.VERSION_CODES.S
                    ) {
                        PLATFORM_KEY_AVAILABILITY_UNAVAILABLE
                    } else {
                        PLATFORM_KEY_AVAILABILITY_UNKNOWN
                    }
            },
        )
    }

    @Test
    fun teePqFeaturesNeverAuthorizeStrongBox() {
        for (version in listOf(400, 500, 600)) {
            val (tee, strongBox) =
                androidPlatformKeyCapabilities(37) { feature, minimum ->
                    feature == PackageManager.FEATURE_STRONGBOX_KEYSTORE || minimum <= version
                }.providersList
            val available = PLATFORM_KEY_AVAILABILITY_AVAILABLE
            val unknown = PLATFORM_KEY_AVAILABILITY_UNKNOWN
            val large = if (version >= 500) available else unknown
            assertEquals(
                listOf(if (version >= 600) available else unknown, large, large),
                tee.operationsList
                    .drop(3)
                    .take(3)
                    .map { it.availability },
            )
            assertEquals(
                List(3) { unknown },
                strongBox.operationsList
                    .drop(3)
                    .take(3)
                    .map { it.availability },
            )
            assertTrue(strongBox.operationsList.takeLast(5).all { it.availability == available })
        }
    }

    @Test
    fun oldAndroidReportsCompiledOperationsButCannotUseThePlatformKeyApi() {
        val featureReads = mutableListOf<String>()
        val result =
            androidPlatformKeyCapabilities(Build.VERSION_CODES.O) { feature, _ ->
                featureReads.add(feature)
                true
            }
        val (tee, strongBox) = result.providersList
        assertEquals(listOf(PackageManager.FEATURE_HARDWARE_KEYSTORE), featureReads)
        assertEquals(PLATFORM_KEY_AVAILABILITY_AVAILABLE, tee.hardwareAvailability)
        assertEquals(PLATFORM_KEY_AVAILABILITY_UNAVAILABLE, strongBox.hardwareAvailability)
        for (operation in result.providersList.flatMap { it.operationsList }) {
            assertTrue(operation.compiled)
            assertEquals(PLATFORM_KEY_AVAILABILITY_UNAVAILABLE, operation.availability)
        }
    }

    @Test
    fun nativeProbeReadsTheCurrentPackageManagerAndRoundTripsThroughTheGeneratedContract() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val packageManager = context.packageManager
        val result = ReallyMeAndroidPlatformKeys.getCapabilities(context)
        assertEquals(result, CryptoPlatformKeyCapabilitiesResult.parseFrom(result.toByteArray()))
        assertEquals(
            listOf(
                PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT,
                PLATFORM_KEY_SECURITY_LEVEL_STRONGBOX,
            ),
            result.providersList.map { it.securityLevel },
        )
        val (tee, strongBox) = result.providersList
        assertEquals(
            if (packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE)) {
                PLATFORM_KEY_AVAILABILITY_AVAILABLE
            } else {
                PLATFORM_KEY_AVAILABILITY_UNKNOWN
            },
            tee.hardwareAvailability,
        )
        assertEquals(
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            ) {
                PLATFORM_KEY_AVAILABILITY_AVAILABLE
            } else {
                PLATFORM_KEY_AVAILABILITY_UNAVAILABLE
            },
            strongBox.hardwareAvailability,
        )
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            val operations = result.providersList.flatMap { it.operationsList }
            assertTrue(operations.all { it.availability == PLATFORM_KEY_AVAILABILITY_UNAVAILABLE })
        } else if (packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 100)) {
            assertTrue(tee.operationsList.take(3).all { it.availability == PLATFORM_KEY_AVAILABILITY_AVAILABLE })
        }
        for (provider in result.providersList) {
            assertEquals(PLATFORM_KEY_PROVIDER_ANDROID_KEYSTORE, provider.provider)
            assertEquals(
                listOf(
                    PLATFORM_KEY_CAPABILITY_OPERATION_P256_SIGNING,
                    PLATFORM_KEY_CAPABILITY_OPERATION_P256_KEY_AGREEMENT,
                    PLATFORM_KEY_CAPABILITY_OPERATION_P256_ATTESTATION,
                ) + hardwareProfiles.keys,
                provider.operationsList.map { it.operation },
            )
            assertTrue(provider.operationsList.all { it.compiled })
        }
    }
}
