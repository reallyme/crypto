// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import android.content.pm.PackageManager
import android.os.Build
import me.really.crypto.v1.CryptoPlatformKeyCapabilitiesResult
import me.really.crypto.v1.PlatformKeyAvailability
import me.really.crypto.v1.PlatformKeyAvailability.PLATFORM_KEY_AVAILABILITY_AVAILABLE
import me.really.crypto.v1.PlatformKeyAvailability.PLATFORM_KEY_AVAILABILITY_UNAVAILABLE
import me.really.crypto.v1.PlatformKeyAvailability.PLATFORM_KEY_AVAILABILITY_UNKNOWN
import me.really.crypto.v1.PlatformKeyCapabilityOperation
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_P256_ATTESTATION
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_P256_KEY_AGREEMENT
import me.really.crypto.v1.PlatformKeyCapabilityOperation.PLATFORM_KEY_CAPABILITY_OPERATION_P256_SIGNING
import me.really.crypto.v1.PlatformKeyOperationCapability
import me.really.crypto.v1.PlatformKeyProvider.PLATFORM_KEY_PROVIDER_ANDROID_KEYSTORE
import me.really.crypto.v1.PlatformKeyProviderCapability
import me.really.crypto.v1.PlatformKeySecurityLevel
import me.really.crypto.v1.PlatformKeySecurityLevel.PLATFORM_KEY_SECURITY_LEVEL_STRONGBOX
import me.really.crypto.v1.PlatformKeySecurityLevel.PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT

// Android assigns these feature versions to ECDSA plus attestation and to ECDH.
private const val KEYSTORE_SIGNING_AND_ATTESTATION_VERSION: Int = 40
private const val KEYSTORE_KEY_AGREEMENT_VERSION: Int = 100
private const val ANY_FEATURE_VERSION: Int = 0

internal fun androidPlatformKeyCapabilities(
    sdkVersion: Int,
    hasFeature: (String, Int) -> Boolean,
): CryptoPlatformKeyCapabilitiesResult {
    val strongBoxFeature =
        PackageManager.FEATURE_STRONGBOX_KEYSTORE.takeIf { sdkVersion >= Build.VERSION_CODES.P }
    return CryptoPlatformKeyCapabilitiesResult
        .newBuilder()
        .addProviders(
            platformKeyCapability(
                PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT,
                PackageManager.FEATURE_HARDWARE_KEYSTORE,
                // Devices that upgraded to Android 12 can have an unadvertised TEE.
                PLATFORM_KEY_AVAILABILITY_UNKNOWN,
                sdkVersion,
                hasFeature,
            ),
        ).addProviders(
            platformKeyCapability(
                PLATFORM_KEY_SECURITY_LEVEL_STRONGBOX,
                strongBoxFeature,
                PLATFORM_KEY_AVAILABILITY_UNAVAILABLE,
                sdkVersion,
                hasFeature,
            ),
        ).build()
}

private fun platformKeyCapability(
    securityLevel: PlatformKeySecurityLevel,
    feature: String?,
    unadvertisedHardware: PlatformKeyAvailability,
    sdkVersion: Int,
    hasFeature: (String, Int) -> Boolean,
): PlatformKeyProviderCapability {
    val hardware =
        if (feature != null && hasFeature(feature, ANY_FEATURE_VERSION)) {
            PLATFORM_KEY_AVAILABILITY_AVAILABLE
        } else {
            unadvertisedHardware
        }
    val signingAndAttestation =
        when {
            sdkVersion < Build.VERSION_CODES.S -> PLATFORM_KEY_AVAILABILITY_UNAVAILABLE
            hardware != PLATFORM_KEY_AVAILABILITY_AVAILABLE -> hardware
            feature != null && hasFeature(feature, KEYSTORE_SIGNING_AND_ATTESTATION_VERSION) ->
                PLATFORM_KEY_AVAILABILITY_AVAILABLE
            // An unversioned feature can establish hardware presence without
            // establishing which operations the device provides.
            else -> PLATFORM_KEY_AVAILABILITY_UNKNOWN
        }
    val keyAgreement =
        when {
            signingAndAttestation != PLATFORM_KEY_AVAILABILITY_AVAILABLE -> signingAndAttestation
            feature != null && hasFeature(feature, KEYSTORE_KEY_AGREEMENT_VERSION) ->
                PLATFORM_KEY_AVAILABILITY_AVAILABLE
            else -> PLATFORM_KEY_AVAILABILITY_UNAVAILABLE
        }
    val additional =
        hardwareProfiles.values.map { profile ->
            val version =
                if (securityLevel == PLATFORM_KEY_SECURITY_LEVEL_STRONGBOX) {
                    profile.strongBoxVersion
                } else {
                    profile.teeVersion
                }
            val availability =
                when {
                    sdkVersion < profile.minimumApi -> PLATFORM_KEY_AVAILABILITY_UNAVAILABLE
                    hardware != PLATFORM_KEY_AVAILABILITY_AVAILABLE -> hardware
                    // KeyMint versions for the TEE never authorize a StrongBox operation.
                    version == null || feature == null -> PLATFORM_KEY_AVAILABILITY_UNKNOWN
                    hasFeature(feature, version) -> PLATFORM_KEY_AVAILABILITY_AVAILABLE
                    else -> PLATFORM_KEY_AVAILABILITY_UNKNOWN
                }
            capability(profile.operation, availability)
        }
    return PlatformKeyProviderCapability
        .newBuilder()
        .setProvider(PLATFORM_KEY_PROVIDER_ANDROID_KEYSTORE)
        .setSecurityLevel(securityLevel)
        .setHardwareAvailability(hardware)
        .addOperations(capability(PLATFORM_KEY_CAPABILITY_OPERATION_P256_SIGNING, signingAndAttestation))
        .addOperations(capability(PLATFORM_KEY_CAPABILITY_OPERATION_P256_KEY_AGREEMENT, keyAgreement))
        .addOperations(capability(PLATFORM_KEY_CAPABILITY_OPERATION_P256_ATTESTATION, signingAndAttestation))
        .addAllOperations(additional)
        .build()
}

private fun capability(
    operation: PlatformKeyCapabilityOperation,
    availability: PlatformKeyAvailability,
): PlatformKeyOperationCapability =
    PlatformKeyOperationCapability
        .newBuilder()
        .setOperation(operation)
        .setCompiled(true)
        .setAvailability(availability)
        .build()
