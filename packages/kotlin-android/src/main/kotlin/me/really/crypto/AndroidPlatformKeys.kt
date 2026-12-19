// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.crypto.v1.CryptoPlatformKeyGetPublicKeyRequest
import me.really.crypto.v1.CryptoPlatformKeyGetPublicKeyResult
import java.security.Signature
import javax.crypto.KeyAgreement

/**
 * Non-exportable P-256 signing and ECDH keys held by Android Keystore.
 *
 * Public callers identify keys with bounded application-tag bytes. The raw tag
 * is domain-separated and hashed before it becomes a Keystore alias, and the
 * returned binary handle contains only the purpose and digest. Every private
 * operation revalidates the handle purpose and the key's hardware residency;
 * raw-key facade methods are never used as a fallback.
 */
internal object AndroidPlatformKeyProvider {
    @Synchronized
    internal fun getPublicKey(privateKeyHandle: ByteArray): ByteArray {
        requirePlatformKeyApi()
        val resolved = resolveHandle(privateKeyHandle)
        return withMappedPlatformErrors {
            val entry = privateKeyEntry(resolved.alias)
            validatePrivateKey(
                entry.privateKey,
                resolved.purpose,
                resolved.actualSecurityLevel,
            )
            compressedPublicKey(entry.certificate.publicKey)
        }
    }

    /**
     * Resolves a retained Android handle and its original compressed P-256 key.
     * The SPKI comes from this entry independently of any submitted evidence.
     * A lookup does not establish the validity or freshness of an attestation.
     */
    @Synchronized
    internal fun getPublicKey(request: CryptoPlatformKeyGetPublicKeyRequest): CryptoPlatformKeyGetPublicKeyResult {
        requirePlatformKeyApi()
        val handle = request.privateKeyHandle
        val resolved = resolvePublicKeyHandle(handle)
        return withMappedPlatformErrors {
            val entry = privateKeyEntry(resolved.alias)
            validatePrivateKey(entry.privateKey, resolved.purpose, resolved.actualSecurityLevel)
            platformPublicKeyResult(handle, entry.certificate.publicKey)
        }
    }

    @Synchronized
    internal fun actualSecurityLevel(privateKeyHandle: ByteArray): ReallyMeAndroidPlatformKeySecurityLevel {
        requirePlatformKeyApi()
        val resolved = resolveHandle(privateKeyHandle)
        return withMappedPlatformErrors {
            val entry = privateKeyEntry(resolved.alias)
            inspectPrivateKey(
                entry.privateKey,
                resolved.purpose,
                resolved.actualSecurityLevel,
            )
        }
    }

    internal fun sign(message: ByteArray, privateKeyHandle: ByteArray): ByteArray {
        val signature = newSigningOperation(privateKeyHandle)
        return withMappedPlatformErrors {
            signature.update(message)
            val encoded = signature.sign()
            if (encoded.isEmpty() || encoded.size > ReallyMeAndroidKeyLimits.SIGNATURE_DER_MAX_LENGTH) {
                encoded.fill(0)
                throw ReallyMeCryptoException.ProviderFailure()
            }
            try {
                normalizeSigningResult(encoded)
            } finally {
                encoded.fill(0)
            }
        }
    }

    /**
     * Creates an initialized signing primitive for direct use or wrapping in a
     * biometric prompt's CryptoObject. No prompt or activity is retained here.
     */
    internal fun newSigningOperation(privateKeyHandle: ByteArray): Signature {
        requirePlatformKeyApi()
        val resolved = resolveHandle(privateKeyHandle, ReallyMeAndroidPlatformKeyPurpose.SIGNING)
        return synchronized(AndroidPlatformKeyProvider) {
            withMappedPlatformErrors {
                val privateKey = privateKeyEntry(resolved.alias).privateKey
                validatePrivateKey(
                    privateKey,
                    ReallyMeAndroidPlatformKeyPurpose.SIGNING,
                    resolved.actualSecurityLevel,
                    expectedAlias = resolved.alias,
                )
                Signature.getInstance(ECDSA_SHA256_ALGORITHM).apply {
                    initSign(privateKey)
                }
            }
        }
    }

    /**
     * Normalizes a signature completed through [newSigningOperation] after a
     * biometric prompt or another caller-managed Android Keystore flow.
     */
    internal fun normalizeSigningResult(signature: ByteArray): ByteArray =
        ReallyMeP256Ecdsa.normalizeDerSignatureLowS(signature)

    internal fun verify(signature: ByteArray, message: ByteArray, publicKey: ByteArray) {
        ReallyMeP256Ecdsa.verify(signature, message, publicKey)
    }

    internal fun deriveSharedSecret(peerPublicKey: ByteArray, privateKeyHandle: ByteArray): ByteArray {
        val agreement = newKeyAgreementOperation(privateKeyHandle)
        return completeKeyAgreementOperation(agreement, peerPublicKey)
    }

    /**
     * Completes one initialized, optionally biometric-authorized ECDH operation.
     *
     * Android requires the actual [KeyAgreement] object to cross the
     * `BiometricPrompt.CryptoObject` boundary. Completion returns here so peer
     * SEC1 validation, platform-key conversion, ECDH, and output bounds remain
     * owned by ReallyMe Crypto instead of being copied into each SDK.
     */
    internal fun completeKeyAgreementOperation(agreement: KeyAgreement, peerPublicKey: ByteArray): ByteArray {
        // Only an Android Keystore operation can carry the non-exportable key
        // across BiometricPrompt. A software JCA agreement is not equivalent.
        if (agreement.provider.name != ANDROID_KEYSTORE) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val peer = decodeCompressedPublicKey(peerPublicKey)
        return withMappedPlatformErrors {
            agreement.doPhase(peer, true)
            val secret = agreement.generateSecret()
            var zeroCheckAcc = 0
            for (value in secret) {
                zeroCheckAcc = zeroCheckAcc or (value.toInt() and 0xff)
            }
            if (secret.size != ReallyMeAndroidKeyLimits.SHARED_SECRET_LENGTH || zeroCheckAcc == 0) {
                secret.fill(0)
                throw ReallyMeCryptoException.ProviderFailure()
            }
            secret
        }
    }

    /**
     * Creates an initialized ECDH primitive suitable for a biometric prompt's
     * CryptoObject.
     *
     * Prefer [deriveSharedSecret] outside that prompt flow. This low-level JCA
     * object cannot enforce the SDK's compressed peer-key validation once it is
     * returned to the caller.
     */
    internal fun newKeyAgreementOperation(privateKeyHandle: ByteArray): KeyAgreement {
        requirePlatformKeyApi()
        val resolved =
            resolveHandle(
                privateKeyHandle,
                ReallyMeAndroidPlatformKeyPurpose.KEY_AGREEMENT,
            )
        return synchronized(AndroidPlatformKeyProvider) {
            withMappedPlatformErrors {
                val privateKey = privateKeyEntry(resolved.alias).privateKey
                validatePrivateKey(
                    privateKey,
                    ReallyMeAndroidPlatformKeyPurpose.KEY_AGREEMENT,
                    resolved.actualSecurityLevel,
                    expectedAlias = resolved.alias,
                )
                KeyAgreement.getInstance(ECDH_ALGORITHM, ANDROID_KEYSTORE).apply {
                    init(privateKey)
                }
            }
        }
    }

    @Synchronized
    internal fun deleteKey(privateKeyHandle: ByteArray) {
        requirePlatformKeyApi()
        val resolved = resolveHandle(privateKeyHandle)
        withMappedPlatformErrors {
            val store = loadKeyStore()
            if (store.containsAlias(resolved.alias)) {
                store.deleteEntry(resolved.alias)
            }
        }
    }

    /**
     * Returns the provider certificate chain created with the generation-time
     * attestation challenge. Callers must validate the chain, challenge, root,
     * revocation state, and authorization extension in their trust domain.
     */
    @Synchronized
    internal fun attest(privateKeyHandle: ByteArray): ReallyMeAndroidPlatformKeyAttestation {
        requirePlatformKeyApi()
        val resolved = resolveHandle(privateKeyHandle)
        return withMappedPlatformErrors {
            val entry = privateKeyEntry(resolved.alias)
            val actualSecurityLevel =
                inspectPrivateKey(
                    entry.privateKey,
                    resolved.purpose,
                    resolved.actualSecurityLevel,
                )
            // A second alias lookup could observe a replacement key.
            val chain =
                entry.certificateChain
                    ?.map { certificate -> certificate.encoded }
                    ?.takeIf { certificates -> certificates.isNotEmpty() }
                    ?: throw ReallyMeCryptoException.ProviderFailure()
            ReallyMeAndroidPlatformKeyAttestation(actualSecurityLevel, chain)
        }
    }
}
