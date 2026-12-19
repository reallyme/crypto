// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import org.bouncycastle.asn1.pkcs.RSAPublicKey
import java.security.GeneralSecurityException
import java.security.PublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.security.spec.RSAPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.security.interfaces.RSAPublicKey as JcaRsaPublicKey

/**
 * RSA signature verification through the bundled, pinned BouncyCastle provider.
 *
 * RSA is verification-only in this SDK. The route exists for X.509, eMRTD
 * passive authentication, and historical document verification; adding RSA
 * signing would require a separate key-residency and padding-policy review. Pinning the provider
 * prevents ambient JCA provider order from changing PSS or key-parsing
 * semantics across Android and JVM deployments.
 */
internal object RsaVerification {
    internal fun verify(
        algorithm: ReallyMeSignatureAlgorithm,
        signature: ByteArray,
        message: ByteArray,
        publicKeyDer: ByteArray,
        publicKeyEncoding: ReallyMeRsaPublicKeyDerEncoding,
    ) {
        if (signature.isEmpty() || signature.size > RsaLimits.SIGNATURE_MAX_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val publicKey = parsePublicKey(publicKeyDer, publicKeyEncoding)
        val pkcs1v15 = pkcs1v15Suite(algorithm)
        if (pkcs1v15 != null) {
            verifyPkcs1v15(pkcs1v15, signature, message, publicKey)
            return
        }
        val pss = pssSuite(algorithm)
        if (pss != null) {
            verifyPss(pss, signature, message, publicKey)
            return
        }
        throw ReallyMeCryptoException.UnsupportedAlgorithm()
    }

    private fun verifyPkcs1v15(
        suite: RsaPkcs1v15Suite,
        signature: ByteArray,
        message: ByteArray,
        publicKey: PublicKey,
    ) {
        try {
            val verifier = ReallyMeJceProviders.bouncyCastleSignature(suite.signatureAlgorithm)
            verifier.initVerify(publicKey)
            verifier.update(message)
            if (!verifier.verify(signature)) {
                throw ReallyMeCryptoException.InvalidSignature()
            }
        } catch (_: GeneralSecurityException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    private fun verifyPss(suite: RsaPssSuite, signature: ByteArray, message: ByteArray, publicKey: PublicKey) {
        try {
            val verifier = ReallyMeJceProviders.bouncyCastleSignature("RSASSA-PSS")
            verifier.setParameter(
                PSSParameterSpec(
                    suite.digestAlgorithm,
                    "MGF1",
                    MGF1ParameterSpec(suite.mgf1DigestAlgorithm),
                    suite.saltLength,
                    1,
                ),
            )
            verifier.initVerify(publicKey)
            verifier.update(message)
            if (!verifier.verify(signature)) {
                throw ReallyMeCryptoException.InvalidSignature()
            }
        } catch (_: GeneralSecurityException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    private fun parsePublicKey(publicKeyDer: ByteArray, encoding: ReallyMeRsaPublicKeyDerEncoding): PublicKey {
        if (publicKeyDer.isEmpty() || publicKeyDer.size > RsaLimits.PUBLIC_KEY_DER_MAX_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val keyFactory =
            try {
                ReallyMeJceProviders.bouncyCastleKeyFactory("RSA")
            } catch (_: GeneralSecurityException) {
                throw ReallyMeCryptoException.ProviderFailure()
            }

        return try {
            val key =
                when (encoding) {
                    ReallyMeRsaPublicKeyDerEncoding.PKCS1 -> {
                        val parsed = RSAPublicKey.getInstance(publicKeyDer)
                        keyFactory.generatePublic(RSAPublicKeySpec(parsed.modulus, parsed.publicExponent))
                    }
                    ReallyMeRsaPublicKeyDerEncoding.SPKI ->
                        keyFactory.generatePublic(X509EncodedKeySpec(publicKeyDer))
                }
            val rsaKey = key as? JcaRsaPublicKey ?: throw ReallyMeCryptoException.InvalidInput()
            // Match the Rust verifier's public-key policy before any signature
            // operation; e=1 makes a PKCS#1 v1.5 signature trivial to forge.
            if (rsaKey.modulus.bitLength() !in RsaLimits.MIN_MODULUS_BITS..RsaLimits.MAX_MODULUS_BITS ||
                !rsaKey.modulus.testBit(0) ||
                rsaKey.publicExponent.bitLength() !in RsaLimits.MIN_EXPONENT_BITS..RsaLimits.MAX_EXPONENT_BITS ||
                !rsaKey.publicExponent.testBit(0)
            ) {
                throw ReallyMeCryptoException.InvalidInput()
            }
            key
        } catch (_: IllegalArgumentException) {
            throw ReallyMeCryptoException.InvalidInput()
        } catch (_: GeneralSecurityException) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }
}
