// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.PublicKey
import java.security.SignatureException
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.security.spec.RSAPublicKeySpec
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
        val pkcs1v15 = pkcs1v15Suite(algorithm)
        val pss = if (pkcs1v15 == null) pssSuite(algorithm) else null
        if (pkcs1v15 == null && pss == null) {
            throw ReallyMeCryptoException.UnsupportedAlgorithm()
        }
        if (signature.isEmpty() || signature.size > RsaLimits.SIGNATURE_MAX_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val publicKey = parsePublicKey(publicKeyDer, publicKeyEncoding)
        val modulusBytes = (publicKey.modulus.bitLength() + 7) / 8
        // RFC 8017 §8.1.2 / §8.2.2 require an exact modulus-width octet string
        // with integer representative strictly less than the modulus.
        if (signature.size != modulusBytes || BigInteger(1, signature) >= publicKey.modulus) {
            throw ReallyMeCryptoException.InvalidSignature()
        }
        if (pkcs1v15 != null) {
            verifyPkcs1v15(pkcs1v15, signature, message, publicKey)
            return
        }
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
        } catch (_: SignatureException) {
            throw ReallyMeCryptoException.InvalidSignature()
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
        } catch (_: SignatureException) {
            throw ReallyMeCryptoException.InvalidSignature()
        } catch (_: GeneralSecurityException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    private fun parseCanonicalPkcs1Key(pkcs1Der: ByteArray): Pair<BigInteger, BigInteger> {
        val sequence = ASN1Sequence.getInstance(pkcs1Der)
        if (sequence.size() != 2) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val modulus = ASN1Integer.getInstance(sequence.getObjectAt(0)).value
        val exponent = ASN1Integer.getInstance(sequence.getObjectAt(1)).value
        if (modulus.signum() <= 0 || exponent.signum() <= 0) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val canonical = RSAPublicKey(modulus, exponent).getEncoded(ASN1Encoding.DER)
        if (!canonical.contentEquals(pkcs1Der)) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return Pair(modulus, exponent)
    }

    private fun parsePublicKey(publicKeyDer: ByteArray, encoding: ReallyMeRsaPublicKeyDerEncoding): JcaRsaPublicKey {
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
            val (modulus, exponent) =
                when (encoding) {
                    ReallyMeRsaPublicKeyDerEncoding.PKCS1 -> parseCanonicalPkcs1Key(publicKeyDer)
                    ReallyMeRsaPublicKeyDerEncoding.SPKI -> {
                        val spki = SubjectPublicKeyInfo.getInstance(publicKeyDer)
                        if (spki.algorithm.algorithm != PKCSObjectIdentifiers.rsaEncryption ||
                            spki.algorithm.parameters != DERNull.INSTANCE ||
                            spki.publicKeyData.padBits != 0
                        ) {
                            throw ReallyMeCryptoException.InvalidInput()
                        }
                        if (!spki.getEncoded(ASN1Encoding.DER).contentEquals(publicKeyDer)) {
                            throw ReallyMeCryptoException.InvalidInput()
                        }
                        parseCanonicalPkcs1Key(spki.publicKeyData.octets)
                    }
                }
            val key = keyFactory.generatePublic(RSAPublicKeySpec(modulus, exponent))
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
            rsaKey
        } catch (error: ReallyMeCryptoException) {
            throw error
        } catch (_: RuntimeException) {
            throw ReallyMeCryptoException.InvalidInput()
        } catch (_: java.io.IOException) {
            throw ReallyMeCryptoException.InvalidInput()
        } catch (_: GeneralSecurityException) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }
}
