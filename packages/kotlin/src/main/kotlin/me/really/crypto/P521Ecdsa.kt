// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.sec.SECNamedCurves
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.math.ec.FixedPointCombMultiplier
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Deterministic P-521 ECDSA over SHA-512 backed by BouncyCastle.
 *
 * P-521 signatures commonly use long-form DER sequence lengths. BouncyCastle's
 * DER encoder keeps that canonical, while the wrapper validates scalar and key
 * shape before entering provider code.
 */
public object ReallyMeP521Ecdsa {
    public const val SECRET_KEY_LENGTH: Int = 66
    public const val COMPRESSED_PUBLIC_KEY_LENGTH: Int = 67
    public const val UNCOMPRESSED_PUBLIC_KEY_LENGTH: Int = 133
    private const val DER_SIGNATURE_MAX_LENGTH: Int = 144
    private const val SCALAR_HIGH_BYTE_MASK: Int = 0x01

    private val domain: ECDomainParameters =
        ECDomainParameters(SECNamedCurves.getByName("secp521r1"))

    public fun generateKeyPair(): Pair<ByteArray, ByteArray> = generateKeyPair(SecureRandom())

    internal fun generateKeyPair(random: SecureRandom): Pair<ByteArray, ByteArray> =
        withRandomSecretCandidate(
            length = SECRET_KEY_LENGTH,
            random = random,
            prepareCandidate = { secretKey ->
                // Seven bits in the 66-byte representation are unused. Masking
                // them gives uniform 521-bit candidates before range rejection.
                secretKey[0] = (secretKey[0].toInt() and SCALAR_HIGH_BYTE_MASK).toByte()
            },
            isValid = { secretKey ->
                val scalar = BigInteger(1, secretKey)
                scalar.signum() > 0 && scalar < domain.n
            },
        ) { secretKey ->
            Pair(derivePublicKey(secretKey), secretKey.copyOf())
        }

    public fun deriveKeyPair(secretKey: ByteArray): Pair<ByteArray, ByteArray> =
        Pair(derivePublicKey(secretKey), secretKey.copyOf())

    public fun derivePublicKey(secretKey: ByteArray): ByteArray {
        val scalar = validatedScalar(secretKey)
        return FixedPointCombMultiplier().multiply(domain.g, scalar).normalize().getEncoded(true)
    }

    public fun sign(message: ByteArray, secretKey: ByteArray): ByteArray {
        val scalar = validatedScalar(secretKey)
        val digest = MessageDigest.getInstance("SHA-512").digest(message)
        val signer = ECDSASigner(HMacDSAKCalculator(SHA512Digest()))
        signer.init(true, ECPrivateKeyParameters(scalar, domain))
        val components = signer.generateSignature(digest)
        return encodeDerSignature(components[0], components[1])
    }

    public fun verify(signature: ByteArray, message: ByteArray, publicKey: ByteArray) {
        requireStandardSec1PublicKey(publicKey, COMPRESSED_PUBLIC_KEY_LENGTH, UNCOMPRESSED_PUBLIC_KEY_LENGTH)

        val point =
            try {
                domain.curve.decodePoint(publicKey)
            } catch (_: IllegalArgumentException) {
                throw ReallyMeCryptoException.InvalidInput()
            }
        val (r, s) = decodeCanonicalDerSignature(signature)
        val digest = MessageDigest.getInstance("SHA-512").digest(message)
        val verifier = ECDSASigner()
        verifier.init(false, ECPublicKeyParameters(point, domain))
        if (!verifier.verifySignature(digest, r, s)) {
            throw ReallyMeCryptoException.InvalidSignature()
        }
    }

    private fun validatedScalar(secretKey: ByteArray): BigInteger {
        if (secretKey.size != SECRET_KEY_LENGTH) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val scalar = BigInteger(1, secretKey)
        if (scalar.signum() <= 0 || scalar >= domain.n) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return scalar
    }

    private fun encodeDerSignature(r: BigInteger, s: BigInteger): ByteArray =
        DERSequence(arrayOf(ASN1Integer(r), ASN1Integer(s))).encoded

    private fun decodeCanonicalDerSignature(signature: ByteArray): Pair<BigInteger, BigInteger> =
        decodeCanonicalEcdsaDer(signature, domain.n, DER_SIGNATURE_MAX_LENGTH)
}
