// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.sec.SECNamedCurves
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.math.ec.FixedPointCombMultiplier
import java.math.BigInteger
import java.security.SecureRandom

/** The provider state is immutable. Signers and nonce digests are per operation. */
internal class PrimeEcdsa(
    curveName: String,
    private val secretLength: Int,
    private val compressedLength: Int,
    private val uncompressedLength: Int,
    private val maxDerLength: Int,
    private val hash: (ByteArray) -> ByteArray,
    private val nonceDigest: () -> Digest,
) {
    private val domain = ECDomainParameters(SECNamedCurves.getByName(curveName))
    private val joseLength = Math.multiplyExact(secretLength, 2)

    // Sample the order's bit width before range rejection. P-521 uses only
    // one bit of the leading octet. Caller-supplied scalars are never masked.
    private val highByteMask = 0xff ushr ((Byte.SIZE_BITS - domain.n.bitLength() % Byte.SIZE_BITS) % Byte.SIZE_BITS)

    internal fun generateKeyPair(random: SecureRandom = SecureRandom()): Pair<ByteArray, ByteArray> =
        withRandomSecretCandidate(
            length = secretLength,
            random = random,
            prepareCandidate = { key -> key[0] = (key[0].toInt() and highByteMask).toByte() },
            isValid = { key -> isValidScalar(BigInteger(1, key)) },
            buildResult = ::deriveKeyPair,
        )

    internal fun deriveKeyPair(secretKey: ByteArray): Pair<ByteArray, ByteArray> =
        deriveOwnedKeyPair(secretKey, secretLength, ::derivePublicKey)

    internal fun derivePublicKey(secretKey: ByteArray): ByteArray {
        val scalar = validatedScalar(secretKey)
        return FixedPointCombMultiplier().multiply(domain.g, scalar).normalize().getEncoded(true)
    }

    internal fun sign(message: ByteArray, secretKey: ByteArray): ByteArray {
        val scalar = validatedScalar(secretKey)
        val digest = hash(message)
        try {
            val signer = ECDSASigner(HMacDSAKCalculator(nonceDigest()))
            signer.init(true, ECPrivateKeyParameters(scalar, domain))
            val components = signer.generateSignature(digest)
            return encodeDerSignature(components[0], components[1])
        } finally {
            digest.fill(0)
        }
    }

    /**
     * Returns the canonical low-S form of a canonical DER signature.
     *
     * This is intended for signatures returned by HSMs and Android Keystore.
     * It validates the representation but does not verify authenticity against
     * a message or public key.
     */
    internal fun normalizeDerSignatureLowS(signature: ByteArray): ByteArray {
        val (r, s) = decodeCanonicalDerSignature(signature)
        val normalizedS = normalizeS(s)
        return encodeDerSignature(r, normalizedS)
    }

    /**
     * Returns the canonical low-S form of a fixed-width JOSE `r || s`
     * signature without transcoding through DER.
     */
    internal fun normalizeJoseSignatureLowS(signature: ByteArray): ByteArray {
        if (signature.size != joseLength) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val rBytes = signature.copyOfRange(0, secretLength)
        val sBytes = signature.copyOfRange(secretLength, signature.size)
        val r = BigInteger(1, rBytes)
        val s = BigInteger(1, sBytes)
        if (!isValidScalar(r) || !isValidScalar(s)) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val output = ByteArray(joseLength)
        scalarToFixedWidth(r).copyInto(output, destinationOffset = 0)
        scalarToFixedWidth(normalizeS(s)).copyInto(output, destinationOffset = secretLength)
        return output
    }

    internal fun verify(signature: ByteArray, message: ByteArray, publicKey: ByteArray) {
        requireStandardSec1PublicKey(publicKey, compressedLength, uncompressedLength)

        val point =
            try {
                domain.curve.decodePoint(publicKey)
            } catch (_: IllegalArgumentException) {
                throw ReallyMeCryptoException.InvalidInput()
            }
        val (r, s) = decodeCanonicalDerSignature(signature)
        val digest = hash(message)
        try {
            val verifier = ECDSASigner()
            verifier.init(false, ECPublicKeyParameters(point, domain))
            if (!verifier.verifySignature(digest, r, s)) {
                throw ReallyMeCryptoException.InvalidSignature()
            }
        } finally {
            digest.fill(0)
        }
    }

    private fun isValidScalar(value: BigInteger): Boolean = value.signum() > 0 && value < domain.n

    private fun validatedScalar(secretKey: ByteArray): BigInteger {
        if (secretKey.size != secretLength) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val scalar = BigInteger(1, secretKey)
        if (!isValidScalar(scalar)) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return scalar
    }

    private fun encodeDerSignature(r: BigInteger, s: BigInteger): ByteArray =
        DERSequence(arrayOf(ASN1Integer(r), ASN1Integer(s))).encoded

    private fun normalizeS(s: BigInteger): BigInteger = if (s > domain.n.shiftRight(1)) domain.n.subtract(s) else s

    private fun scalarToFixedWidth(scalar: BigInteger): ByteArray {
        val encoded = scalar.toByteArray()
        val withoutSignByte =
            if (encoded.size == secretLength + 1 && encoded[0] == 0.toByte()) {
                encoded.copyOfRange(1, encoded.size)
            } else {
                encoded
            }
        if (withoutSignByte.isEmpty() || withoutSignByte.size > secretLength) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val output = ByteArray(secretLength)
        withoutSignByte.copyInto(output, destinationOffset = secretLength - withoutSignByte.size)
        return output
    }

    private fun decodeCanonicalDerSignature(signature: ByteArray): Pair<BigInteger, BigInteger> =
        decodeCanonicalEcdsaDer(signature, domain.n, maxDerLength)
}
