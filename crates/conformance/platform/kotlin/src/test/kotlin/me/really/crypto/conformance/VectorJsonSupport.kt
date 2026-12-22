// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto.conformance

import fr.acinq.secp256k1.Secp256k1
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.sec.SECNamedCurves
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.macs.KMAC
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import java.math.BigInteger
import java.nio.file.Files
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.security.spec.RSAPublicKeySpec
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import kotlin.io.path.Path
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal fun UInt.fixtureCount(): Int = Math.toIntExact(toLong())

internal inline fun <reified T : VectorFixture> loadVector(name: String): T {
    val configured = System.getProperty("reallyme.crypto.vectors.dir")
    val vectorsDir =
        if (configured.isNullOrBlank()) {
            Path("../../../../vectors")
        } else {
            Path(configured)
        }
    return decodeFixture(Files.readString(vectorsDir.resolve(name)))
}

internal fun concat(vararg parts: ByteArray): ByteArray {
    val totalLength = parts.fold(0) { acc, part -> acc + part.size }
    val out = ByteArray(totalLength)
    var offset = 0
    for (part in parts) {
        part.copyInto(out, destinationOffset = offset)
        offset += part.size
    }
    return out
}

internal fun xofShake256(input: ByteArray, outputLength: Int): ByteArray {
    val digest = SHAKEDigest(256)
    digest.update(input, 0, input.size)
    val out = ByteArray(outputLength)
    digest.doOutput(out, 0, out.size)
    return out
}

internal fun sha3_256(input: ByteArray): ByteArray {
    val digest = SHA3Digest(256)
    digest.update(input, 0, input.size)
    val out = ByteArray(32)
    digest.doFinal(out, 0)
    return out
}

internal object Base64Url {
    fun decode(value: String): ByteArray {
        require(value.all { it.isLetterOrDigit() || it == '-' || it == '_' })
        return java.util.Base64
            .getUrlDecoder()
            .decode(value)
    }

    fun encode(value: ByteArray): String =
        java.util.Base64
            .getUrlEncoder()
            .withoutPadding()
            .encodeToString(value)
}

internal data class KotlinJwkSpec(
    val alg: String,
    val crv: String,
    val kty: String,
    val keyUse: String,
    val publicKeyLength: Int,
)

internal data class ParsedKotlinJwk(val alg: String, val publicKey: ByteArray)

internal object KotlinJwk {
    fun toJcs(alg: String, publicKey: ByteArray): String {
        val spec = spec(alg)
        require(publicKey.size == spec.publicKeyLength)
        val fields =
            when (spec.kty) {
                "EC" -> {
                    val uncompressed = BouncyCastleVectors.decompressEcPublicKey(curveName(alg), publicKey)
                    PublicJwkJsonFields(
                        alg = spec.alg,
                        crv = spec.crv,
                        kty = spec.kty,
                        usage = spec.keyUse,
                        x = Base64Url.encode(uncompressed.copyOfRange(1, 33)),
                        y = Base64Url.encode(uncompressed.copyOfRange(33, 65)),
                    )
                }
                "AKP" ->
                    PublicJwkJsonFields(
                        alg = spec.alg,
                        kty = spec.kty,
                        publicKey = Base64Url.encode(publicKey),
                        usage = spec.keyUse,
                    )
                else ->
                    PublicJwkJsonFields(
                        alg = spec.alg,
                        crv = spec.crv,
                        kty = spec.kty,
                        usage = spec.keyUse,
                        x = Base64Url.encode(publicKey),
                    )
            }
        return fields.encodeFixture()
    }

    fun fromJcs(value: String): ParsedKotlinJwk {
        val jwk = decodeFixture<PublicJwkJsonFields>(value)
        val keyIdentifier = requireNotNull(if (jwk.kty == "AKP") jwk.alg else jwk.crv)
        val spec = spec(keyIdentifier)
        require(jwk.kty == spec.kty)
        require(jwk.alg == spec.alg)
        require(jwk.usage == spec.keyUse)

        val publicKey =
            if (spec.kty == "EC") {
                BouncyCastleVectors.compressEcPublicKey(
                    curveName(keyIdentifier),
                    Base64Url.decode(requireNotNull(jwk.x)),
                    Base64Url.decode(requireNotNull(jwk.y)),
                )
            } else if (spec.kty == "AKP") {
                Base64Url.decode(requireNotNull(jwk.publicKey))
            } else {
                Base64Url.decode(requireNotNull(jwk.x))
            }
        require(publicKey.size == spec.publicKeyLength)
        return ParsedKotlinJwk(keyIdentifier, publicKey)
    }

    private fun spec(alg: String): KotlinJwkSpec =
        when (alg) {
            "Ed25519" -> KotlinJwkSpec("EdDSA", "Ed25519", "OKP", "sig", 32)
            "X25519" -> KotlinJwkSpec("ECDH-ES", "X25519", "OKP", "enc", 32)
            "P-256" -> KotlinJwkSpec("ES256", "P-256", "EC", "sig", 33)
            "secp256k1" -> KotlinJwkSpec("ES256K", "secp256k1", "EC", "sig", 33)
            "ML-DSA-44" -> KotlinJwkSpec(alg, alg, "AKP", "sig", 1_312)
            "ML-DSA-65" -> KotlinJwkSpec(alg, alg, "AKP", "sig", 1_952)
            "ML-DSA-87" -> KotlinJwkSpec(alg, alg, "AKP", "sig", 2_592)
            "ML-KEM-512" -> KotlinJwkSpec(alg, alg, "AKP", "enc", 800)
            "ML-KEM-768" -> KotlinJwkSpec(alg, alg, "AKP", "enc", 1_184)
            "ML-KEM-1024" -> KotlinJwkSpec(alg, alg, "AKP", "enc", 1_568)
            "SLH-DSA-SHA2-128s" -> KotlinJwkSpec(alg, alg, "AKP", "sig", 32)
            "X-Wing-768" -> KotlinJwkSpec(alg, alg, "AKP", "enc", 1_216)
            else -> error("unsupported JWK algorithm")
        }

    private fun curveName(alg: String): String =
        when (alg) {
            "P-256" -> "secp256r1"
            "secp256k1" -> "secp256k1"
            else -> error("unsupported EC JWK algorithm")
        }
}
