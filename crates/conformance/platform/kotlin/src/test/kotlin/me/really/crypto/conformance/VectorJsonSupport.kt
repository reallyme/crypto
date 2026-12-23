// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto.conformance

import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import java.nio.file.Files
import kotlin.io.path.Path

internal class InvalidVector(val reason: Reason) : Exception() {
    enum class Reason {
        MISSING_FIELD,
        INVALID_ENCODING,
        INVALID_LENGTH,
        UNEXPECTED_METADATA,
        UNSUPPORTED_ALGORITHM,
    }
}

private fun field(value: String?): String = value ?: throw InvalidVector(InvalidVector.Reason.MISSING_FIELD)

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
        if (!value.all { it.isLetterOrDigit() || it == '-' || it == '_' }) {
            throw InvalidVector(InvalidVector.Reason.INVALID_ENCODING)
        }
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
        if (publicKey.size != spec.publicKeyLength) {
            throw InvalidVector(InvalidVector.Reason.INVALID_LENGTH)
        }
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
        val keyIdentifier = field(if (jwk.kty == "AKP") jwk.alg else jwk.crv)
        val spec = spec(keyIdentifier)
        if (jwk.kty != spec.kty) {
            throw InvalidVector(InvalidVector.Reason.UNEXPECTED_METADATA)
        }
        if (jwk.alg != spec.alg) {
            throw InvalidVector(InvalidVector.Reason.UNEXPECTED_METADATA)
        }
        if (jwk.usage != spec.keyUse) {
            throw InvalidVector(InvalidVector.Reason.UNEXPECTED_METADATA)
        }

        val publicKey =
            if (spec.kty == "EC") {
                BouncyCastleVectors.compressEcPublicKey(
                    curveName(keyIdentifier),
                    Base64Url.decode(field(jwk.x)),
                    Base64Url.decode(field(jwk.y)),
                )
            } else if (spec.kty == "AKP") {
                Base64Url.decode(field(jwk.publicKey))
            } else {
                Base64Url.decode(field(jwk.x))
            }
        if (publicKey.size != spec.publicKeyLength) {
            throw InvalidVector(InvalidVector.Reason.INVALID_LENGTH)
        }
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
            else -> throw InvalidVector(InvalidVector.Reason.UNSUPPORTED_ALGORITHM)
        }

    private fun curveName(alg: String): String =
        when (alg) {
            "P-256" -> "secp256r1"
            "secp256k1" -> "secp256k1"
            else -> throw InvalidVector(InvalidVector.Reason.UNSUPPORTED_ALGORITHM)
        }
}
