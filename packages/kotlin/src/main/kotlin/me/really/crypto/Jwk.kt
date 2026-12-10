// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import com.google.gson.Gson
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import com.google.gson.JsonParser
import me.really.codec.ReallyMeCodec
import me.really.codec.ReallyMeCodecException
import org.bouncycastle.asn1.sec.SECNamedCurves

public enum class ReallyMeJwkAlgorithm(public val algorithmName: String) {
    ED25519("Ed25519"),
    X25519("X25519"),
    P256("P-256"),
    SECP256K1("secp256k1"),
    ML_DSA_44("ML-DSA-44"),
    ML_DSA_65("ML-DSA-65"),
    ML_DSA_87("ML-DSA-87"),
    ML_KEM_512("ML-KEM-512"),
    ML_KEM_768("ML-KEM-768"),
    ML_KEM_1024("ML-KEM-1024"),
    SLH_DSA_SHA2_128S("SLH-DSA-SHA2-128s"),
    X_WING_768("X-Wing-768"),
}

public data class ReallyMeJwkDocument(
    public val algorithm: ReallyMeJwkAlgorithm,
    public val kty: String,
    public val alg: String,
    public val keyUse: String,
    public val crv: String?,
    public val x: String?,
    public val y: String?,
    public val publicKey: String?,
)

public class ReallyMeJwkKey(
    public val algorithm: ReallyMeJwkAlgorithm,
    public val publicKey: ByteArray,
    public val jwk: ReallyMeJwkDocument,
) {
    override fun equals(other: Any?): Boolean =
        other is ReallyMeJwkKey &&
            algorithm == other.algorithm &&
            publicKey.contentEquals(other.publicKey) &&
            jwk == other.jwk

    override fun hashCode(): Int {
        var result = algorithm.hashCode()
        result = 31 * result + publicKey.contentHashCode()
        result = 31 * result + jwk.hashCode()
        return result
    }
}

public data class ReallyMeJwks(public val keys: List<ReallyMeJwkDocument>)

private data class ReallyMeJwkSpec(
    val alg: String,
    val crv: String?,
    val kty: String,
    val keyUse: String,
    val publicKeyLength: Int,
)

/**
 * JWK conversion for Kotlin/JVM and Android package consumers.
 *
 * Crypto owns key-shape validation and EC point conversion. Codec-specific
 * operations such as base64url and JCS are delegated to `reallyme-codec` so the
 * package lanes do not drift from the Rust codec implementation.
 */
public object ReallyMeJwk {
    private const val MAX_JWK_JSON_CHARACTERS: Int = 1_048_576
    private const val MAX_JWKS_KEYS: Int = 1_024
    private val gson: Gson = Gson()
    private val privateMemberNames: Set<String> =
        setOf("d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv", "privateKey", "secretKey")

    public fun toJwk(algorithm: ReallyMeJwkAlgorithm, publicKey: ByteArray): ReallyMeJwkDocument {
        val spec = spec(algorithm.algorithmName)
        if (publicKey.size != spec.publicKeyLength) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        if (algorithm == ReallyMeJwkAlgorithm.ED25519) {
            ReallyMeEd25519.validatePublicKeyIdentity(publicKey)
        }
        if (algorithm == ReallyMeJwkAlgorithm.X25519 && !isCanonicalX25519Identity(publicKey)) {
            throw ReallyMeCryptoException.InvalidInput()
        }

        if (spec.kty == "EC") {
            val uncompressed = decompressEcPublicKey(algorithm, publicKey)
            return ReallyMeJwkDocument(
                algorithm = algorithm,
                kty = spec.kty,
                alg = spec.alg,
                keyUse = spec.keyUse,
                crv = spec.crv,
                x = codecBase64urlEncode(uncompressed.copyOfRange(1, 33)),
                y = codecBase64urlEncode(uncompressed.copyOfRange(33, 65)),
                publicKey = null,
            )
        }

        val encodedPublicKey = codecBase64urlEncode(publicKey)
        return ReallyMeJwkDocument(
            algorithm = algorithm,
            kty = spec.kty,
            alg = spec.alg,
            keyUse = spec.keyUse,
            crv = spec.crv,
            x = if (spec.kty == "OKP") encodedPublicKey else null,
            y = null,
            publicKey = if (spec.kty == "AKP") encodedPublicKey else null,
        )
    }

    public fun toJcs(jwk: ReallyMeJwkDocument): String =
        codecOperation {
            ReallyMeCodec.canonicalizeJson(jwkJson(jwk))
        }

    private fun jwkJson(jwk: ReallyMeJwkDocument): String =
        gson.toJson(
            when (jwk.kty) {
                "EC" -> {
                    val crv = jwk.crv ?: throw ReallyMeCryptoException.InvalidInput()
                    val x = jwk.x ?: throw ReallyMeCryptoException.InvalidInput()
                    val y = jwk.y ?: throw ReallyMeCryptoException.InvalidInput()
                    jsonObject(
                        "alg" to jwk.alg,
                        "crv" to crv,
                        "kty" to "EC",
                        "use" to jwk.keyUse,
                        "x" to x,
                        "y" to y,
                    )
                }
                "OKP" -> {
                    val crv = jwk.crv ?: throw ReallyMeCryptoException.InvalidInput()
                    val x = jwk.x ?: throw ReallyMeCryptoException.InvalidInput()
                    jsonObject(
                        "alg" to jwk.alg,
                        "crv" to crv,
                        "kty" to "OKP",
                        "use" to jwk.keyUse,
                        "x" to x,
                    )
                }
                "AKP" -> {
                    val publicKey = jwk.publicKey ?: throw ReallyMeCryptoException.InvalidInput()
                    jsonObject(
                        "alg" to jwk.alg,
                        "kty" to "AKP",
                        "pub" to publicKey,
                        "use" to jwk.keyUse,
                    )
                }
                else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()
            },
        )

    public fun fromJwkJson(json: String): ReallyMeJwkKey {
        val objectMap = stringMembers(parseJsonObject(json))
        return fromJwkObject(objectMap)
    }

    private fun fromJwkObject(objectMap: Map<String, String?>): ReallyMeJwkKey {
        if (objectMap.keys.any(privateMemberNames::contains)) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val kty = objectMap["kty"] ?: throw ReallyMeCryptoException.InvalidInput()
        val algorithmName =
            if (kty == "AKP") {
                objectMap["alg"] ?: throw ReallyMeCryptoException.InvalidInput()
            } else {
                objectMap["crv"] ?: throw ReallyMeCryptoException.InvalidInput()
            }
        val spec = spec(algorithmName)
        val algorithm = algorithm(algorithmName)
        val allowedMembers =
            when (spec.kty) {
                "EC" -> setOf("alg", "crv", "kty", "use", "x", "y")
                "OKP" -> setOf("alg", "crv", "kty", "use", "x")
                "AKP" -> setOf("alg", "kty", "pub", "use")
                else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()
            }
        if (objectMap.size > 16 || objectMap.keys.any { it !in allowedMembers && it != "kid" }) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val metadataMatches =
            (objectMap["alg"] == null || objectMap["alg"] == spec.alg) &&
                (objectMap["use"] == null || objectMap["use"] == spec.keyUse)
        if (
            kty != spec.kty ||
            !metadataMatches
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }

        val publicKey =
            when (spec.kty) {
                "EC" ->
                    compressEcPublicKey(
                        algorithm,
                        codecBase64urlDecode(objectMap["x"] ?: throw ReallyMeCryptoException.InvalidInput()),
                        codecBase64urlDecode(objectMap["y"] ?: throw ReallyMeCryptoException.InvalidInput()),
                    )
                "AKP" -> codecBase64urlDecode(objectMap["pub"] ?: throw ReallyMeCryptoException.InvalidInput())
                "OKP" -> codecBase64urlDecode(objectMap["x"] ?: throw ReallyMeCryptoException.InvalidInput())
                else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()
            }

        if (publicKey.size != spec.publicKeyLength) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val jwk = toJwk(algorithm, publicKey)
        return ReallyMeJwkKey(algorithm, publicKey, jwk)
    }

    public fun toJwks(keys: List<ReallyMeJwkDocument>): ReallyMeJwks = ReallyMeJwks(keys.toList())

    public fun fromJwksJson(json: String): List<ReallyMeJwkKey> {
        val root = parseJsonObject(json)
        val keys = root.get("keys")
        if (keys == null || !keys.isJsonArray || keys.asJsonArray.size() > MAX_JWKS_KEYS) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return keys.asJsonArray.map { element ->
            if (!element.isJsonObject) {
                throw ReallyMeCryptoException.InvalidInput()
            }
            fromJwkObject(stringMembers(element.asJsonObject))
        }
    }

    public fun publicKeyBytes(jwk: ReallyMeJwkDocument): ByteArray = fromJwkJson(toJcs(jwk)).publicKey

    private fun spec(algorithmName: String): ReallyMeJwkSpec =
        when (algorithmName) {
            "Ed25519" -> ReallyMeJwkSpec("EdDSA", "Ed25519", "OKP", "sig", 32)
            "X25519" -> ReallyMeJwkSpec("ECDH-ES", "X25519", "OKP", "enc", 32)
            "P-256" -> ReallyMeJwkSpec("ES256", "P-256", "EC", "sig", 33)
            "secp256k1" -> ReallyMeJwkSpec("ES256K", "secp256k1", "EC", "sig", 33)
            "ML-DSA-44" -> ReallyMeJwkSpec(algorithmName, null, "AKP", "sig", 1_312)
            "ML-DSA-65" -> ReallyMeJwkSpec(algorithmName, null, "AKP", "sig", 1_952)
            "ML-DSA-87" -> ReallyMeJwkSpec(algorithmName, null, "AKP", "sig", 2_592)
            "ML-KEM-512" -> ReallyMeJwkSpec(algorithmName, null, "AKP", "enc", 800)
            "ML-KEM-768" -> ReallyMeJwkSpec(algorithmName, null, "AKP", "enc", 1_184)
            "ML-KEM-1024" -> ReallyMeJwkSpec(algorithmName, null, "AKP", "enc", 1_568)
            "SLH-DSA-SHA2-128s" -> ReallyMeJwkSpec(algorithmName, null, "AKP", "sig", 32)
            "X-Wing-768" -> ReallyMeJwkSpec(algorithmName, null, "AKP", "enc", 1_216)
            else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()
        }

    private fun algorithm(algorithmName: String): ReallyMeJwkAlgorithm =
        ReallyMeJwkAlgorithm.entries.firstOrNull { it.algorithmName == algorithmName }
            ?: throw ReallyMeCryptoException.UnsupportedAlgorithm()

    private fun decompressEcPublicKey(algorithm: ReallyMeJwkAlgorithm, publicKey: ByteArray): ByteArray {
        if (publicKey.size != 33) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val domainName =
            when (algorithm) {
                ReallyMeJwkAlgorithm.P256 -> "secp256r1"
                ReallyMeJwkAlgorithm.SECP256K1 -> "secp256k1"
                else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()
            }
        val domain = SECNamedCurves.getByName(domainName)
        return try {
            domain.curve
                .decodePoint(publicKey)
                .normalize()
                .getEncoded(false)
        } catch (_: IllegalArgumentException) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }

    private fun compressEcPublicKey(algorithm: ReallyMeJwkAlgorithm, x: ByteArray, y: ByteArray): ByteArray {
        if (x.size != 32 || y.size != 32) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val compressed = ByteArray(33)
        compressed[0] = if ((y.last().toInt() and 1) == 0) 0x02 else 0x03
        x.copyInto(compressed, destinationOffset = 1)
        val uncompressed = decompressEcPublicKey(algorithm, compressed)
        if (
            uncompressed.size != 65 ||
            !uncompressed.copyOfRange(1, 33).contentEquals(x) ||
            !uncompressed.copyOfRange(33, 65).contentEquals(y)
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return compressed
    }

    private fun jsonObject(vararg members: Pair<String, String>): JsonObject =
        JsonObject().apply {
            members.forEach { (name, value) -> addProperty(name, value) }
        }

    private fun parseJsonObject(json: String): JsonObject {
        if (json.length > MAX_JWK_JSON_CHARACTERS) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val canonical = codecOperation { ReallyMeCodec.canonicalizeJson(json) }
        val element: JsonElement =
            try {
                JsonParser.parseString(canonical)
            } catch (_: JsonParseException) {
                throw ReallyMeCryptoException.InvalidInput()
            }
        if (!element.isJsonObject) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return element.asJsonObject
    }

    private fun stringMembers(jsonObject: JsonObject): Map<String, String?> =
        buildMap {
            if (jsonObject.size() > 16) {
                throw ReallyMeCryptoException.InvalidInput()
            }
            jsonObject.entrySet().forEach { (name, value) ->
                // Private members must remain visible to the public-only guard;
                // registered extensions do not participate in key identity.
                if (name.startsWith("x-")) {
                    return@forEach
                }
                // Only optional metadata treats JSON null as absence. Retain
                // the member so admission limits and private-member guards still apply.
                if (name in setOf("alg", "use", "kid") && value.isJsonNull) {
                    put(name, null)
                    return@forEach
                }
                if (!value.isJsonPrimitive || !value.asJsonPrimitive.isString) {
                    throw ReallyMeCryptoException.InvalidInput()
                }
                put(name, value.asString)
            }
        }

    private fun codecBase64urlEncode(bytes: ByteArray): String = codecOperation { ReallyMeCodec.base64urlEncode(bytes) }

    private fun codecBase64urlDecode(encoded: String): ByteArray =
        codecOperation { ReallyMeCodec.base64urlDecode(encoded) }

    private inline fun <T> codecOperation(operation: () -> T): T =
        try {
            operation()
        } catch (_: ReallyMeCodecException.InvalidInput) {
            throw ReallyMeCryptoException.InvalidInput()
        } catch (_: ReallyMeCodecException.ProviderFailure) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
}
