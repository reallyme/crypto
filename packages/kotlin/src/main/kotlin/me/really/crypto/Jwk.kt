// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.codec.ReallyMeCodec
import me.really.codec.ReallyMeCodecException
import me.really.crypto.v1.PublicJwkJsonFields
import org.bouncycastle.asn1.sec.SECNamedCurves

/**
 * JWK conversion for Kotlin/JVM and Android package consumers.
 *
 * Crypto owns key-shape validation and EC point conversion. Codec-specific
 * operations such as base64url and JCS are delegated to `reallyme-codec` so the
 * package lanes do not drift from the Rust codec implementation.
 */
public object ReallyMeJwk {
    public fun toJwk(algorithm: ReallyMeJwkAlgorithm, publicKey: ByteArray): ReallyMeJwkDocument {
        val spec = algorithm.spec
        if (publicKey.size != spec.publicKeyLength) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        if (algorithm == ReallyMeJwkAlgorithm.ED25519) {
            Ed25519Provider.validatePublicKeyIdentity(publicKey)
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
                x = codecBase64urlEncode(uncompressed.copyOfRange(1, spec.publicKeyLength)),
                y = codecBase64urlEncode(uncompressed.copyOfRange(spec.publicKeyLength, uncompressed.size)),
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

    private fun jwkJson(jwk: ReallyMeJwkDocument): String {
        val spec = jwk.algorithm.spec
        val members = JwkNames.members(jwk.kty)
        if (
            jwk.kty != spec.kty || jwk.crv != spec.crv || jwk.alg != spec.alg || jwk.keyUse != spec.keyUse ||
            (jwk.x != null) != (JwkNames.X in members) ||
            (jwk.y != null) != (JwkNames.Y in members) ||
            (jwk.publicKey != null) != (JwkNames.PUBLIC_KEY in members)
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return JwkProtoJson.encode(jwk.jsonFields())
    }

    public fun fromJwkJson(json: String): ReallyMeJwkKey = fromJwkObject(JwkProtoJson.decode(canonicalInput(json)))

    private fun fromJwkObject(fields: PublicJwkJsonFields): ReallyMeJwkKey {
        if (!fields.hasKty()) throw ReallyMeCryptoException.InvalidInput()
        val kty = fields.kty
        val algorithmName =
            if (kty == "AKP") {
                if (!fields.hasAlg()) throw ReallyMeCryptoException.InvalidInput()
                fields.alg
            } else {
                if (!fields.hasCrv()) throw ReallyMeCryptoException.InvalidInput()
                fields.crv
            }
        val algorithm = algorithm(algorithmName)
        val spec = algorithm.spec
        val allowedMembers = JwkNames.members(spec.kty)
        JwkProtoJson.checkMembers(fields, allowedMembers + JwkNames.KID)
        val metadataMatches =
            (!fields.hasAlg() || fields.alg == spec.alg) &&
                (!fields.hasUsage() || fields.usage == spec.keyUse)
        if (
            kty != spec.kty ||
            !metadataMatches
        ) {
            throw ReallyMeCryptoException.InvalidInput()
        }

        val publicKey =
            when (spec.kty) {
                "EC" -> {
                    if (!fields.hasX() || !fields.hasY()) throw ReallyMeCryptoException.InvalidInput()
                    compressEcPublicKey(algorithm, codecBase64urlDecode(fields.x), codecBase64urlDecode(fields.y))
                }
                "AKP" -> {
                    if (!fields.hasPublicKey()) throw ReallyMeCryptoException.InvalidInput()
                    codecBase64urlDecode(fields.publicKey)
                }
                "OKP" -> {
                    if (!fields.hasX()) throw ReallyMeCryptoException.InvalidInput()
                    codecBase64urlDecode(fields.x)
                }
                else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()
            }

        if (publicKey.size != spec.publicKeyLength) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val jwk = toJwk(algorithm, publicKey)
        return ReallyMeJwkKey(algorithm, publicKey, jwk)
    }

    public fun fromJwksJson(json: String): List<ReallyMeJwkKey> =
        JwkProtoJson.decodeSet(canonicalInput(json), JwkLimits.MAX_KEYS).keysList.map(::fromJwkObject)

    public fun publicKeyBytes(jwk: ReallyMeJwkDocument): ByteArray = fromJwkJson(toJcs(jwk)).publicKey

    private fun algorithm(algorithmName: String): ReallyMeJwkAlgorithm =
        ReallyMeJwkAlgorithm.entries.firstOrNull { it.algorithmName == algorithmName }
            ?: throw ReallyMeCryptoException.UnsupportedAlgorithm()

    private fun decompressEcPublicKey(algorithm: ReallyMeJwkAlgorithm, publicKey: ByteArray): ByteArray {
        val width = algorithm.spec.publicKeyLength
        if (publicKey.size != width || (publicKey[0].toInt() != 2 && publicKey[0].toInt() != 3)) {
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
            val point =
                domain.curve
                    .decodePoint(publicKey)
                    .normalize()
                    .getEncoded(false)
            if (point.size != 2 * width - 1 || point[0].toInt() != 4) {
                throw ReallyMeCryptoException.InvalidInput()
            }
            point
        } catch (_: IllegalArgumentException) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }

    private fun compressEcPublicKey(algorithm: ReallyMeJwkAlgorithm, x: ByteArray, y: ByteArray): ByteArray {
        val width = algorithm.spec.publicKeyLength
        if (x.size != width - 1 || y.size != width - 1) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        val compressed = ByteArray(width)
        compressed[0] = if ((y.last().toInt() and 1) == 0) 0x02 else 0x03
        x.copyInto(compressed, destinationOffset = 1)
        val uncompressed = decompressEcPublicKey(algorithm, compressed)
        // The decompressor already checked the entire SEC1 shape. Verify the
        // supplied coordinates, including every byte of y beyond its parity.
        if (x.indices.any { uncompressed[it + 1] != x[it] || uncompressed[it + width] != y[it] }) {
            throw ReallyMeCryptoException.InvalidInput()
        }
        return compressed
    }

    private fun canonicalInput(json: String): String {
        // Count UTF-8 bytes without allocating a second, potentially oversized
        // copy. Reject unpaired UTF-16 surrogates before a codec can replace them.
        var remaining = JwkLimits.MAX_JSON_INPUT_BYTES
        if (json.length > remaining) throw ReallyMeCryptoException.InvalidInput()
        var offset = 0
        while (offset < json.length) {
            val scalar = json.codePointAt(offset)
            remaining -= when {
                scalar <= 0x7f -> 1
                scalar <= 0x7ff -> 2
                scalar in 0xd800..0xdfff -> throw ReallyMeCryptoException.InvalidInput()
                scalar <= 0xffff -> 3
                else -> 4
            }
            if (remaining < 0) throw ReallyMeCryptoException.InvalidInput()
            offset += Character.charCount(scalar)
        }
        return codecOperation { ReallyMeCodec.canonicalizeJson(json) }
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
