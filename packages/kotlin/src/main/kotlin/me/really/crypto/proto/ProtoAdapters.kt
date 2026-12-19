// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto.proto

import com.google.protobuf.ByteString
import me.really.crypto.JwkLimits
import me.really.crypto.ReallyMeCryptoException
import me.really.crypto.ReallyMeJwk
import me.really.crypto.ReallyMeJwkKey
import me.really.crypto.spec
import me.really.crypto.v1.CryptoAlgorithmFamily
import me.really.crypto.v1.CryptoAlgorithmIdentifier
import me.really.crypto.v1.CryptoProviderCapabilitySet
import me.really.crypto.v1.CryptoProviderSupportStatus
import me.really.crypto.v1.CryptoVerificationResult
import me.really.crypto.v1.JsonWebKey

internal fun decodeJwk(value: JsonWebKey): ReallyMeJwkKey {
    if (!value.hasAlgorithm() || value.canonicalJcs.size() > JwkLimits.MAX_CANONICAL_JCS_BYTES) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    val algorithm = jwkAlgorithmFromProto(value.algorithm)
    if (value.publicKey.size() != algorithm.spec.publicKeyLength) throw ReallyMeCryptoException.InvalidInput()
    val publicKey = value.publicKey.toByteArray()
    val jwk = ReallyMeJwk.toJwk(algorithm, publicKey)
    if (!value.canonicalJcs.isEmpty) {
        if (value.canonicalJcs != ByteString.copyFromUtf8(ReallyMeJwk.toJcs(jwk))) {
            throw ReallyMeCryptoException.InvalidInput()
        }
    }
    return ReallyMeJwkKey(algorithm, publicKey, jwk)
}

internal fun encodeJwk(value: ReallyMeJwkKey): JsonWebKey {
    // ByteArray is mutable even when held by a val. Validate the same
    // snapshot that will be stored in the immutable protobuf message.
    if (value.publicKey.size != value.algorithm.spec.publicKeyLength) throw ReallyMeCryptoException.InvalidInput()
    val publicKey = value.publicKey.copyOf()
    val derived = ReallyMeJwk.toJwk(value.algorithm, publicKey)
    if (derived != value.jwk) throw ReallyMeCryptoException.InvalidInput()
    val canonical = ByteString.copyFromUtf8(ReallyMeJwk.toJcs(derived))
    if (canonical.size() > JwkLimits.MAX_CANONICAL_JCS_BYTES) throw ReallyMeCryptoException.InvalidInput()
    return JsonWebKey
        .newBuilder()
        .setAlgorithm(jwkAlgorithmToProto(value.algorithm))
        .setPublicKey(ByteString.copyFrom(publicKey))
        .setCanonicalJcs(canonical)
        .build()
}

internal fun checkedIdentifier(value: CryptoAlgorithmIdentifier): CryptoAlgorithmIdentifier {
    if (!declaredIdentifier(value)) throw ReallyMeCryptoException.InvalidInput()
    return value
}

internal fun checkedVerification(value: CryptoVerificationResult): CryptoVerificationResult {
    checkedIdentifier(value.algorithm)
    if (value.serializedSize !in 0..MAX_CRYPTO_PROTO_MESSAGE_BYTES) throw ReallyMeCryptoException.InvalidInput()
    if (!consistentVerification(value) || (value.hasError() && validatedWireError(value.error) == null)) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    return value
}

private fun validateCapability(
    algorithm: CryptoAlgorithmIdentifier,
    family: CryptoAlgorithmFamily,
    status: CryptoProviderSupportStatus,
) {
    if (
        !declaredIdentifier(algorithm) ||
        !matchesFamily(algorithm, family) ||
        status == CryptoProviderSupportStatus.CRYPTO_PROVIDER_SUPPORT_STATUS_UNSPECIFIED ||
        status == CryptoProviderSupportStatus.UNRECOGNIZED
    ) {
        throw ReallyMeCryptoException.InvalidInput()
    }
}

internal fun checkedCapabilities(value: CryptoProviderCapabilitySet): CryptoProviderCapabilitySet {
    if (value.serializedSize !in 0..MAX_CRYPTO_PROTO_MESSAGE_BYTES) throw ReallyMeCryptoException.InvalidInput()
    for (item in value.capabilitiesList) {
        validateCapability(item.algorithm, item.family, item.status)
    }
    return value
}
