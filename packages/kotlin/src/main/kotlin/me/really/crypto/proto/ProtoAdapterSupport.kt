// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto.proto

import me.really.crypto.ReallyMeCryptoException
import me.really.crypto.ReallyMeHpkeSuite
import me.really.crypto.ReallyMeKemAlgorithm
import me.really.crypto.ReallyMeKeyAgreementAlgorithm
import me.really.crypto.ReallyMeSignatureAlgorithm
import me.really.crypto.v1.CryptoAlgorithmIdentifier

internal fun checkedProtoBytes(bytes: ByteArray): ByteArray {
    if (bytes.size > MAX_CRYPTO_PROTO_MESSAGE_BYTES) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    return bytes
}

internal fun signatureAlgorithmIdentifierToProto(value: ReallyMeSignatureAlgorithm): CryptoAlgorithmIdentifier =
    CryptoAlgorithmIdentifier
        .newBuilder()
        .setSignature(ReallyMeCryptoProtoAdapters.toProto(value))
        .build()

internal fun keyAgreementAlgorithmIdentifierToProto(value: ReallyMeKeyAgreementAlgorithm): CryptoAlgorithmIdentifier =
    CryptoAlgorithmIdentifier
        .newBuilder()
        .setKeyAgreement(ReallyMeCryptoProtoAdapters.toProto(value))
        .build()

internal fun kemAlgorithmIdentifierToProto(value: ReallyMeKemAlgorithm): CryptoAlgorithmIdentifier =
    CryptoAlgorithmIdentifier
        .newBuilder()
        .setKem(ReallyMeCryptoProtoAdapters.toProto(value))
        .build()

internal fun hpkeSuiteIdentifierToProto(value: ReallyMeHpkeSuite): CryptoAlgorithmIdentifier =
    CryptoAlgorithmIdentifier
        .newBuilder()
        .setHpkeSuite(ReallyMeCryptoProtoAdapters.toProto(value))
        .build()

internal fun signatureAlgorithmFromIdentifier(
    value: CryptoAlgorithmIdentifier,
    isPresent: Boolean,
): ReallyMeSignatureAlgorithm {
    if (!isPresent || value.algorithmCase != CryptoAlgorithmIdentifier.AlgorithmCase.SIGNATURE) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    return ReallyMeCryptoProtoAdapters.fromProto(value.signature)
}

internal fun keyAgreementAlgorithmFromIdentifier(
    value: CryptoAlgorithmIdentifier,
    isPresent: Boolean,
): ReallyMeKeyAgreementAlgorithm {
    if (!isPresent || value.algorithmCase != CryptoAlgorithmIdentifier.AlgorithmCase.KEY_AGREEMENT) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    return ReallyMeCryptoProtoAdapters.fromProto(value.keyAgreement)
}

internal fun kemAlgorithmFromIdentifier(value: CryptoAlgorithmIdentifier, isPresent: Boolean): ReallyMeKemAlgorithm {
    if (!isPresent || value.algorithmCase != CryptoAlgorithmIdentifier.AlgorithmCase.KEM) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    return ReallyMeCryptoProtoAdapters.fromProto(value.kem)
}

internal fun hpkeSuiteFromIdentifier(value: CryptoAlgorithmIdentifier, isPresent: Boolean): ReallyMeHpkeSuite {
    if (!isPresent || value.algorithmCase != CryptoAlgorithmIdentifier.AlgorithmCase.HPKE_SUITE) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    return ReallyMeCryptoProtoAdapters.fromProto(value.hpkeSuite)
}
