// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import com.google.protobuf.ByteString
import me.really.crypto.v1.CryptoPlatformKeyGetPublicKeyResult
import me.really.crypto.v1.CryptoPlatformPrivateKeyHandle
import org.bouncycastle.asn1.sec.SECNamedCurves
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
import java.io.IOException
import java.security.MessageDigest
import java.security.PublicKey
import java.security.interfaces.ECPublicKey

private val p256Parameters =
    ECNamedDomainParameters(X9ObjectIdentifiers.prime256v1, SECNamedCurves.getByName("secp256r1"))

// A platform alias can be reused. Match the point retained at generation and
// the exact encoding from the current entry before returning either form.
internal fun platformPublicKeyResult(
    handle: CryptoPlatformPrivateKeyHandle,
    publicKey: PublicKey,
): CryptoPlatformKeyGetPublicKeyResult {
    if (handle.publicKey.size() != ReallyMeP256Ecdsa.COMPRESSED_PUBLIC_KEY_LENGTH) {
        throw ReallyMeCryptoException.InvalidInput()
    }
    val ecKey = publicKey as? ECPublicKey ?: throw ReallyMeCryptoException.HardwareRejectedKey()
    val coordinates = ecKey.w ?: throw ReallyMeCryptoException.HardwareRejectedKey()
    val x = coordinates.affineX ?: throw ReallyMeCryptoException.HardwareRejectedKey()
    val y = coordinates.affineY ?: throw ReallyMeCryptoException.HardwareRejectedKey()
    val point =
        try {
            p256Parameters.curve.validatePoint(x, y)
        } catch (_: IllegalArgumentException) {
            throw ReallyMeCryptoException.HardwareRejectedKey()
        }
    val compressed = point.getEncoded(true)
    if (!MessageDigest.isEqual(compressed, handle.publicKey.toByteArray())) {
        throw ReallyMeCryptoException.HardwareRejectedKey()
    }
    val der = ecKey.encoded ?: throw ReallyMeCryptoException.HardwareRejectedKey()
    val canonical =
        try {
            SubjectPublicKeyInfoFactory
                .createSubjectPublicKeyInfo(ECPublicKeyParameters(point, p256Parameters))
                .encoded
        } catch (_: IOException) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    if (!MessageDigest.isEqual(canonical, der)) {
        throw ReallyMeCryptoException.HardwareRejectedKey()
    }
    return CryptoPlatformKeyGetPublicKeyResult
        .newBuilder()
        .setPrivateKeyHandle(handle)
        .setPublicKey(ByteString.copyFrom(compressed))
        .setPublicKeySpkiDer(ByteString.copyFrom(canonical))
        .build()
}
