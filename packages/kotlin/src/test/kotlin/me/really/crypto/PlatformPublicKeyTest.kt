// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import com.google.protobuf.ByteString
import me.really.crypto.v1.CryptoPlatformKeyGetPublicKeyResult
import me.really.crypto.v1.CryptoPlatformPrivateKeyHandle
import org.bouncycastle.asn1.sec.SECNamedCurves
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PlatformPublicKeyTest {
    private val curve = SECNamedCurves.getByName("secp256r1")
    private val point = curve.g.normalize()
    private val handle =
        CryptoPlatformPrivateKeyHandle
            .newBuilder()
            .setPublicKey(ByteString.copyFrom(point.getEncoded(true)))
            .build()

    private fun key(point: org.bouncycastle.math.ec.ECPoint): ECPublicKey {
        val coordinates = ECPoint(point.affineXCoord.toBigInteger(), point.affineYCoord.toBigInteger())
        val parameters =
            AlgorithmParameters.getInstance("EC").apply {
                init(ECGenParameterSpec("secp256r1"))
            }
        val spec = ECPublicKeySpec(coordinates, parameters.getParameterSpec(ECParameterSpec::class.java))
        return KeyFactory.getInstance("EC").generatePublic(spec) as ECPublicKey
    }

    @Test
    fun generatedResultPreservesBothRepresentationsOfTheSelectedPoint() {
        val selected = key(point)
        val result = platformPublicKeyResult(handle, selected)
        val decoded = CryptoPlatformKeyGetPublicKeyResult.parseFrom(result.toByteArray())
        assertEquals(handle, decoded.privateKeyHandle)
        assertEquals(handle.publicKey, decoded.publicKey)
        assertEquals(ByteString.copyFrom(selected.encoded), decoded.publicKeySpkiDer)
    }

    @Test
    fun replacementAndOppositeParityAreRejected() {
        for (replacement in listOf(point.twice().normalize(), point.negate().normalize())) {
            assertFailsWith<ReallyMeCryptoException.HardwareRejectedKey> {
                platformPublicKeyResult(handle, key(replacement))
            }
        }
    }

    @Test
    fun substitutedAndAlternativeEncodingsAreRejected() {
        val selected = key(point)
        val algorithm = SubjectPublicKeyInfo.getInstance(selected.encoded).algorithm
        val compressed = SubjectPublicKeyInfo(algorithm, point.getEncoded(true)).encoded
        val other = key(point.twice().normalize()).encoded
        for (encoding in listOf(null, byteArrayOf(), other, compressed, selected.encoded + 0)) {
            val providerKey =
                object : ECPublicKey by selected {
                    override fun getEncoded(): ByteArray? = encoding
                }
            assertFailsWith<ReallyMeCryptoException.HardwareRejectedKey> {
                platformPublicKeyResult(handle, providerKey)
            }
        }
    }

    @Test
    fun missingOrOversizedRetainedKeyIsInvalid() {
        for (size in listOf(0, 32, 34, 65536)) {
            val invalid = handle.toBuilder().setPublicKey(ByteString.copyFrom(ByteArray(size))).build()
            assertFailsWith<ReallyMeCryptoException.InvalidInput> {
                platformPublicKeyResult(invalid, key(point))
            }
        }
    }
}
