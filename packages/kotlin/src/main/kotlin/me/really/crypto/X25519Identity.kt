// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

private const val X25519_PUBLIC_KEY_LENGTH: Int = 32
private const val X25519_FIELD_PRIME_LOW_BYTE: Int = 0xed
private const val X25519_FIELD_PRIME_HIGH_BYTE: Int = 0x7f

private val CANONICAL_X25519_LOW_ORDER_POINTS: List<ByteArray> =
    listOf(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ).map { hex ->
        ByteArray(X25519_PUBLIC_KEY_LENGTH) { index ->
            hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }

/** Envelopes reject field-element aliases and low-order points even though RFC 7748 agreement accepts them. */
internal fun isCanonicalX25519Identity(publicKey: ByteArray): Boolean {
    if (publicKey.size != X25519_PUBLIC_KEY_LENGTH) {
        return false
    }
    val highByte = publicKey[31].toInt() and 0xff
    if (highByte > X25519_FIELD_PRIME_HIGH_BYTE) {
        return false
    }
    val canonical =
        highByte != X25519_FIELD_PRIME_HIGH_BYTE ||
            (1 until 31).any { index -> (publicKey[index].toInt() and 0xff) != 0xff } ||
            (publicKey[0].toInt() and 0xff) < X25519_FIELD_PRIME_LOW_BYTE
    return canonical && CANONICAL_X25519_LOW_ORDER_POINTS.none { lowOrder -> lowOrder.contentEquals(publicKey) }
}
