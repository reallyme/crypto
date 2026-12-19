// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

internal class ReallyMeNativeResult(val status: ReallyMeNativeStatus, val bytes: ByteArray) {
    override fun toString(): String = "ReallyMeNativeResult(status=$status, bytes=<redacted>)"
}

private const val NATIVE_STATUS_BYTES: Int = Int.SIZE_BYTES

internal fun decodeRustNativeResult(encoded: ByteArray?): ReallyMeNativeResult {
    if (encoded == null) {
        return ReallyMeNativeResult(ReallyMeNativeStatus.BACKEND_INTERNAL, ByteArray(0))
    }
    if (encoded.size < NATIVE_STATUS_BYTES) {
        encoded.fill(0)
        return ReallyMeNativeResult(ReallyMeNativeStatus.BACKEND_INTERNAL, ByteArray(0))
    }
    val statusCode =
        ((encoded[0].toInt() and 0xff) shl 24) or
            ((encoded[1].toInt() and 0xff) shl 16) or
            ((encoded[2].toInt() and 0xff) shl 8) or
            (encoded[3].toInt() and 0xff)
    val status =
        ReallyMeNativeStatus.entries.firstOrNull { it.code == statusCode }
            ?: ReallyMeNativeStatus.BACKEND_INTERNAL
    // Error payloads are forbidden by the native contract. Do not duplicate
    // unexpected bytes from a malformed or compromised provider response.
    val payload =
        if (status == ReallyMeNativeStatus.OK) {
            encoded.copyOfRange(NATIVE_STATUS_BYTES, encoded.size)
        } else {
            ByteArray(0)
        }
    encoded.fill(0)
    return ReallyMeNativeResult(status, payload)
}

internal fun requireRustNativeBytes(encoded: ByteArray?): ByteArray {
    val result = decodeRustNativeResult(encoded)
    if (result.status != ReallyMeNativeStatus.OK) {
        result.bytes.fill(0)
        throw result.status.toFacadeError()
    }
    return result.bytes
}

public fun ReallyMeNativeStatus.toFacadeError(): ReallyMeCryptoException =
    when (this) {
        ReallyMeNativeStatus.OK -> ReallyMeCryptoException.ProviderFailure()
        ReallyMeNativeStatus.INVALID_INPUT -> ReallyMeCryptoException.InvalidInput()
        ReallyMeNativeStatus.AUTHENTICATION_FAILED -> ReallyMeCryptoException.AuthenticationFailed()
        ReallyMeNativeStatus.UNSUPPORTED_ALGORITHM -> ReallyMeCryptoException.UnsupportedAlgorithm()
        ReallyMeNativeStatus.PROVIDER_UNAVAILABLE,
        ReallyMeNativeStatus.BACKEND_INTERNAL,
        -> ReallyMeCryptoException.ProviderFailure()
        ReallyMeNativeStatus.INVALID_SIGNATURE -> ReallyMeCryptoException.InvalidSignature()
    }
