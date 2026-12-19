// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto.proto

import me.really.crypto.ReallyMeNativeStatus
import me.really.crypto.v1.CryptoErrorReason

// A success status has no error payload. Treat attempts to project it as an invalid state.
internal fun nativeStatusError(value: ReallyMeNativeStatus): ReallyMeCryptoWireError =
    when (value) {
        ReallyMeNativeStatus.OK ->
            ReallyMeCryptoWireError.unchecked(
                ReallyMeCryptoWireErrorBranch.BACKEND,
                CryptoErrorReason.CRYPTO_ERROR_REASON_BACKEND_INVALID_STATE,
            )
        ReallyMeNativeStatus.INVALID_INPUT ->
            ReallyMeCryptoWireError.unchecked(
                ReallyMeCryptoWireErrorBranch.PRIMITIVE,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PARAMETER,
            )
        ReallyMeNativeStatus.AUTHENTICATION_FAILED ->
            ReallyMeCryptoWireError.unchecked(
                ReallyMeCryptoWireErrorBranch.PRIMITIVE,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_AUTHENTICATION_FAILED,
            )
        ReallyMeNativeStatus.UNSUPPORTED_ALGORITHM ->
            ReallyMeCryptoWireError.unchecked(
                ReallyMeCryptoWireErrorBranch.PROVIDER,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_UNSUPPORTED_ALGORITHM,
            )
        ReallyMeNativeStatus.PROVIDER_UNAVAILABLE ->
            ReallyMeCryptoWireError.unchecked(
                ReallyMeCryptoWireErrorBranch.PROVIDER,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PROVIDER_UNAVAILABLE,
            )
        ReallyMeNativeStatus.BACKEND_INTERNAL ->
            ReallyMeCryptoWireError.unchecked(
                ReallyMeCryptoWireErrorBranch.BACKEND,
                CryptoErrorReason.CRYPTO_ERROR_REASON_BACKEND_INTERNAL,
            )
        ReallyMeNativeStatus.INVALID_SIGNATURE ->
            ReallyMeCryptoWireError.unchecked(
                ReallyMeCryptoWireErrorBranch.PRIMITIVE,
                CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_SIGNATURE,
            )
    }
