// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto.proto

import me.really.crypto.v1.CryptoErrorReason

public class ReallyMeCryptoWireError private constructor(
    public val branch: ReallyMeCryptoWireErrorBranch,
    public val reasonCode: Int,
) {
    public val knownReason: CryptoErrorReason?
        get() = CryptoErrorReason.forNumber(reasonCode)

    public val reason: CryptoErrorReason
        get() = knownReason ?: CryptoErrorReason.CRYPTO_ERROR_REASON_UNSPECIFIED

    public companion object {
        public fun tryNew(
            branch: ReallyMeCryptoWireErrorBranch,
            reason: CryptoErrorReason,
        ): ReallyMeCryptoWireErrorValidationResult {
            if (reason == CryptoErrorReason.UNRECOGNIZED) {
                return ReallyMeCryptoWireErrorValidationResult.Failure(
                    ReallyMeCryptoWireErrorValidationError.REASON_CODE_OUT_OF_RANGE,
                )
            }
            return tryFromReasonCode(branch, reason.number)
        }

        public fun tryFromReasonCode(
            branch: ReallyMeCryptoWireErrorBranch,
            reasonCode: Int,
        ): ReallyMeCryptoWireErrorValidationResult {
            if (reasonCode == CryptoErrorReason.CRYPTO_ERROR_REASON_UNSPECIFIED.number) {
                return ReallyMeCryptoWireErrorValidationResult.Failure(
                    ReallyMeCryptoWireErrorValidationError.UNSPECIFIED_REASON,
                )
            }
            if (!reasonCodeMatchesBranch(branch, reasonCode)) {
                // Unknown codes in the assigned range are retained for forward compatibility.
                val error =
                    if (CryptoErrorReason.forNumber(reasonCode) == null) {
                        ReallyMeCryptoWireErrorValidationError.REASON_CODE_OUT_OF_RANGE
                    } else {
                        ReallyMeCryptoWireErrorValidationError.BRANCH_REASON_MISMATCH
                    }
                return ReallyMeCryptoWireErrorValidationResult.Failure(error)
            }
            return ReallyMeCryptoWireErrorValidationResult.Success(
                ReallyMeCryptoWireError(branch, reasonCode),
            )
        }

        internal fun unchecked(
            branch: ReallyMeCryptoWireErrorBranch,
            reason: CryptoErrorReason,
        ): ReallyMeCryptoWireError = ReallyMeCryptoWireError(branch, reason.number)

        internal fun uncheckedReasonCode(
            branch: ReallyMeCryptoWireErrorBranch,
            reasonCode: Int,
        ): ReallyMeCryptoWireError = ReallyMeCryptoWireError(branch, reasonCode)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ReallyMeCryptoWireError) return false
        return branch == other.branch && reasonCode == other.reasonCode
    }

    override fun hashCode(): Int {
        var result = branch.hashCode()
        result = 31 * result + reasonCode
        return result
    }

    override fun toString(): String = "ReallyMeCryptoWireError(branch=$branch, reasonCode=$reasonCode)"
}
