// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { nativeStatuses } from "./generate_sdk_widths.mjs";
import { header } from "./generate_rust_views.mjs";

// Only fixed pairs obtained from the validated descriptor may bypass dynamic
// admission. Never expose a module-wide constructor for arbitrary numeric pairs.
function distinct(reasons) {
  return [...new Map(reasons.map(reason => [reason.suffix, reason])).values()];
}

export function swiftWireOwner(canonical) {
  const members = distinct(canonical).map(({branch, alias}) => {
    const symbol = alias[0].toLowerCase() + alias.slice(1);
    return "  static let " + symbol + " = Self(branch: ." + branch.name + ", reason: ." + symbol + ")";
  }).join("\n");
  return header.join("\n") + "\n\n" + `import ReallyMeCryptoProto

public struct ReallyMeCryptoWireError: Equatable, Sendable {
  public let branch: ReallyMeCryptoWireErrorBranch
  public let reason: ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason

  public var reasonCode: Int {
    reason.rawValue
  }

  public static func tryNew(
    branch: ReallyMeCryptoWireErrorBranch,
    reason: ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason
  ) throws(ReallyMeCryptoWireErrorValidationError) -> ReallyMeCryptoWireError {
    if reason == .unspecified {
      throw ReallyMeCryptoWireErrorValidationError.unspecifiedReason
    }
    guard
      ReallyMeCryptoProtoAdapters.reasonCodeMatchesBranch(
        branch: branch,
        reasonCode: reason.rawValue
      )
    else {
      if case .UNRECOGNIZED = reason {
        throw ReallyMeCryptoWireErrorValidationError.reasonCodeOutOfRange
      }
      throw ReallyMeCryptoWireErrorValidationError.branchReasonMismatch
    }
    return ReallyMeCryptoWireError(branch: branch, reason: reason)
  }

  private init(branch: ReallyMeCryptoWireErrorBranch, reason: ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason) {
    self.branch = branch
    self.reason = reason
  }

${members}
}

public enum ReallyMeCryptoProtoAdapters {}
`;
}

export function kotlinWireOwner(canonical, reasons, metadata) {
  const statuses = nativeStatuses(metadata, "kotlin_native_status", "KOTLIN_NATIVE_", 1);
  // A successful native status cannot be represented by an error envelope.
  const mappings = {
    OK: "BACKEND_INVALID_STATE",
    INVALID_INPUT: "PRIMITIVE_INVALID_PARAMETER",
    AUTHENTICATION_FAILED: "PRIMITIVE_AUTHENTICATION_FAILED",
    UNSUPPORTED_ALGORITHM: "PROVIDER_UNSUPPORTED_ALGORITHM",
    PROVIDER_UNAVAILABLE: "PROVIDER_UNAVAILABLE",
    BACKEND_INTERNAL: "BACKEND_INTERNAL",
    INVALID_SIGNATURE: "PRIMITIVE_INVALID_SIGNATURE",
  };
  if (statuses.size !== Object.keys(mappings).length) throw new TypeError("review Kotlin native statuses");
  const native = [], cases = [];
  for (const status of statuses.keys()) {
    const reason = reasons.find(item => item.suffix === mappings[status]);
    if (!reason?.branch) throw new TypeError("missing status error reason " + status);
    native.push(reason);
    cases.push("        ReallyMeNativeStatus." + status + " -> ReallyMeCryptoWireError." + reason.suffix);
  }
  const members = distinct([...canonical, ...native]).map(({name, suffix, branch}) => [
    "        internal val " + suffix + ": ReallyMeCryptoWireError =",
    "            ReallyMeCryptoWireError(",
    "                ReallyMeCryptoWireErrorBranch." + branch.name.toUpperCase() + ",",
    "                CryptoErrorReason." + name + ".number,",
    "            )",
  ].join("\n")).join("\n");
  return header.join("\n") + "\n\n" + `package me.really.crypto.proto

import me.really.crypto.ReallyMeNativeStatus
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

${members}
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

    override fun toString(): String = "ReallyMeCryptoWireError(branch=\$branch, reasonCode=\$reasonCode)"
}

internal fun nativeStatusError(value: ReallyMeNativeStatus): ReallyMeCryptoWireError =
    when (value) {
${cases.join("\n")}
    }
`;
}
