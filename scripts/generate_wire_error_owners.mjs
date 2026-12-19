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
    const line = "  static let " + symbol + " = Self(branch: ." + branch.name + ", reason: ." + symbol + ")";
    return line.length > 100
      ? "  static let " + symbol + " = Self(\n    branch: ." + branch.name + ", reason: ." + symbol + ")"
      : line;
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

  private init(
    branch: ReallyMeCryptoWireErrorBranch,
    reason: ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason
  ) {
    self.branch = branch
    self.reason = reason
  }

${members}
}

public enum ReallyMeCryptoProtoAdapters {}
`;
}

// Check both registries together. A removed symbol, a success mapped to
// failure, or a reason outside its declared category must fail generation.
export function nativeErrors(metadata, rows, swift) {
  const file = metadata.file.find(item => item.name === "reallyme/crypto/sdk/v1/errors.proto");
  const ffi = nativeStatuses(metadata, "ffi_status", "CRYPTO_", -1);
  const jni = nativeStatuses(metadata, "kotlin_native_status", "KOTLIN_NATIVE_", 1);
  const pending = new Set();
  for (const [prefix, entries] of [["CRYPTO_", ffi], ["KOTLIN_NATIVE_", jni]]) {
    for (const [key, code] of entries) if (code !== 0) pending.add(prefix + key);
  }
  const mappings = new Map();
  for (const group of file.options["[reallyme.crypto.sdk.v1.sdk_error]"]) {
    const allowed = new Set([group.canonicalReason, ...(group.additionalReasons ?? [])]);
    for (const {nativeName, reason} of group.nativeStatus ?? []) {
      if (!pending.delete(nativeName) || !allowed.has(reason)) throw new TypeError("invalid native error mapping");
      mappings.set(nativeName, reason);
    }
  }
  if (pending.size) throw new TypeError("incomplete native error mapping");
  const selected = new Map();
  for (const status of (swift ? ffi : jni).keys()) {
    if (swift && status === "OK") continue;
    // Translating success into a Kotlin exception is a caller state error.
    const wire = status === "OK" ? "CRYPTO_ERROR_REASON_BACKEND_INVALID_STATE" :
      mappings.get((swift ? "CRYPTO_" : "KOTLIN_NATIVE_") + status);
    const row = rows.find(entry => entry.reasons.some(reason => reason.name === wire));
    const reason = row?.reasons.find(item => item.name === wire);
    if (!reason?.branch) throw new TypeError("missing native status reason");
    selected.set(status, {name: row.name, reason});
  }
  return selected;
}

export function swiftNativeErrors(statuses) {
  const lines = ["", "extension ReallyMeRustCAbiStatus {",
    "  /// Translate a native failure without exposing provider diagnostics.",
    "  public static func throwIfError(_ status: Int32) throws(ReallyMeCryptoError) {",
    "    switch status {", "    case ok:", "      return"];
  for (const [status, {name}] of statuses) {
    const key = status.toLowerCase().replace(/_([a-z])/gu, (_, c) => c.toUpperCase());
    lines.push("    case " + key + ":", "      throw ReallyMeCryptoError." + name[0].toLowerCase() + name.slice(1));
  }
  return [...lines, "    default:", "      throw ReallyMeCryptoError.providerFailure", "    }", "  }", "}"];
}

export function kotlinNativeErrors(statuses) {
  return ["", "/** Translating success to an exception indicates invalid provider state. */",
    "public fun ReallyMeNativeStatus.toFacadeError(): ReallyMeCryptoException =", "    when (this) {",
    ...Array.from(statuses, ([status, {name}]) =>
      "        ReallyMeNativeStatus." + status + " -> ReallyMeCryptoException." + name + "()"), "    }"];
}

export function kotlinWireOwner(canonical, statuses) {
  const native = [], cases = [];
  for (const [status, {reason}] of statuses) {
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
