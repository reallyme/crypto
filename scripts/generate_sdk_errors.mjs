// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { parseErrorDescriptorDocument } from "./generate_error_contract.mjs";
import { kotlinNativeErrors, kotlinWireOwner, nativeErrors, swiftNativeErrors, swiftWireOwner } from "./generate_wire_error_owners.mjs";
import { header } from "./generate_rust_views.mjs";

const camel = value => value[0].toLowerCase() + value.slice(1);
const pascal = value => value.split("_").map(word => word[0] + word.slice(1).toLowerCase()).join("");
const source = lines => [...header, "// profiles: reallyme/crypto/sdk/v1/errors.proto", "", ...lines, ""].join("\n");

function symbols(file, type, prefix) {
  const values = file.enumType.find(item => item.name === type).value;
  const result = new Map();
  for (const {name, number} of values) {
    if (number === 0 && name === prefix + "UNSPECIFIED") continue;
    const suffix = name.slice(prefix.length);
    if (!name.startsWith(prefix) || !/^[A-Z]+(?:_[A-Z]+)*$/.test(suffix) || result.has(name)) {
      throw new TypeError("invalid SDK error symbol");
    }
    result.set(name, suffix);
  }
  return result;
}

export function wireValidationErrors(metadata) {
  const file = metadata.file.find(item => item.name === "reallyme/crypto/sdk/v1/errors.proto");
  const errors = [...symbols(file, "WireErrorValidationError", "WIRE_ERROR_VALIDATION_ERROR_").values()];
  if (!errors.length) throw new TypeError("missing wire error diagnostics");
  return {
    swift: errors.map(key => "  case " + camel(pascal(key))),
    kotlin: errors.map(key => "    " + key + ","),
    typescript: errors.map(key => '"' + key.toLowerCase().replaceAll("_", "-") + '"').join(" | "),
  };
}

export function errorGroups(document, metadata) {
  const file = metadata.file.find(item => item.name === "reallyme/crypto/sdk/v1/errors.proto");
  const categories = symbols(file, "SdkErrorCategory", "SDK_ERROR_CATEGORY_");
  const loaders = symbols(file, "SwiftLoaderError", "SWIFT_LOADER_ERROR_");
  const reasons = new Map(parseErrorDescriptorDocument(document).reasons
    .filter(reason => reason.number !== 0).map(reason => [reason.name, reason]));
  function consume(map, key) {
    const value = map.get(key);
    if (!map.delete(key)) throw new TypeError("duplicate or unknown SDK error mapping");
    return value;
  }
  const groups = new Map();
  for (const row of file.options["[reallyme.crypto.sdk.v1.sdk_error]"]) {
    const {category, description, canonicalReason, additionalReasons = [], swiftLoaderErrors = []} = row;
    if (typeof description !== "string" || !/^[A-Za-z][A-Za-z ,:-]{1,98}\.$/.test(description)) {
      throw new TypeError("invalid SDK error description");
    }
    const code = consume(categories, category);
    groups.set(category, {
      code, description,
      reasons: [canonicalReason, ...additionalReasons].map(key => consume(reasons, key)),
      loaders: swiftLoaderErrors.map(key => camel(pascal(consume(loaders, key)))),
      swift: row.swiftProjection ?? category,
      typescript: row.typescriptProjection ?? category,
      kotlin: category,
    });
  }
  if (categories.size || loaders.size || reasons.size) throw new TypeError("incomplete SDK error mapping");
  for (const group of groups.values()) {
    if (!groups.has(group.swift) || !groups.has(group.typescript)) throw new TypeError("unknown SDK error target");
    if (group.loaders.length && group.reasons[0].branch.name !== "backend") {
      throw new TypeError("Swift loader errors require a backend reason");
    }
  }
  for (const [category, group] of groups) {
    if ((group.loaders.length || group.code === "INVALID_INPUT") && group.swift !== category) {
      throw new TypeError("unreachable Swift error category");
    }
  }
  return groups;
}

// Projection is deliberately one step. A Swift hardware error can become
// unsupportedPlatform even though unsupportedBackend decodes as unsupportedAlgorithm.
function project(groups, lane) {
  const active = new Map();
  for (const group of groups.values()) {
    const target = groups.get(group[lane]);
    if (!active.has(target)) active.set(target, []);
    active.get(target).push(...group.reasons);
  }
  return [...active].map(([target, reasons]) => ({
    ...target, reasons, canonical: target.reasons[0], name: pascal(target.code),
  }));
}

function kotlin(rows, statuses) {
  return [
    ["Errors.kt", source([
      "package me.really.crypto", "",
      "/** Fixed messages keep user input and key material out of diagnostics. */",
      "public sealed class ReallyMeCryptoException(message: String) : Exception(message) {",
      ...rows.flatMap(({name, description, code}, index) => [
        ...(index ? [""] : []),
        "    /** " + description + " */",
        '    public class ' + name + ' : ReallyMeCryptoException("' + code.toLowerCase().replaceAll("_", " ") + '")',
      ]), "}", ...kotlinNativeErrors(statuses),
    ])],
    ["proto/ErrorProjections.kt", source([
      "package me.really.crypto.proto", "",
      "import me.really.crypto.ReallyMeCryptoException",
      "import me.really.crypto.v1.CryptoErrorReason", "",
      "internal fun facadeErrorForReason(value: CryptoErrorReason): ReallyMeCryptoException =",
      "    when (value) {",
      ...rows.flatMap(({name, reasons}) => [
        ...reasons.map(reason => "        CryptoErrorReason." + reason.name + ","),
        ...(name === "InvalidInput" ? ["        CryptoErrorReason.CRYPTO_ERROR_REASON_UNSPECIFIED,", "        CryptoErrorReason.UNRECOGNIZED,"] : []),
        "        -> ReallyMeCryptoException." + name + "()",
      ]), "    }", "",
      "internal fun canonicalWireError(value: ReallyMeCryptoException): ReallyMeCryptoWireError =",
      "    when (value) {",
      ...rows.flatMap(({name, canonical}) => [
        "        is ReallyMeCryptoException." + name + " ->",
        "            ReallyMeCryptoWireError." + canonical.suffix,
      ]), "    }",
    ])],
  ];
}

function swift(rows, lane, metadata) {
  if (lane === "swift") return [["Errors.swift", source([
    "/// Errors carry no user-provided data or key material.",
    "public enum ReallyMeCryptoError: Error, Equatable, Sendable {",
    ...rows.flatMap(({name, loaders, description}) => [
      "  /// " + description,
      "  case " + camel(name),
      ...loaders.map(item => "  case " + item),
    ]), "}", ...swiftNativeErrors(nativeErrors(metadata, rows, true)),
  ])]];
  return [["ErrorProjections.swift", source([
    "import ReallyMeCrypto", "import ReallyMeCryptoProto", "",
    "extension ReallyMeCryptoProtoAdapters {",
    "  static func facadeErrorForReason(",
    "    _ value: ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason",
    "  ) -> ReallyMeCryptoError {",
    "    switch value {",
    ...rows.flatMap(({name, reasons}) => [
      "    case ." + [...reasons.map(reason => camel(reason.alias)),
        ...(name === "InvalidInput" ? ["unspecified", "UNRECOGNIZED"] : [])].join(",\n      .") + ":",
      "      return ." + camel(name),
    ]), "    }", "  }", "",
    "  static func canonicalWireError(_ value: ReallyMeCryptoError) -> ReallyMeCryptoWireError {",
    "    switch value {",
    ...rows.flatMap(({name, loaders, canonical}) => [
      "    case ." + [camel(name), ...loaders].join(", .") + ":",
      "      return ." + camel(canonical.alias),
    ]), "    }", "  }", "}",
  ])]];
}

function typescript(rows) {
  const key = code => '"' + code.toLowerCase().replaceAll("_", "-") + '"';
  return [["errorProjections.ts", source([
    'import type { ReallyMeCryptoErrorCode } from "../errors.js";',
    'import { CryptoErrorReason } from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";',
    'import type { ReallyMeCryptoWireError } from "./sdk-models.js";', "",
    "export type KnownErrorReason = Exclude<CryptoErrorReason, CryptoErrorReason.UNSPECIFIED>;", "",
    "export const facadeErrorCodes: Readonly<Record<KnownErrorReason, ReallyMeCryptoErrorCode>> = Object.freeze({",
    ...rows.flatMap(({code, reasons}) => reasons.map(reason =>
      "  [CryptoErrorReason." + reason.suffix + "]: " + key(code) + ",")),
    "});", "",
    "export const facadeErrorReasons: Readonly<Record<ReallyMeCryptoErrorCode, ReallyMeCryptoWireError>> = Object.freeze({",
    ...rows.map(({code, canonical}) =>
      "  " + key(code) + ': Object.freeze({ branch: "' + canonical.branch.name + '", reason: CryptoErrorReason.' + canonical.suffix + " }),"),
    "});",
  ])]];
}

export function sdkErrorViews(document, metadata, lane) {
  if (lane === "android") return [];
  const rows = project(errorGroups(document, metadata), lane === "swift-adapters" ? "swift" : lane);
  const {branches, reasons} = parseErrorDescriptorDocument(document);
  const malformed = reasons.find(reason => reason.suffix === "PRIMITIVE_MALFORMED_PROTOBUF");
  if (!malformed?.branch) throw new TypeError("missing malformed envelope reason");
  const canonical = [...rows.map(row => row.canonical), malformed];
  if (lane === "kotlin") {
    const statuses = nativeErrors(metadata, rows, false);
    return [...kotlin(rows, statuses),
      ["proto/WireError.kt", kotlinWireOwner(canonical, statuses)], ["proto/WireErrorAdapters.kt", kotlinWire(branches, malformed)]];
  }
  if (lane === "typescript") return [...typescript(rows), ["wireErrors.ts", typescriptWire(branches, malformed)]];
  if (lane === "swift-adapters") return [...swift(rows, lane), ["WireError.swift", swiftWireOwner(canonical)],
    ["WireErrorAdapters.swift", swiftWire(branches, malformed)]];
  return swift(rows, lane, metadata);
}

function typescriptWire(branches, malformed) {
  return source([`import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { ReallyMeCryptoError } from "../errors.js";
import { facadeErrorCodes, facadeErrorReasons, type KnownErrorReason } from "./errorProjections.js";
import {
${branches.map(({rust}) => "  Crypto" + rust + "ErrorSchema,").join("\n")}
  CryptoErrorReason,
  CryptoErrorSchema,
} from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";
import type { CryptoError } from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";
import type { ReallyMeCryptoWireError, ReallyMeCryptoWireErrorBranch } from "./sdk-models.js";
import { type ReallyMeCryptoWireErrorValidationResult, CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT, cryptoErrorReasonCodeMatchesBranch } from "./wireLimits.js";
import { ensureByteArrayAtMost } from "../validateBytes.js";

const isKnownErrorReason = (reason: unknown): reason is KnownErrorReason =>
  typeof reason === "number" && Number.isInteger(reason) && Object.hasOwn(facadeErrorCodes, reason);

const consistentWireReason = (
  branch: ReallyMeCryptoWireErrorBranch,
  reason: CryptoErrorReason,
  reasonCode: number | undefined,
): boolean => cryptoErrorReasonCodeMatchesBranch(branch, reason) &&
  (reasonCode === undefined || reasonCode === reason);

export const cryptoWireErrorToProto = (
  error: ReallyMeCryptoWireError,
): CryptoError => {
  const { branch, reason, reasonCode } = error;
  if (!consistentWireReason(branch, reason, reasonCode)) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  switch (branch) {
${branches.map(({name, rust}) => `    case "${name}":
      return create(CryptoErrorSchema, {
        error: { case: "${name}", value: create(Crypto${rust}ErrorSchema, { reason }) },
      });`).join("\n")}
  }
};

// Preserve the distinction between an invalid envelope and a valid report
// that another message was malformed. Only the standalone decoder maps both
// cases to the same public error.
export const validatedWireError = (value: CryptoError): ReallyMeCryptoWireError | undefined => {
  const selected = value.error;
  const detail = selected?.value;
  if (!detail || value.$unknown?.length || detail.$unknown?.length) {
    return undefined;
  }
  const result = cryptoWireErrorTryNew(selected.case, detail.reason);
  return result.ok ? result.value : undefined;
};

export const cryptoWireErrorFromProto = (value: CryptoError): ReallyMeCryptoWireError =>
  validatedWireError(value) ?? malformedCryptoErrorEnvelope();

export const cryptoWireErrorToProtoBytes = (
  error: ReallyMeCryptoWireError,
): Uint8Array => toBinary(CryptoErrorSchema, cryptoWireErrorToProto(error));

export const cryptoWireErrorFromProtoBytes = (
  bytes: Uint8Array,
): ReallyMeCryptoWireError => {
  try {
    ensureByteArrayAtMost(bytes, CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT);
    return cryptoWireErrorFromProto(fromBinary(CryptoErrorSchema, bytes));
  } catch {
    return malformedCryptoErrorEnvelope();
  }
};

export const cryptoWireErrorTryNew = (
  branch: ReallyMeCryptoWireErrorBranch,
  reason: CryptoErrorReason,
): ReallyMeCryptoWireErrorValidationResult => {
  if (reason === CryptoErrorReason.UNSPECIFIED) {
    return { ok: false, error: "unspecified-reason" };
  }
  if (!cryptoErrorReasonCodeMatchesBranch(branch, reason)) {
    return {
      ok: false,
      error: isKnownErrorReason(reason) ? "branch-reason-mismatch" : "reason-code-out-of-range",
    };
  }
  return { ok: true, value: { branch, reason, reasonCode: reason } };
};

const malformedCryptoErrorEnvelope = (): ReallyMeCryptoWireError => ({
  branch: "${malformed.branch.name}",
  reason: CryptoErrorReason.${malformed.suffix},
  reasonCode: CryptoErrorReason.${malformed.suffix},
});

export const cryptoWireErrorToFacadeError = (
  { branch, reason, reasonCode }: ReallyMeCryptoWireError,
): ReallyMeCryptoError => new ReallyMeCryptoError(
  consistentWireReason(branch, reason, reasonCode) && isKnownErrorReason(reason)
    ? facadeErrorCodes[reason]
    : "provider-failure",
);

export const cryptoErrorToProto = (error: ReallyMeCryptoError): CryptoError => {
  const code = error.code;
  const known = typeof code === "string" && Object.hasOwn(facadeErrorReasons, code);
  return cryptoWireErrorToProto(facadeErrorReasons[known ? code : "invalid-input"]);
};

export const cryptoErrorToProtoBytes = (error: ReallyMeCryptoError): Uint8Array =>
  toBinary(CryptoErrorSchema, cryptoErrorToProto(error));

export const cryptoErrorFromProto = (value: CryptoError): ReallyMeCryptoError =>
  cryptoWireErrorToFacadeError(cryptoWireErrorFromProto(value));

export const cryptoErrorFromProtoBytes = (bytes: Uint8Array): ReallyMeCryptoError =>
  cryptoWireErrorToFacadeError(cryptoWireErrorFromProtoBytes(bytes));`]);
}

function swiftWire(branches, malformed) {
  return source([`import Foundation
import ReallyMeCrypto
import ReallyMeCryptoProto
import SwiftProtobuf

extension ReallyMeCryptoProtoAdapters {
  public static func wireError(
    fromProto value: ReallyMeCryptoProto.ReallyMeProtoCryptoError
  ) -> ReallyMeCryptoWireError {
    validatedWireError(value) ?? malformedCryptoErrorEnvelope()
  }

  // A malformed envelope and a valid report of malformed protobuf are
  // distinct when the error is embedded in a verification result.
  static func validatedWireError(
    _ value: ReallyMeCryptoProto.ReallyMeProtoCryptoError
  ) -> ReallyMeCryptoWireError? {
    guard value.unknownFields.data.isEmpty else { return nil }
    switch value.error {
${branches.map(({name}) => `    case .${name}(let error):
      guard error.unknownFields.data.isEmpty else { return nil }
      return strictWireError(branch: .${name}, reason: error.reason)`).join("\n")}
    case nil:
      return nil
    }
  }

  public static func wireError(fromProtoErrorBytes bytes: [UInt8]) throws(ReallyMeCryptoError)
    -> ReallyMeCryptoWireError
  {
    guard bytes.count <= errorEnvelopeDecodeLimit else { return malformedCryptoErrorEnvelope() }
    do {
      let error = try ReallyMeCryptoProto.ReallyMeProtoCryptoError(
        serializedBytes: try checkedProtoBytes(bytes)
      )
      return wireError(fromProto: error)
    } catch {
      return malformedCryptoErrorEnvelope()
    }
  }

  public static func wireErrorToProto(
    _ value: ReallyMeCryptoWireError
  ) -> ReallyMeCryptoProto.ReallyMeProtoCryptoError {
    var error = ReallyMeCryptoProto.ReallyMeProtoCryptoError()
    switch value.branch {
${branches.map(({name, rust}) => `    case .${name}:
      var detail = ReallyMeCryptoProto.ReallyMeProtoCrypto${rust}Error()
      detail.reason = value.reason
      error.${name} = detail`).join("\n")}
    }
    return error
  }

  public static func wireErrorToProtoBytes(_ value: ReallyMeCryptoWireError)
    throws(ReallyMeCryptoError) -> [UInt8]
  {
    do {
      return try wireErrorToProto(value).serializedBytes()
    } catch {
      throw ReallyMeCryptoError.providerFailure
    }
  }

  public static func facadeError(fromWireError value: ReallyMeCryptoWireError)
    -> ReallyMeCryptoError
  {
    facadeErrorForReason(value.reason)
  }

  public static func fromProto(
    _ value: ReallyMeCryptoProto.ReallyMeProtoCryptoError
  ) -> ReallyMeCryptoError {
    facadeError(fromWireError: wireError(fromProto: value))
  }

  public static func fromProtoErrorBytes(_ bytes: [UInt8]) throws(ReallyMeCryptoError)
    -> ReallyMeCryptoError
  {
    facadeError(fromWireError: try wireError(fromProtoErrorBytes: bytes))
  }

  public static func toProto(
    _ value: ReallyMeCryptoError
  ) -> ReallyMeCryptoProto.ReallyMeProtoCryptoError {
    wireErrorToProto(canonicalWireError(value))
  }

  public static func toProtoBytes(_ value: ReallyMeCryptoError) throws(ReallyMeCryptoError)
    -> [UInt8]
  {
    try wireErrorToProtoBytes(canonicalWireError(value))
  }

  private static func strictWireError(
    branch: ReallyMeCryptoWireErrorBranch,
    reason: ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason
  ) -> ReallyMeCryptoWireError? {
    do {
      return try ReallyMeCryptoWireError.tryNew(branch: branch, reason: reason)
    } catch {
      return nil
    }
  }

  private static func malformedCryptoErrorEnvelope() -> ReallyMeCryptoWireError {
    .${camel(malformed.alias)}
  }
}`]);
}

function kotlinWire(branches, malformed) {
  return source([`package me.really.crypto.proto

import com.google.protobuf.InvalidProtocolBufferException
import me.really.crypto.ReallyMeCryptoException
import me.really.crypto.ReallyMeNativeStatus
${[...branches.map(({rust}) => "Crypto" + rust + "Error"), "CryptoError"]
    .sort().map(type => "import me.really.crypto.v1." + type).join("\n")}

public interface ReallyMeCryptoProtoErrorAdapters {
    public fun wireErrorFromProto(value: CryptoError): ReallyMeCryptoWireError =
        validatedWireError(value) ?: malformedCryptoErrorEnvelope()

    public fun wireErrorFromProtoBytes(bytes: ByteArray): ReallyMeCryptoWireError {
        if (bytes.size > CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT) return malformedCryptoErrorEnvelope()
        return try {
            wireErrorFromProto(CryptoError.parseFrom(checkedProtoBytes(bytes)))
        } catch (_: InvalidProtocolBufferException) {
            malformedCryptoErrorEnvelope()
        } catch (_: ReallyMeCryptoException.InvalidInput) {
            malformedCryptoErrorEnvelope()
        }
    }

    public fun wireErrorToProto(value: ReallyMeCryptoWireError): CryptoError = encodeWireError(value)

    public fun wireErrorToProtoBytes(value: ReallyMeCryptoWireError): ByteArray = wireErrorToProto(value).toByteArray()

    public fun facadeErrorFromWireError(value: ReallyMeCryptoWireError): ReallyMeCryptoException =
        value.knownReason?.let(::facadeErrorForReason) ?: ReallyMeCryptoException.ProviderFailure()

    public fun wireErrorFromNativeStatus(value: ReallyMeNativeStatus): ReallyMeCryptoWireError =
        nativeStatusError(value)

    public fun fromProto(value: CryptoError): ReallyMeCryptoException =
        facadeErrorFromWireError(wireErrorFromProto(value))

    public fun fromProtoErrorBytes(bytes: ByteArray): ReallyMeCryptoException =
        facadeErrorFromWireError(wireErrorFromProtoBytes(bytes))

    public fun toProto(value: ReallyMeCryptoException): CryptoError = wireErrorToProto(canonicalWireError(value))

    public fun toProtoBytes(value: ReallyMeCryptoException): ByteArray = toProto(value).toByteArray()

    private fun malformedCryptoErrorEnvelope(): ReallyMeCryptoWireError =
        ReallyMeCryptoWireError.${malformed.suffix}
}

internal fun validatedWireError(value: CryptoError): ReallyMeCryptoWireError? {
    val wire =
        when (value.errorCase) {
${branches.map(({name}) => `            CryptoError.ErrorCase.${name.toUpperCase()} ->
                strictWireError(ReallyMeCryptoWireErrorBranch.${name.toUpperCase()}, value.${name}.reasonValue)`).join("\n")}
            CryptoError.ErrorCase.ERROR_NOT_SET, null -> null
        }

    // Protobuf Lite retains unknown fields in equality but has no public
    // unknown-field accessor. Compare typed messages, allowing valid
    // alternative wire encodings and future reasons within the branch.
    return wire?.takeIf { encodeWireError(it) == value }
}

private fun strictWireError(branch: ReallyMeCryptoWireErrorBranch, reasonCode: Int): ReallyMeCryptoWireError? =
    when (val result = ReallyMeCryptoWireError.tryFromReasonCode(branch, reasonCode)) {
        is ReallyMeCryptoWireErrorValidationResult.Success -> result.value
        is ReallyMeCryptoWireErrorValidationResult.Failure -> null
    }

private fun encodeWireError(value: ReallyMeCryptoWireError): CryptoError =
    when (value.branch) {
${branches.map(({name, rust}) => `        ReallyMeCryptoWireErrorBranch.${name.toUpperCase()} ->
            CryptoError
                .newBuilder()
                .set${rust}(Crypto${rust}Error.newBuilder().setReasonValue(value.reasonCode))
                .build()`).join("\n")}
    }`]);
}
