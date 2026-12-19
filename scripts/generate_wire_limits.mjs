// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { parseContractConstantsDescriptor, validateErrorReasonRanges } from "./generate_contract_constants.mjs";
import { parseErrorDescriptorDocument } from "./generate_error_contract.mjs";
import { wireValidationErrors } from "./generate_sdk_errors.mjs";
import { sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { responseTransports } from "./generate_sdk_operations.mjs";
import { format, header, origin } from "./generate_rust_views.mjs";
import { byteReader } from "./generate_sdk_widths.mjs";

// Algorithm selectors are closed, but a future reason in its allocated error
// branch must round-trip. Use the same checked ranges as the Rust projection.
export function wireLimits(document, metadata) {
  const errors = wireValidationErrors(metadata);
  const contract = parseErrorDescriptorDocument(document);
  const constants = parseContractConstantsDescriptor(metadata);
  validateErrorReasonRanges(contract, constants);
  const {limit, responseLimit, errorLimit} = wireBudgets(constants);
  const fields = constants.modules.find(module => module.name === "proto_wire").constants;
  const ranges = contract.branches.map(({name}) => {
    const key = name.toUpperCase();
    const bound = suffix => fields.find(field => field.name === key + "_REASON_CODE_" + suffix).value;
    return {name, key, min: bound("MIN"), max: bound("MAX")};
  });
  return {
    swiftResponse: [
      "extension ReallyMeRustCAbiOperationResponseProcessor {",
      "  static let maxOperationResponseBytes = " + responseLimit,
      "}", "",
    ].join("\n"),
    typescript: [
      'import type { ReallyMeCryptoWireError, ReallyMeCryptoWireErrorBranch } from "./sdk-models.js";',
      "",
      "export type ReallyMeCryptoWireErrorValidationCode = " + errors.typescript + ";",
      "export type ReallyMeCryptoWireErrorValidationResult =",
      "  | Readonly<{ ok: true; value: ReallyMeCryptoWireError }>",
      "  | Readonly<{ ok: false; error: ReallyMeCryptoWireErrorValidationCode }>;", "",
      "export const MAX_CRYPTO_PROTO_MESSAGE_BYTES = " + limit + ";",
      "export const MAX_CRYPTO_OPERATION_RESPONSE_BYTES = " + responseLimit + ";",
      "export const CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT = " + errorLimit + ";",
      "",
      "export function cryptoErrorReasonCodeMatchesBranch(branch: ReallyMeCryptoWireErrorBranch, code: number): boolean {",
      "  if (!Number.isInteger(code)) return false;",
      "  switch (branch) {",
      ...ranges.map(({name, min, max}) => '    case "' + name + '": return code >= ' + min + " && code <= " + max + ";"),
      "    default: return false;",
      "  }",
      "}",
      "",
    ].join("\n"),
    swift: [
      "public enum ReallyMeCryptoWireErrorValidationError: Error, Equatable, Sendable {",
      ...errors.swift, "}", "",
      "extension ReallyMeCryptoProtoAdapters {",
      "  static let maxProtoMessageBytes = " + limit,
      "  static let errorEnvelopeDecodeLimit = " + errorLimit,
      "",
      "  static func reasonCodeMatchesBranch(",
      "    branch: ReallyMeCryptoWireErrorBranch, reasonCode: Int",
      "  ) -> Bool {",
      "    switch branch {",
      ...ranges.map(({name, min, max}) => "    case ." + name + ": return (" + min + "..." + max + ").contains(reasonCode)"),
      "    }",
      "  }",
      "}",
      "",
    ].join("\n"),
    kotlin: [
      "public enum class ReallyMeCryptoWireErrorValidationError {", ...errors.kotlin, "}", "",
      "public sealed interface ReallyMeCryptoWireErrorValidationResult {",
      "    public data class Success(public val value: ReallyMeCryptoWireError) :",
      "        ReallyMeCryptoWireErrorValidationResult", "",
      "    public data class Failure(public val error: ReallyMeCryptoWireErrorValidationError) :",
      "        ReallyMeCryptoWireErrorValidationResult", "}", "",
      "internal const val MAX_CRYPTO_PROTO_MESSAGE_BYTES: Int = " + limit,
      "internal const val CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT: Int = " + errorLimit,
      "",
      "internal fun reasonCodeMatchesBranch(branch: ReallyMeCryptoWireErrorBranch, reasonCode: Int): Boolean =",
      "    when (branch) {",
      ...ranges.map(({key, min, max}) => "        ReallyMeCryptoWireErrorBranch." + key + " -> reasonCode in " + min + ".." + max),
      "    }",
      "",
    ].join("\n"),
  };
}

function wireBudgets(constants) {
  const bytes = byteReader(constants.modules, "proto_wire");
  const limit = bytes("MAX_CRYPTO_PROTO_MESSAGE_BYTES");
  const responseLimit = limit + bytes("MAX_CRYPTO_OPERATION_RESPONSE_OVERHEAD_BYTES");
  if (responseLimit > 0x7fff_ffff) throw new TypeError("operation response exceeds signed buffer capacity");
  const errorLimit = bytes("CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT");
  if (errorLimit > limit) throw new TypeError("error envelope exceeds message limit");
  return {limit, responseLimit, errorLimit};
}

// Keep response limits identical to the SDKs. Dispatch on the result's
// declared type so every verification branch receives the same status checks.
export function responseAdmission(document, constants = parseContractConstantsDescriptor(sdkDescriptor())) {
  responseTransports(document);
  const {responseLimit} = wireBudgets(constants);
  const schema = document.file.find(file => file.name === origin);
  const message = name => schema.messageType.find(item => item.name === name);
  const request = message("CryptoOperationRequest");
  const response = message("CryptoOperationResponse");
  const result = message("CryptoOperationResult");
  if (result.oneofDecl?.length !== 1 || result.oneofDecl[0].name !== "result" ||
      request.field.length !== result.field.length) throw new TypeError("unpaired operation results");
  const verify = [];
  const other = [];
  for (const field of result.field) {
    const pair = request.field.find(item => item.name === field.name);
    if (!pair || pair.number !== field.number || field.oneofIndex !== 0 || field.proto3Optional ||
        field.label !== "LABEL_OPTIONAL" || field.type !== "TYPE_MESSAGE") {
      throw new TypeError("invalid result branch " + field.name);
    }
    const verification = field.typeName === ".reallyme.crypto.v1.CryptoVerificationResult";
    if (field.name.endsWith("_verify") && !verification) throw new TypeError("invalid verification result");
    const variant = field.name.replace(/(?:^|_)([a-z])/gu, (_, letter) => letter.toUpperCase());
    const pattern = "CryptoOperationResultBranch::" + variant;
    if (verification) verify.push(pattern + "(verification)");
    else other.push(pattern + "(_)");
  }
  if (!verify.length || !other.length) throw new TypeError("missing operation result class");
  return format([...header, "",
    "/// Maximum encoded response size including protobuf envelope overhead.",
    "pub const MAX_CRYPTO_OPERATION_RESPONSE_BYTES: usize = " + responseLimit + ";",
    "const _: fn(&[u8]) -> Result<" + response.name + ", CryptoWireError> = self::decode_operation_response;",
    "const _: fn(&" + response.name + ") -> Result<Zeroizing<Vec<u8>>, CryptoWireError> = self::encode_operation_response;",
    "const _: fn(&" + response.name + ") -> Zeroizing<Vec<u8>> = self::encode_operation_response_or_error;",
    "fn validate_result(result: &CryptoOperationResultBranch) -> Result<(), CryptoWireError> {",
    "match result {", verify.join(" | ") + " => validate_verification_result(verification),",
    other.join(" | ") + " => Ok(()),", "}", "}"]);
}
