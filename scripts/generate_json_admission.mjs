// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { format, header, origin } from "./generate_rust_views.mjs";

// Admission is decided before decoding any payload. Only reviewed request
// types may use ProtoJSON. New operations remain binary-only by default.
export function jsonAdmission(document, metadata = sdkDescriptor()) {
  const selectors = metadata.file.find(item => item.name === "reallyme/crypto/sdk/v1/selectors.proto");
  const reviews = selectors?.options?.["[reallyme.crypto.sdk.v1.proto_json_request]"];
  if (!Array.isArray(reviews) || !reviews.length) throw new TypeError("missing ProtoJSON admission policy");
  const approved = new Set();
  for (const entry of reviews) {
    const keys = Object.keys(entry);
    const value = entry[keys[0]];
    if (keys.length !== 1 || approved.has(keys[0]) || !value || typeof value !== "object" ||
        Array.isArray(value) || Object.keys(value).length !== 0) {
      throw new TypeError("invalid ProtoJSON admission marker");
    }
    approved.add(keys[0]);
  }
  const file = document.file.find(item => item.name === origin);
  const request = file.messageType.find(item => item.name === "CryptoOperationRequest");
  if (request?.oneofDecl?.length !== 1 || request.oneofDecl[0].name !== "operation") {
    throw new TypeError("invalid operation oneof");
  }
  const seen = new Set();
  const arms = [];
  const variants = [];
  for (const field of request.field) {
    const key = field.jsonName;
    const canonical = field.name.replace(/_([a-z0-9])/gu, (_, c) => c.toUpperCase());
    const type = "Crypto" + canonical[0].toUpperCase() + canonical.slice(1) + "Request";
    if (!/^[a-z][a-zA-Z0-9]*$/u.test(key) || key !== canonical || seen.has(key) ||
        field.oneofIndex !== 0 || field.proto3Optional || field.label !== "LABEL_OPTIONAL" ||
        field.type !== "TYPE_MESSAGE" || field.typeName !== ".reallyme.crypto.v1." + type) {
      throw new TypeError("invalid operation selector");
    }
    seen.add(key);
    const policy = approved.delete(key) ? "Allowed" : "SecretBearing";
    if (policy === "Allowed") variants.push("Operation::" + canonical[0].toUpperCase() + canonical.slice(1) + "(_)");
    arms.push('b"' + key + '" => Some(JsonOperationPolicy::' + policy + '),');
  }
  if (approved.size) throw new TypeError("missing reviewed operation");
  return format([...header, "",
    "const _: fn(&[u8]) -> Result<" + request.name + ", CryptoWireError> = self::decode_operation_request;",
    "const _: fn(&[u8]) -> Result<" + request.name + ", CryptoWireError> = self::decode_operation_request_json;",
    "", "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
    "enum JsonOperationPolicy { Allowed, SecretBearing }", "",
    "fn classify_json_operation(key: &[u8]) -> Option<JsonOperationPolicy> {",
    "match key {", ...arms, "_ => None,", "}", "}", "",
    "// Decode only the reviewed message. ProtoJSON null can otherwise leave the oneof unset.",
    "fn decode_reviewed_request(bytes: &[u8]) -> Result<" + request.name + ", CryptoWireError> {",
    "use crate::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_operation_request::Operation;",
    "let message = serde_json::from_slice::<" + request.name + ">(bytes).map_err(|_| malformed_json_error())?;",
    "match message.operation.as_ref() {",
    "Some(" + variants.join(" | ") + ") => {},",
    "Some(_) => return Err(secret_json_operation_error()),",
    "None => return Err(malformed_json_error()),",
    "}",
    "if crate::wire::encoded_length(&message)? > crate::wire::MAX_CRYPTO_PROTO_MESSAGE_BYTES {",
    "return Err(resource_limit_error());", "}", "Ok(message)", "}"]);
}
