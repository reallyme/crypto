// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { format, header } from "./generate_rust_views.mjs";

const schema = "reallyme/crypto/vectors/v1/vectors.proto";
const metadata = new Set("alg crv curve harness hash key_format kty mode multikey_status name package parameter_set profile public_key_format scheme secret_key_format status version".split(" "));

function fieldType(field, records) {
  if (field.type === "TYPE_STRING") {
    if (field.proto3Optional) return "Option<String>";
    return field.label === "LABEL_REPEATED" || metadata.has(field.name) ? "&'static str" : "String";
  }
  if (field.type === "TYPE_UINT32") {
    if (/^(?:kem|kdf|aead)_id$/u.test(field.name)) return "u16";
    return /_(?:len|length)$/u.test(field.name) ? "usize" : "u32";
  }
  if (field.type === "TYPE_MESSAGE") {
    const name = field.typeName.replace(/^\.reallyme\.crypto\.vectors\.v1\./u, "");
    if (records.has(name)) return name;
  }
  throw new TypeError("unsupported vector field");
}

// Existing external readers expect the negative ECDSA cases at the top level.
// Share the nested Rust owner only where the schema declares the exact suffix.
export function vectorViews(document, fixtures) {
  const file = fixtures.file.find(item => item.name === schema && item.package === "reallyme.crypto.vectors.v1");
  const crypto = document.file.find(item => item.package === "reallyme.crypto.v1" && item.name.endsWith("/crypto.proto"));
  const request = crypto?.messageType.find(item => item.name === "CryptoOperationRequest");
  if (!file || !request?.field.some(field => field.name === "hash" && field.typeName === ".reallyme.crypto.v1.CryptoHashRequest")) {
    throw new TypeError("missing conformance contracts");
  }
  const records = new Map(file.messageType.map(record => [record.name, record.field]));
  const suffix = records.get("EcdsaInvalidEncodings");
  if (!suffix?.length) throw new TypeError("missing ECDSA cases");
  const lines = [...header, "// source: " + schema, "",
    "trait Fixture: serde::Serialize {",
    "fn fixture_bytes(&self) -> Result<Vec<u8>, VectorGenError> {",
    "serde_json::to_vec_pretty(self).map_err(|_| VectorGenError::SerializeJson) } }",
    "fn hash_request_text(request: &CryptoOperationRequest) -> Result<String, VectorGenError> {",
    "serde_json::to_string(request).map_err(|_| VectorGenError::SerializeJson) }"];
  for (const [name, fields] of records) {
    if (!/^[A-Z][A-Za-z0-9]+$/u.test(name) || !fields?.length) throw new TypeError("invalid vector record");
    const grouped = name === "P256Vector" || name === "Sec1EcdsaVector";
    const ordinary = grouped ? fields.length - suffix.length : fields.length;
    lines.push("#[derive(serde::Serialize)]", "struct " + name + " {");
    for (const [i, field] of fields.entries()) {
      if (field.jsonName !== field.name || !/^[a-z][a-z_0-9]*$/u.test(field.name) || field.number !== i + 1 ||
          (field.oneofIndex !== undefined) !== Boolean(field.proto3Optional) ||
          !["LABEL_OPTIONAL", "LABEL_REPEATED"].includes(field.label)) throw new TypeError("invalid fixture member");
      if (i >= ordinary) {
        const expected = suffix[i - ordinary];
        if (field.name !== expected.name || field.type !== expected.type || field.label !== expected.label ||
            field.proto3Optional !== expected.proto3Optional) throw new TypeError("changed ECDSA cases");
        continue;
      }
      let type = fieldType(field, records);
      if (field.label === "LABEL_REPEATED") type = "Vec<" + type + ">";
      lines.push(field.name + ": " + type + ",");
    }
    if (grouped) lines.push("#[serde(flatten)] invalid_encodings: EcdsaInvalidEncodings,");
    lines.push("}", "impl Fixture for " + name + " {}");
  }
  return format(lines);
}

export function fixtureDescriptor() {
  return JSON.parse(execFileSync("buf", [
    "build", "contracts/vectors", "--exclude-source-info", "--as-file-descriptor-set", "-o", "-#format=json",
  ], { cwd: new URL("../", import.meta.url), maxBuffer: 1048576, timeout: 30000 }));
}
