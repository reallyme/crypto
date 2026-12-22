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
  return messageType(field, records);
}

function messageType(field, records) {
  if (field.type === "TYPE_MESSAGE") {
    const prefix = ".reallyme.crypto.vectors.v1.";
    const name = field.typeName?.slice(prefix.length);
    if (field.typeName?.startsWith(prefix) && records.has(name)) return name;
  }
  throw new TypeError("unsupported vector field");
}

function fixtureRecords(fixtures) {
  const files = fixtures.file.filter(item => item.name === schema && item.package === "reallyme.crypto.vectors.v1");
  if (files.length !== 1 || !files[0].messageType?.length) throw new TypeError("missing vector schema");
  const records = new Map();
  for (const { name, field: fields } of files[0].messageType) {
    if (!/^[A-Z][A-Za-z0-9]+$/u.test(name) || !fields?.length || records.has(name)) {
      throw new TypeError("invalid vector record");
    }
    const names = new Set();
    for (const [index, field] of fields.entries()) {
      if (field.jsonName !== field.name || !/^[a-z][a-z_0-9]*$/u.test(field.name) || field.number !== index + 1 ||
          (field.oneofIndex !== undefined) !== Boolean(field.proto3Optional) || names.has(field.name) ||
          (field.proto3Optional && field.label !== "LABEL_OPTIONAL") ||
          !["LABEL_OPTIONAL", "LABEL_REPEATED"].includes(field.label)) throw new TypeError("invalid fixture member");
      names.add(field.name);
    }
    records.set(name, fields);
  }
  return records;
}

// Existing external readers expect the negative ECDSA cases at the top level.
// Share the nested Rust owner only where the schema declares the exact suffix.
export function vectorViews(document, fixtures) {
  const records = fixtureRecords(fixtures);
  const crypto = document.file.find(item => item.package === "reallyme.crypto.v1" && item.name.endsWith("/crypto.proto"));
  const request = crypto?.messageType.find(item => item.name === "CryptoOperationRequest");
  if (!request?.field.some(field => field.name === "hash" && field.typeName === ".reallyme.crypto.v1.CryptoHashRequest")) {
    throw new TypeError("missing conformance contracts");
  }
  const suffix = records.get("EcdsaInvalidEncodings");
  if (!suffix?.length) throw new TypeError("missing ECDSA cases");
  const lines = [...header, "// source: " + schema, "",
    "trait Fixture: serde::Serialize {",
    "fn fixture_bytes(&self) -> Result<Vec<u8>, VectorGenError> {",
    "serde_json::to_vec_pretty(self).map_err(|_| VectorGenError::SerializeJson) } }",
    "fn hash_request_text(request: &CryptoOperationRequest) -> Result<String, VectorGenError> {",
    "serde_json::to_string(request).map_err(|_| VectorGenError::SerializeJson) }"];
  for (const [name, fields] of records) {
    const grouped = name === "P256Vector" || name === "Sec1EcdsaVector";
    const ordinary = grouped ? fields.length - suffix.length : fields.length;
    lines.push("#[derive(serde::Serialize)]", "struct " + name + " {");
    for (const [i, field] of fields.entries()) {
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

// Keep the field names explicit. Automatic snake-case conversion is lossy
// for numeric identifiers such as sha2_256 and x_wing_768.
export function swiftVectorViews(fixtures) {
  const records = fixtureRecords(fixtures);
  const lines = [...header.slice(0, -1), "// source: " + schema, "", "import Foundation", "",
    "protocol VectorFixture: Decodable {}", "",
    "extension VectorFixture {",
    "  static func decodeFixture(_ data: Data) throws -> Self {",
    "    try JSONDecoder().decode(Self.self, from: data)", "  }", "}"];
  for (const [name, fields] of records) {
    const keys = new Map();
    lines.push("", "struct " + name + ": VectorFixture {");
    for (const field of fields) {
      const member = field.name.replace(/_([a-z])/gu, (_, letter) => letter.toUpperCase());
      if (keys.has(member)) throw new TypeError("duplicate vector property");
      keys.set(member, field.name);
      let type;
      if (field.type === "TYPE_STRING") type = "String";
      else if (field.type === "TYPE_UINT32") type = "UInt32";
      else type = messageType(field, records);
      if (field.label === "LABEL_REPEATED") type = "[" + type + "]";
      if (field.proto3Optional) type += "?";
      lines.push("  let " + member + ": " + type);
    }
    if (fields.some(field => field.name.includes("_"))) {
      lines.push("", "  enum CodingKeys: String, CodingKey {");
      for (const [member, key] of keys) {
        lines.push("    case " + member + (key === member ? "" : ' = "' + key + '"'));
      }
      lines.push("  }");
    }
    lines.push("}");
  }
  return lines.join("\n") + "\n";
}

export function fixtureDescriptor() {
  return JSON.parse(execFileSync("buf", [
    "build", "contracts/vectors", "--exclude-source-info", "--as-file-descriptor-set", "-o", "-#format=json",
  ], { cwd: new URL("../", import.meta.url), maxBuffer: 1048576, timeout: 30000 }));
}
