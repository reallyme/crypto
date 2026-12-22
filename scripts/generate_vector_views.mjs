// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { pythonReaders } from "./generate_python_readers.mjs";
import { readDescriptor } from "./generate_descriptor_reader.mjs";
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

function propertyName(name) {
  return name.replace(/_([a-z])/gu, (_, letter) => letter.toUpperCase());
}

function swiftCodingKey(member, key) {
  return "    case " + member + (key === member ? "" : ' = "' + key + '"');
}

function swiftJwkFixture(document) {
  const fields = publicJwkFields(document);
  const lines = ["", "struct PublicJwkJsonFields: VectorFixture, Encodable {"];
  for (const field of fields) lines.push("  let " + propertyName(field.name) + ": String?");
  lines.push("", "  init(");
  for (const [index, field] of fields.entries()) {
    const comma = index + 1 < fields.length ? "," : "";
    lines.push("    " + propertyName(field.name) + ": String? = nil" + comma);
  }
  lines.push("  ) {");
  for (const field of fields) {
    const member = propertyName(field.name);
    lines.push("    self." + member + " = " + member);
  }
  lines.push("  }", "", "  enum CodingKeys: String, CodingKey {");
  for (const field of fields) lines.push(swiftCodingKey(propertyName(field.name), field.jsonName));
  lines.push("  }", "",
    "  func encodeFixture() throws -> String {",
    "    let encoder = JSONEncoder()",
    "    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]",
    "    return String(decoding: try encoder.encode(self), as: UTF8.self)",
    "  }", "}");
  return lines;
}

// Keep the field names explicit. Automatic snake-case conversion is lossy
// for numeric identifiers such as sha2_256 and x_wing_768.
export function swiftVectorViews(document, fixtures) {
  const records = fixtureRecords(fixtures);
  const lines = [...header, "// source: " + schema, "", "import Foundation", "",
    "protocol VectorFixture: Decodable {}", "",
    "extension VectorFixture {",
    "  static func decodeFixture(_ data: Data) throws -> Self {",
    "    try JSONDecoder().decode(Self.self, from: data)", "  }", "}"];
  for (const [name, fields] of records) {
    const keys = new Map();
    lines.push("", "struct " + name + ": VectorFixture {");
    for (const field of fields) {
      const member = propertyName(field.name);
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
        lines.push(swiftCodingKey(member, key));
      }
      lines.push("  }");
    }
    lines.push("}");
  }
  lines.push(...swiftJwkFixture(document));
  return lines.join("\n") + "\n";
}

// Public JWK conformance vectors use a fixed set of ASCII member names.
// Sorting those names, before generation, gives their canonical order without
// relying on map iteration order or maintaining another list of wire names.
function publicJwkFields(document) {
  const source = document.file.find(file => file.package === "reallyme.crypto.v1" && file.name === "reallyme/crypto/v1/crypto.proto");
  const fields = source?.messageType.find(record => record.name === "PublicJwkJsonFields")?.field;
  if (!fields?.length) throw new TypeError("missing public JWK fields");
  const names = new Set();
  const properties = new Set();
  for (const field of fields) {
    if (field.type !== "TYPE_STRING" || field.label !== "LABEL_OPTIONAL" || !field.proto3Optional ||
        !/^[a-z][a-z_]*$/u.test(field.name) || !/^[a-z]+$/u.test(field.jsonName) ||
        names.has(field.jsonName) || properties.has(propertyName(field.name))) {
      throw new TypeError("invalid public JWK field");
    }
    names.add(field.jsonName);
    properties.add(propertyName(field.name));
  }
  return [...fields].sort((a, b) => {
    if (a.jsonName === b.jsonName) return 0;
    return a.jsonName < b.jsonName ? -1 : 1;
  });
}

export function kotlinVectorViews(document, fixtures) {
  const records = fixtureRecords(fixtures);
  const lines = [...header, "// source: " + schema, "",
    "package me.really.crypto.conformance", "",
    "import kotlinx.serialization.SerialName", "import kotlinx.serialization.Serializable",
    "import kotlinx.serialization.json.Json", "",
    "internal sealed interface VectorFixture", "",
    "internal inline fun <reified T : VectorFixture> decodeFixture(input: String): T = Json.decodeFromString(input)", "",
    "internal fun PublicJwkJsonFields.encodeFixture(): String = Json.encodeToString(this)"];
  for (const [name, fields] of [...records, ["PublicJwkJsonFields", publicJwkFields(document)]]) {
    const members = new Set();
    const parameters = [];
    for (const field of fields) {
      const member = propertyName(field.name);
      if (members.has(member)) throw new TypeError("duplicate vector property");
      members.add(member);
      let type;
      if (field.type === "TYPE_STRING") type = "String";
      else if (field.type === "TYPE_UINT32") type = "UInt";
      else type = messageType(field, records);
      if (field.label === "LABEL_REPEATED") type = "List<" + type + ">";
      if (field.proto3Optional) type += "? = null";
      const serialName = member === field.jsonName ? "" : '@SerialName("' + field.jsonName + '") ';
      const identifier = member === "package" ? "`package`" : member;
      parameters.push(serialName + "val " + identifier + ": " + type);
    }
    const start = "internal class " + name + "(";
    const compact = start + parameters.join(", ") + ")";
    const suffix = " : VectorFixture";
    lines.push("", "@Serializable");
    if (compact.length > 120 || parameters.some(param => param.startsWith("@"))) {
      lines.push(start, ...parameters.map(param => "    " + param + ","), ")" + suffix);
    } else if (compact.length + suffix.length > 120) {
      lines.push(compact + " :", "    VectorFixture");
    } else {
      lines.push(compact + suffix);
    }
  }
  return lines.join("\n") + "\n";
}

export function pythonVectorViews(fixtures) {
  const models = new Map();
  for (const [name, fields] of fixtureRecords(fixtures)) {
    const members = fields.map(field => {
      let type;
      if (field.type === "TYPE_STRING") type = "text";
      if (field.type === "TYPE_UINT32") type = "uint32";
      if (field.type === "TYPE_MESSAGE" && field.typeName?.startsWith(".reallyme.crypto.vectors.v1.")) {
        type = "is" + field.typeName.slice(".reallyme.crypto.vectors.v1.".length);
      }
      return {
        key: field.jsonName, type, repeated: field.label === "LABEL_REPEATED",
        optional: field.proto3Optional, nullable: field.proto3Optional,
      };
    });
    models.set("is" + name, members);
  }
  return pythonReaders(models, ["P256Vector", "RsaVector", "JwkVectors"], "vectors");
}

export function fixtureDescriptor() {
  return readDescriptor(execFileSync("buf", [
    "build", "contracts/vectors", "--exclude-source-info", "--as-file-descriptor-set", "-o", "-#format=json",
  ], { cwd: new URL("../", import.meta.url), maxBuffer: 1048576, timeout: 30000 }));
}
