// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

export function jwkExtensionPrefix(metadata) {
  const registry = metadata.file.find(file => file.name === "reallyme/crypto/sdk/v1/jwk.proto");
  const prefix = registry?.options?.["[reallyme.crypto.sdk.v1.jwk_extension_prefix]"];
  // Public and prohibited member names are alphanumeric. Require a separator
  // so a prefix cannot accidentally admit a reserved name as an extension.
  if (typeof prefix !== "string" || !/^[a-z]{1,63}-$/u.test(prefix)) throw new TypeError("invalid JWK extension prefix");
  return JSON.stringify(prefix);
}

// The serialized public set and guarded JSON staging set have different
// element types. They must agree on the collection's identity and spelling.
export function setMember(keys, fields) {
  const [member] = fields;
  if (fields.length !== 1 || member.label !== "LABEL_REPEATED" || member.type !== "TYPE_MESSAGE" ||
      member.typeName !== ".reallyme.crypto.v1.PublicJwkJsonFields" || member.name !== keys.name ||
      member.number !== keys.number || member.jsonName !== keys.jsonName ||
      !/^[a-z]+$/u.test(member.jsonName)) throw new TypeError("invalid JWKS staging field");
  return member;
}

// Keep one projection from admitted protobuf fields for both the generic
// and family-specific readers. Stage an entire set before copying any key.
export function jwkAdmission(member, inputLimit) {
  return [
    "const MAX_JWK_JSON_INPUT_BYTES: usize = " + inputLimit + ";",
    ...["Jwk", "Jwks"].flatMap(type => [
      "impl " + type + " {",
      "/// Parse one public " + type.toUpperCase() + " document, counting whitespace toward the schema byte limit.",
      "/// Use this entry point for untrusted bytes. A generic Serde deserializer",
      "/// cannot report the original document size.",
      "pub fn from_json_bytes(input: &[u8]) -> Result<Self, CryptoError> {",
      "if input.len() > MAX_JWK_JSON_INPUT_BYTES { return Err(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED); }",
      "serde_json::from_slice(input).map_err(|_| CryptoError::PRIMITIVE_MALFORMED_JSON)",
      "}", "}",
    ]),
    "fn read_key<'de, D: serde::Deserializer<'de>>(deserializer: D, expected: Option<&'static str>) -> Result<Jwk, D::Error> {",
    "let fields = deserializer.deserialize_any(deserialize::JwkVisitor { expected })?;",
    "BorrowedJwk::project(&fields).and_then(BorrowedJwk::into_native).map_err(serde::de::Error::custom)",
    "}",
    "impl<'de> serde::Deserialize<'de> for Jwks {",
    "fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {",
    "let fields = deserializer.deserialize_any(deserialize::SetVisitor)?;",
    "let admitted = &fields." + member.name + ";",
    "let mut keys = Vec::new();",
    "keys.try_reserve_exact(admitted.len()).map_err(|_| serde::de::Error::custom(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED))?;",
    "for key in admitted {",
    "keys.push(BorrowedJwk::project(key).and_then(BorrowedJwk::into_native).map_err(serde::de::Error::custom)?);",
    "}",
    "Self::new(keys).map_err(serde::de::Error::custom)",
    "}", "}",
  ];
}
