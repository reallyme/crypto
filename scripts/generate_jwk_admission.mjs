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
export function jwkAdmission(member, {input, depth}) {
  return [
    ...extensionReader(depth),
    "const MAX_JWK_JSON_INPUT_BYTES: usize = " + input + ";",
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

// Both admission paths must consume exactly one extension value. Track the
// remaining container budget per branch so siblings do not spend each other's
// allowance. No object or array is materialized for a discarded value.
function extensionReader(depth) {
  return [
    "#[derive(Clone, Copy)]", "struct IgnoredJsonValue { remaining: usize }",
    "impl IgnoredJsonValue {",
    "fn root() -> Self { Self { remaining: " + depth + " } }",
    "fn nested<E: serde::de::Error>(&self) -> Result<Self, E> {",
    "self.remaining.checked_sub(1).map(|remaining| Self { remaining })",
    ".ok_or_else(|| E::custom(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED))",
    "}}",
    "impl<'de> serde::de::DeserializeSeed<'de> for IgnoredJsonValue {",
    "type Value = ();",
    "fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> { d.deserialize_any(self) }",
    "}",
    "impl<'de> serde::de::Visitor<'de> for IgnoredJsonValue {",
    "type Value = ();",
    "fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(\"a bounded JSON value\") }",
    ...[["bool", "bool"], ["i64", "i64"], ["u64", "u64"], ["str", "&str"]].map(([method, type]) =>
      "fn visit_" + method + "<E: serde::de::Error>(self, _: " + type + ") -> Result<(), E> { Ok(()) }"),
    "fn visit_string<E: serde::de::Error>(self, value: String) -> Result<(), E> {",
    "let _value = zeroize::Zeroizing::new(value); Ok(()) }",
    "fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<(), E> {",
    "if value.is_finite() { Ok(()) } else { Err(E::custom(CryptoError::PRIMITIVE_MALFORMED_JSON)) } }",
    "fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> { Ok(()) }",
    "fn visit_none<E: serde::de::Error>(self) -> Result<(), E> { Ok(()) }",
    "fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {",
    "d.deserialize_any(self.nested()?) }",
    "fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {",
    "let child = self.nested()?;",
    "while seq.next_element_seed(child)?.is_some() {} Ok(()) }",
    "fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {",
    "let child = self.nested()?;",
    "while map.next_key_seed(child)?.is_some() { map.next_value_seed(child)?; } Ok(()) }",
    "}",
  ];
}
