// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { aeadChoices, aeadOperations, requestViews } from "./generate_request_views.mjs";
import { format, header, origin, verifyMessage } from "./generate_rust_views.mjs";

function material(variant, symbol, key) {
  const kind = key ? "Key" : "Nonce";
  const name = variant + kind;
  const size = symbol + "_" + kind.toUpperCase() + "_LENGTH";
  const derives = key ? "Zeroize, ZeroizeOnDrop" : "Debug, Clone, Copy, PartialEq, Eq";
  const note = key ? "Wiped on drop." : "Length validation does not guarantee nonce uniqueness.";
  return [
    "/// " + variant + " " + kind.toLowerCase() + ". " + note,
    "#[derive(" + derives + ")]",
    "pub struct " + name + " { bytes: [u8; " + size + "] }",
    "impl " + name + " {",
    "/// Reject input whose width differs from the selected algorithm.",
    "pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> {",
    "let bytes = input.try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_" + kind.toUpperCase() + ")?;",
    "Ok(Self { bytes }) }",
    "/// Borrow the validated bytes.",
    "pub fn as_bytes(&self) -> &[u8; " + size + "] { &self.bytes } }",
  ];
}

function ciphertext(symbol) {
  return [
    "/// Borrowed record with space for the full tag. Authentication is still required.",
    "#[derive(Clone, Copy)]",
    "pub struct CiphertextWithTagRef<'a> { bytes: &'a [u8] }",
    "impl<'a> CiphertextWithTagRef<'a> {",
    "/// Validate the tag boundary without allocating or copying the record.",
    "pub fn from_slice(input: &'a [u8]) -> Result<Self, CryptoError> {",
    "if input.len() < " + symbol + "_TAG_LENGTH { return Err(CryptoError::PRIMITIVE_INVALID_LENGTH); }",
    "Ok(Self { bytes: input }) }",
    "/// Borrow the complete record, including the tag.",
    "pub fn as_bytes(self) -> &'a [u8] { self.bytes } }",
    "/// Ciphertext followed by a full authentication tag. Construction checks length only.",
    "#[derive(Debug, Clone, PartialEq, Eq)]",
    "pub struct CiphertextWithTag { bytes: Vec<u8> }",
    "impl CiphertextWithTag {",
    "/// Reject a truncated tag before attempting authentication.",
    "pub fn from_vec(input: Vec<u8>) -> Result<Self, CryptoError> {",
    "CiphertextWithTagRef::from_slice(&input)?;",
    "Ok(Self { bytes: input }) }",
    "/// Borrow this validated record for an open operation.",
    "pub fn as_view(&self) -> CiphertextWithTagRef<'_> { CiphertextWithTagRef { bytes: &self.bytes } }",
    "/// Borrow the ciphertext and tag.",
    "pub fn as_bytes(&self) -> &[u8] { &self.bytes }",
    "/// Transfer the ciphertext and tag without copying.",
    "pub fn into_vec(self) -> Vec<u8> { self.bytes } }",
  ];
}

function operations(pkg, prefix, symbol) {
  const lines = [];
  for (const [name, request, output, route, note] of aeadOperations(prefix, symbol)) {
    const operation = route === "seal" ? "encrypt" : "decrypt";
    const module = pkg === "aes256-gcm-siv" ? operation : "native";
    lines.push(
      "/// " + (route === "seal" ? "Encrypt" : "Decrypt") + " using " + symbol.replaceAll("_", "-") + ". " + note,
      "pub fn " + name + "(request: &" + request + "<'_>) -> Result<" + output + ", crypto_core::CryptoError> {",
      module + "::" + name + "(request) }",
    );
  }
  return lines;
}

export function aeadViews(document, pkg) {
  const schema = document.file.find(file => file.name === origin && file.package === "reallyme.crypto.v1");
  if (!schema) throw new TypeError("missing AEAD schema");
  verifyMessage(schema, "CryptoAeadSealRequest", ["key", "nonce", "aad", "plaintext"]);
  verifyMessage(schema, "CryptoAeadSealResult", ["ciphertext_with_tag"]);
  verifyMessage(schema, "CryptoAeadOpenRequest", ["key", "nonce", "aad", "ciphertext_with_tag"]);
  verifyMessage(schema, "CryptoAeadOpenResult", ["plaintext"]);
  const entries = schema.enumType.find(type => type.name === "AeadAlgorithm")?.value;
  const variants = new Map(aeadChoices.map(choice => [choice[1].toUpperCase(), choice]));
  const owners = [...header];
  const functions = [...header];
  let tag;
  for (const entry of entries ?? []) {
    if (entry.number === 0 && entry.name === "AEAD_ALGORITHM_UNSPECIFIED") continue;
    const symbol = /^AEAD_ALGORITHM_([A-Z0-9_]+)$/u.exec(entry.name)?.[1];
    const id = symbol?.replaceAll("_", "");
    const choice = variants.get(id);
    if (!choice) throw new TypeError("unsupported AEAD algorithm");
    variants.delete(id);
    const [target, variant, prefix] = choice;
    if (target !== pkg) continue;
    if (!prefix) tag = symbol;
    // AES-GCM key sizes share the contract's nonce and tag widths.
    if (pkg === "aes256-gcm" && prefix) {
      for (const field of ["NONCE_LENGTH", "TAG_LENGTH"]) {
        owners.push("/// Shared AES-GCM width in bytes.",
          "pub use crypto_core::contract_constants::aes256_gcm::AES_256_GCM_" + field + " as " + symbol + "_" + field + ";");
      }
    }
    // XChaCha uses the same key owner but requires a distinct extended nonce.
    if (variant !== "XChaCha20Poly1305") owners.push(...material(variant, symbol, true));
    owners.push(...material(variant, symbol, false));
    functions.push(...operations(pkg, prefix, symbol));
  }
  if (variants.size || !tag) throw new TypeError("missing AEAD algorithm");
  const requests = requestViews(document, pkg).get("crates/" + pkg + "/src/gen/types_requests.rs");
  if (!requests) throw new TypeError("missing AEAD request projection");
  owners.push(...ciphertext(tag));
  return new Map([["owners.rs", format(owners)], ["operations.rs", format(functions)], ["types_requests.rs", requests]]);
}
