// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { contract } from "./generate_dispatch_proofs.mjs";
import { format, header } from "./generate_rust_views.mjs";
import { byteReader } from "./generate_sdk_widths.mjs";

// X448's native return types must retain the clearing private and shared-secret
// owners. Only the explicit agreement_result conversion copies a secret to wire
// storage. Unknown modifiers on the empty requests require a new review.
export function x448Bindings(document, metadata) {
  const read = contract(document);
  const message = (name, shape) => {
    read(name, shape);
    return "Crypto" + name;
  };
  const generate = message("NativeKeyGenerateRequest", "");
  const publicRequest = message("NativePublicKeyRequest", "");
  const input = message("X448PrivateKeyInput", "scalar");
  const publicKey = message("X448PublicKey", "u_coordinate");
  const descriptor = message("X448KeyDescriptor", "public_key:X448PublicKey capabilities:NativeKeyCapabilities");
  const agreement = message("X448AgreementRequest", "peer_public_key:X448PublicKey");
  const result = message("NativeAgreementResult", "shared_secret");
  const owner = "&X448PrivateKey";
  const pair = "(X448PrivateKey, X448PublicKey)";
  const secret = "X448SharedSecret";
  const files = new Map();
  function check(module, operations) {
    const lines = [...header];
    for (const [name, parameters, output] of operations) {
      const alias = name.split("_").map(part => part[0].toUpperCase() + part.slice(1)).join("") + "Fn";
      lines.push("type " + alias + " = fn(" + parameters.join(", ") + ") -> Result<" + output + ", CryptoError>;",
        "const _: " + alias + " = self::" + name + ";");
    }
    files.set(module + ".rs", format(lines));
  }
  check("keypair", [
    ["generate_x448_keypair", [], pair],
    ["generate_x448_keypair_from_seed", ["&[u8; X448_PRIVATE_KEY_LEN]"], pair],
  ]);
  check("agreement", [["derive_x448_shared_secret", [owner, "X448PublicKey"], secret]]);
  check("contract", [
    ["generate", ["&" + generate], pair],
    ["generate_from_seed", ["&" + input], pair],
    ["public_key", [owner, "&" + publicRequest], publicKey],
    ["describe", [owner], descriptor],
    ["agree", [owner, "&" + agreement], secret],
    ["agreement_result", ["&" + secret], result],
  ]);
  const width = byteReader(parseContractConstantsDescriptor(metadata).modules, "x448");
  for (const name of ["X448_PRIVATE_KEY_LEN", "X448_PUBLIC_KEY_LEN", "X448_SHARED_SECRET_LEN"]) {
    if (width(name) !== 56) throw new TypeError("inconsistent RFC 7748 width " + name);
  }
  files.set("material.rs", material());
  return files;
}

// Only public coordinates are copyable. The agreement result is output-only.
function material() {
  return format([...header,
    "/// An X448 private scalar with zeroize-on-drop ownership.",
    "///",
    "/// ```compile_fail",
    "/// use crypto_x448::X448PrivateKey;",
    "/// fn duplicate(key: X448PrivateKey) { let _ = key.clone(); }",
    "/// ```",
    "/// ```compile_fail",
    "/// use crypto_x448::X448PrivateKey;",
    "/// fn disclose(key: X448PrivateKey) { let _ = format!(\"{key:?}\"); }",
    "/// ```",
    "pub struct X448PrivateKey(StaticSecret);",
    "impl X448PrivateKey {",
    "/// Imports a fixed-size scalar and clears the local parameter copy.",
    "pub fn from_array(mut bytes: [u8; X448_PRIVATE_KEY_LEN]) -> Self {",
    "let scalar = zeroize::Zeroizing::new(bytes);",
    "bytes.zeroize();",
    "Self::import(&scalar)",
    "}",
    "/// The caller remains responsible for clearing the borrowed scalar.",
    "pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {",
    "let scalar = bytes.try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
    "Ok(Self::import(scalar))",
    "}",
    "/// Exposes the scalar to protocol adapters that must serialize HPKE keys.",
    "pub fn as_bytes(&self) -> &[u8; X448_PRIVATE_KEY_LEN] {",
    "self.0.as_bytes()",
    "}",
    "}",
    "/// A validated X448 public u-coordinate.",
    "#[derive(Clone, Copy, PartialEq, Eq)]",
    "pub struct X448PublicKey([u8; X448_PUBLIC_KEY_LEN]);",
    "impl X448PublicKey {",
    "/// Imports a public key and rejects low-order points.",
    "pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {",
    "let encoded = <[u8; X448_PUBLIC_KEY_LEN]>::try_from(bytes)",
    ".map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
    "Self::validate(encoded)",
    "}",
    "/// Returns the RFC 7748 wire representation.",
    "pub const fn as_bytes(&self) -> &[u8; X448_PUBLIC_KEY_LEN] {",
    "&self.0",
    "}",
    "}",
    "/// A raw X448 shared secret with zeroize-on-drop ownership.",
    "pub struct X448SharedSecret([u8; X448_SHARED_SECRET_LEN]);",
    "impl X448SharedSecret {",
    "/// Borrows the raw secret without copying it.",
    "pub const fn as_bytes(&self) -> &[u8; X448_SHARED_SECRET_LEN] {",
    "&self.0",
    "}",
    "}"]);
}
