// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { values } from "./generate_algorithm_views.mjs";
import { bufferProjections } from "./generate_buffer_bindings.mjs";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { format, header } from "./generate_rust_views.mjs";
import { byteReader } from "./generate_sdk_widths.mjs";

// These representations are already in wire order. Bind both directions to
// the same validator so encoding cannot admit keys that decoding rejects.
export function identityEncodings(document, metadata, provider) {
  const key = provider.toUpperCase();
  const operations = values(document, "PublicKeyFormatOperation");
  const {formatKey, affine, signature} = bufferProjections(document);
  const [input] = formatKey.inputs;
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const read = byteReader(modules, key);
  const secp = key === "SECP256K1";
  if (!values(document, "KeyAlgorithm").has(key) || !operations.has("ASSERT") ||
      !["ED25519", "X25519", "SECP256K1"].includes(key)) {
    throw new TypeError("missing public key assertion contract for " + key);
  }
  const width = secp ? "SECP256K1_PUBLIC_KEY_COMPRESSED_LEN" :
    key === "ED25519" ? "PUBLIC_KEY_LENGTH" : "X25519_PUBLIC_KEY_LEN";
  const size = read(width);
  // The fixed field and x-only encodings are 256 bits. Compressed SEC1
  // additionally carries its prefix byte.
  if (size !== (secp ? 33 : 32) || (secp && read("BIP340_SCHNORR_PUBLIC_KEY_LEN") !== size - 1)) {
    throw new TypeError("inconsistent public key width for " + key);
  }
  const suffix = secp ? "_secp256k1_public_key" : "_public_key";
  const assertion = "assert" + suffix;
  const description = secp ? "compressed SEC1 shape only (no curve point parsing)" :
    key === "ED25519" ? "canonical prime-subgroup Ed25519 identity" : "canonical X25519 field encoding";
  const lines = [...header, "// source: reallyme/crypto/v1/native_formats.proto", "", "/// Check " + description + " and borrow the original bytes.",
    "pub fn " + assertion + "(" + input + ": &[u8]) -> Result<&[u8], CryptoError> {",
    "validate_encoding(" + input + ")?; Ok(" + input + ") }",
    "fn copy_encoding(bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {",
    "let mut output = Vec::new();",
    "output.try_reserve_exact(bytes.len()).map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    "output.extend_from_slice(bytes); Ok(output) }"];
  for (const operation of ["ENCODE", "DECODE"]) {
    const action = operation.toLowerCase();
    lines.push("/// Check " + description + " and return an owned copy.",
      "pub fn " + action + suffix + "(" + input + ": &[u8]) -> Result<Vec<u8>, CryptoError> {",
      "copy_encoding(" + assertion + "(" + input + ")?) }");
    if (!secp) continue;
    lines.push("/// Validate the BIP-340 x-only key and return an owned copy.",
      "pub fn " + action + "_bip340_schnorr_public_key(" + input + ": &[u8]) -> Result<Vec<u8>, CryptoError> {",
      "super::schnorr_encode::validate_bip340_public_key(" + input + ")?;",
      "copy_encoding(" + input + ") }");
  }
  if (secp) {
    const [secret] = signature.generate_keypair_from_seed.inputs;
    const outputs = affine.outputs.map(field => "copy_encoding(point." + field + "().ok_or(CryptoError::BACKEND_INTERNAL)?)?");
    lines.push("/// Parse a compressed SEC1 point and return its affine coordinates.",
      "pub fn decompress_secp256k1_public_key(" + input + ": &[u8]) -> Result<(" +
        affine.outputs.map(() => "Vec<u8>").join(", ") + "), CryptoError> {",
      "let point = parse_public_key(" + assertion + "(" + input + ")?)?.to_sec1_point(false);",
      "Ok((" + outputs.join(", ") + ")) }",
      "/// Derive the BIP-340 x-only public key for a secp256k1 secret scalar.",
      "pub fn derive_bip340_schnorr_public_key(" + secret + ": &[u8]) -> Result<Vec<u8>, CryptoError> {",
      "let key = super::schnorr_encode::derive_public_key(" + secret + ")?;",
      "copy_encoding(&key) }");
  }
  return format(lines);
}
