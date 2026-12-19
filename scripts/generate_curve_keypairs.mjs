// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { values } from "./generate_algorithm_views.mjs";
import { bufferProjections } from "./generate_buffer_bindings.mjs";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { format, header } from "./generate_rust_views.mjs";
import { byteReader } from "./generate_sdk_widths.mjs";

// All four providers expose a compressed SEC1 point and the original raw
// scalar. Only the backend and retired-stack budgets differ between curves.
const providers = new Map([
  ["p256", ["p256", "with_sensitive_stack"]],
  ["p384", ["p384", "with_sensitive_large_stack"]],
  ["p521", ["p521", "with_sensitive_large_stack"]],
  ["secp256k1", ["k256", null]],
]);

export function curveKeypairs(document, metadata, provider) {
  const key = provider.toUpperCase();
  if (!providers.has(provider) || !values(document, "KeyAlgorithm").has(key)) {
    throw new TypeError("unregistered SEC1 keypair provider");
  }
  const [backend, stack] = providers.get(provider);
  const read = byteReader(parseContractConstantsDescriptor(metadata).modules, key);
  const scalar = key + "_SECRET_KEY_LEN";
  const point = key + "_PUBLIC_KEY_COMPRESSED_LEN";
  const size = read(scalar);
  if (size + 1 !== read(point) || size * 2 + 1 !== read(provider === "secp256k1"
    ? "SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LEN" : key + "_PUBLIC_KEY_UNCOMPRESSED_LEN")) {
    throw new TypeError("inconsistent SEC1 keypair sizes");
  }
  const {signature, deriveAgreement} = bufferProjections(document);
  const generate = signature.generate_keypair;
  const derive = signature.generate_keypair_from_seed;
  if (generate.inputs.length || derive.inputs.join() !== "secret_key" ||
      [generate, derive, deriveAgreement].some(shape => shape.outputs.join() !== "public_key,secret_key")) {
    throw new TypeError("invalid SEC1 keypair contract");
  }
  const [input] = derive.inputs;
  const name = "generate_" + provider + "_keypair";
  const owner = "Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>";
  const protect = lines => stack ? ["crypto_core::" + stack + "(|| {", ...lines, "})"] : lines;
  return format([...header, "",
    "use crypto_core::{CryptoError, contract_constants::" + provider + "::{" + scalar + ", " + point + "}};",
    "use " + backend + "::{SecretKey, elliptic_curve::{Generate, sec1::ToSec1Point}};",
    "use zeroize::Zeroizing;", "",
    "/// Generate a compressed SEC1 public key and a wipe-owned private scalar.",
    "pub fn " + (backend === "k256" ? "try_" : "") + name + "() -> " + owner + " {",
    ...protect(["let secret = SecretKey::try_generate().map_err(|_| CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)?;",
      "let bytes = Zeroizing::new(secret.to_bytes());", "export_pair(&secret, bytes.as_ref())"]), "}", "",
    "/// Validate a raw private scalar and return its compressed SEC1 keypair.",
    "pub fn " + name + "_from_secret_key(" + input + ": &[u8; " + scalar + "]) -> " + owner + " {",
    ...protect(["let secret = SecretKey::from_slice(" + input + ").map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
      "export_pair(&secret, " + input + ")"]), "}", "",
    "// Borrow the admitted scalar directly. No second serialization or signing key is needed.",
    "fn export_pair(secret: &SecretKey, scalar: &[u8; " + scalar + "]) -> " + owner + " {",
    "let encoded = secret.public_key().to_sec1_point(true);",
    "if encoded.as_bytes().len() != " + point + " { return Err(CryptoError::BACKEND_INTERNAL); }",
    "let mut public_key = Vec::new();", "let mut secret_key = Zeroizing::new(Vec::new());",
    "public_key.try_reserve_exact(" + point + ").map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    "secret_key.try_reserve_exact(" + scalar + ").map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    "public_key.extend_from_slice(encoded.as_bytes());", "secret_key.extend_from_slice(scalar);",
    "Ok((" + derive.outputs.join(", ") + "))", "}"]);
}
