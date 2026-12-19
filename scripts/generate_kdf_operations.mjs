// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { nativeName } from "./generate_algorithm_views.mjs";
import { pbkdf2Suites } from "./generate_sdk_widths.mjs";
import { message } from "./generate_argon_views.mjs";
import { format, header } from "./generate_rust_views.mjs";

// Bind the digest and the block width together. A stale width would charge
// the wrong number of HMAC evaluations before allocating the derived key.
export function pbkdf2Provider(document) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const request = message(files, "CryptoPbkdf2StandardsDeriveRequest",
    "prf:CryptoPbkdf2PrfIdentifier password:BYTES salt:BYTES iterations:UINT32 output_length:UINT32");
  message(files, "CryptoKdfDeriveKeyResult", "algorithm:CryptoAlgorithmIdentifier derived_key:BYTES");
  const lines = [...header];
  const arms = [], results = [];
  for (const {hash, selector} of pbkdf2Suites(document)) {
    const variant = nativeName(selector.slice("PBKDF2_".length));
    const digest = "sha2::" + nativeName(hash);
    const width = "crate::constants::PBKDF2_" + hash + "_OUTPUT_LENGTH";
    lines.push("const _: [(); " + width + "] = [(); core::mem::size_of::<sha2::digest::Output<" + digest + ">>()];");
    results.push("Pbkdf2Prf::" + variant + " => KdfAlgorithm::KDF_ALGORITHM_" + selector + ".into(),");
    arms.push("Pbkdf2Prf::" + variant + " => derive_with(request, " + width + ", pbkdf2::pbkdf2_hmac::<" + digest + ">),");
  }
  lines.push("/// Derives PBKDF2 output keying material.",
    "pub fn derive_key(request: &Pbkdf2Request<'_>) -> Result<Pbkdf2Output, CryptoError> {",
    "match request.prf {", ...arms, "} }");
  const owners = {
    prf: ["Pbkdf2Prf", false], password: ["Pbkdf2Password", true], salt: ["Pbkdf2Salt", true],
    iterations: ["Pbkdf2Iterations", false], output_length: ["usize", false],
  };
  const members = [], borrowed = [];
  for (const {name, type} of request) {
    const [owner, guarded] = owners[name];
    if (guarded !== (type === "TYPE_BYTES")) throw new TypeError("unexpected PBKDF2 ownership");
    const key = name === "output_length" ? "output_len" : name;
    if (!guarded) members.push("#[zeroize(skip)]");
    members.push(key + ": " + owner + ",");
    borrowed.push(key + ": " + (guarded ? "&" : "") + "self." + key + ",");
  }
  const inputs = format([...header,
    "/// Protected standards-level inputs, including conformance vectors below the modern floor.",
    "#[derive(Zeroize, ZeroizeOnDrop)]", "pub struct StandardsDeriveInputs {", ...members, "}",
    "impl StandardsDeriveInputs {", "/// Borrow the validated password and salt without copying.",
    "pub fn as_request(&self) -> Pbkdf2Request<'_> { Pbkdf2Request {", ...borrowed, "} }",
    "/// Retain the native combined-work limit.",
    "pub fn derive(&self) -> Result<Pbkdf2Output, CryptoError> { crate::derive_key(&self.as_request()) }",
    "/// Transfer the clearing output to its matching KDF result.",
    "pub fn derive_result(&self) -> Result<CryptoKdfDeriveKeyResult, CryptoError> {",
    "let output = self.derive()?; Ok(CryptoKdfDeriveKeyResult {",
    "algorithm: MessageField::some(CryptoAlgorithmIdentifier {",
    "algorithm: Some(Algorithm::Kdf(match self.prf {", ...results, "})), }),",
    "derived_key: output.into_zeroizing().into(), }) } }"]);
  const iterations = [...header,
    "const _: [(); 0] = [(); if PBKDF2_STANDARD_MIN_ITERATIONS > 0 &&",
    "PBKDF2_STANDARD_MIN_ITERATIONS < PBKDF2_MODERN_MIN_ITERATIONS &&",
    "PBKDF2_MODERN_MIN_ITERATIONS <= PBKDF2_MAX_ITERATIONS { 0 } else { 1 }];",
    "/// Validated work factor. Public protocols require the modern floor.",
    "#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct Pbkdf2Iterations { value: u32 }",
    "impl Pbkdf2Iterations {"];
  for (const [method, policy, doc] of [
    ["conformance_only", "STANDARD", "Accept standards-level counts for interoperability vectors only."],
    ["modern", "MODERN", "Enforce the modern floor for new public protocol profiles."],
  ]) {
    iterations.push("/// " + doc, "pub fn from_u32_" + method +
      "(value: u32, _prf: Pbkdf2Prf) -> Result<Self, CryptoError> {",
      "if !(PBKDF2_" + policy + "_MIN_ITERATIONS..=PBKDF2_MAX_ITERATIONS).contains(&value) {",
      "return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER); } Ok(Self { value }) }");
  }
  iterations.push("/// Return the validated iteration count.", "pub fn as_u32(self) -> u32 { self.value } }");
  return new Map([["provider.rs", format(lines)], ["standards.rs", inputs], ["iterations.rs", format(iterations)]]);
}

// The operation layer borrows validated provider inputs. Keep output length
// in the const generic where the caller owns a fixed-size result.
export function kdfOperations(document) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const fields = (name, shape) => message(files, "Crypto" + name, shape);
  const lines = [...header];
  const selector = "algorithm:CryptoAlgorithmIdentifier ";
  const output = selector + "derived_key:BYTES";
  const keyLength = "output_length:UINT32";
  const types = {
    kdf_version: "u32", secret: "&[u8]", salt: "&[u8]", password: "&[u8]", iterations: "u32",
    output_length: "usize",
    input_key_material: "&crypto_hkdf::HkdfInputKeyMaterial", pseudorandom_key: "&crypto_hkdf::HkdfSha384Prk",
    info: "&crypto_hkdf::HkdfInfo", purpose: "crypto_hkdf::DomainKeyPurpose", domain_tag: "&crypto_hkdf::DomainTag",
  };
  function parameters(request) {
    return request.map(field => {
      if (field.name === "algorithm") return ["prf", "crypto_pbkdf2::Pbkdf2Prf"];
      if (field.name === "salt" && field.proto3Optional) return ["salt", "Option<&crypto_hkdf::HkdfSalt>"];
      if (!Object.hasOwn(types, field.name)) throw new TypeError("unbound KDF field");
      return [field.name, types[field.name]];
    });
  }
  function route(feature, name, inputs, result, target, description) {
    const gate = 'feature = "' + feature + '"';
    const cfg = ["pbkdf2", "kmac"].includes(feature)
      ? "all(" + gate + ', any(feature = "native", feature = "wasm"))' : gate;
    const generic = result.endsWith("<N>");
    const params = inputs.map(([key, type]) => key + ": " + type);
    const args = inputs.map(([key]) => key);
    lines.push("#[cfg(" + cfg + ")]", "/// " + description,
      "pub fn " + name + (generic ? "<const N: usize>" : "") + "(" + params.join(", ") + ")",
      "-> Result<" + result + ", CryptoError> {",
      "let _policy = bind_operation_policy(SecretMaterialOperation::KeyDerivation);",
      target + (generic ? "::<N>" : "") + "(" + args.join(", ") + ")", "}");
  }
  const borrowed = type => [["request", "&" + type + "<'_>"]];
  fields("KdfDeriveKeyResult", output);
  fields("Argon2FixedDeriveRequest", "profile:CryptoArgon2idProfileIdentifier secret:BYTES salt:BYTES");
  const argon = fields("Argon2idDeriveRequest", selector + "kdf_version:Argon2idKdfVersion secret:BYTES salt:BYTES");
  route("argon2id", "derive_argon2id", borrowed("crypto_argon2id::DeriveKeyRequest"),
    "crypto_argon2id::Argon2idDerivedKey", "crypto_argon2id::derive_key", "Derives a key using a reviewed Argon2id profile.");
  route("argon2id", "derive_argon2id_for_version", parameters(argon.slice(1)),
    "crypto_argon2id::Argon2idDerivedKey", "crypto_argon2id::derive_key_for_version", "Derives a key from a versioned Argon2id profile.");

  const salt = "input_key_material:BYTES salt:?BYTES";
  const hkdf = "crypto_hkdf::HkdfOutput<N>";
  fields("HkdfDeriveInputs", "suite:CryptoHkdfSuiteIdentifier " + salt + " info:BYTES");
  fields("HkdfNativeDeriveRequest", "inputs:CryptoHkdfDeriveInputs " + keyLength);
  fields("HkdfNativeDeriveResult", "suite:CryptoHkdfSuiteIdentifier derived_key:BYTES");
  route("hkdf", "derive_hkdf", borrowed("crypto_hkdf::DeriveRequest"), hkdf, "crypto_hkdf::derive",
    "Derives fixed-length HKDF output with the selected suite.");
  const extract = fields("HkdfExtractSha384Request", salt);
  fields("HkdfExtractSha384Result", "pseudorandom_key:BYTES");
  // The extract primitive takes salt first, while the wire request starts with IKM.
  route("hkdf", "extract_hkdf_sha384", parameters(extract.toReversed()), "crypto_hkdf::HkdfSha384Prk",
    "crypto_hkdf::extract_sha384", "Extracts an HKDF-SHA384 pseudorandom key.");
  const expand = fields("HkdfExpandSha384Request", "pseudorandom_key:BYTES info:BYTES " + keyLength);
  route("hkdf", "expand_hkdf_sha384", parameters(expand.slice(0, -1)), hkdf, "crypto_hkdf::expand_sha384",
    "Expands an HKDF-SHA384 pseudorandom key into fixed-size output.");
  const domain = fields("HkdfDomainKey32Request", salt + " purpose:HkdfDomainKeyPurpose domain_tag:CryptoHkdfDomainTag");
  route("hkdf", "derive_domain_hkdf_key_32", parameters(domain), "crypto_hkdf::HkdfOutput<32>",
    "crypto_hkdf::derive_domain_key_32", "Derives the domain-separated 32-byte key profile.");

  const work = "password:BYTES salt:BYTES iterations:UINT32 " + keyLength;
  fields("Pbkdf2StandardsDeriveRequest", "prf:CryptoPbkdf2PrfIdentifier " + work);
  const raw = fields("KdfDeriveKeyRequest", selector + work);
  route("pbkdf2", "derive_pbkdf2", borrowed("crypto_pbkdf2::Pbkdf2Request"), "crypto_pbkdf2::Pbkdf2Output",
    "derive_modern", "Derives PBKDF2 output under the modern work-factor policy.");
  route("pbkdf2", "derive_pbkdf2_from_raw", parameters(raw), "crypto_pbkdf2::Pbkdf2Output",
    "derive_modern_from_raw", "Validates raw PBKDF2 inputs and enforces the modern work-factor policy.");
  route("kmac", "derive_kmac256", kmacParameters(document, "crypto_kmac::"), "crypto_kmac::Kmac256Output",
    "crypto_kmac::derive_kmac256", "Derives KMAC256 output keying material.");
  fields("JwaConcatKdfSha256DeriveRequest", selector +
    "shared_secret:BYTES algorithm_id:BYTES party_u_info:BYTES party_v_info:BYTES " + keyLength);
  fields("JwaConcatKdfSha256DeriveResult", output);
  route("concat-kdf", "derive_jwa_concat_kdf_sha256", borrowed("crypto_concat_kdf::JwaConcatKdfRequest"),
    "crypto_concat_kdf::JwaConcatKdfOutput<N>", "crypto_concat_kdf::derive_jwa_concat_kdf_sha256",
    "Derives fixed-length JWA ECDH-ES Concat KDF output with SHA-256.");
  return new Map([["kdf_operations.rs", format(lines)]]);
}

// KMAC's context and customization are both byte strings. Bind them by
// field name through both calls so positional drift fails generation.
function kmacParameters(document, prefix) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const fields = message(files, "CryptoKmac256DeriveRequest",
    "algorithm:CryptoAlgorithmIdentifier key:BYTES context:BYTES customization:BYTES output_length:UINT32");
  message(files, "CryptoKmac256DeriveResult", "algorithm:CryptoAlgorithmIdentifier derived_key:BYTES");
  return fields.slice(1).map(({name}) => [name, name === "key" ? "&" + prefix + "Kmac256Key" :
    name === "output_length" ? "usize" : "&[u8]"]);
}

export function kmacProvider(document) {
  const inputs = kmacParameters(document, "");
  const buffers = inputs.filter(([, type]) => type === "&[u8]").map(([name]) => name);
  const limits = buffers.map(name => name + ".len() > KMAC256_MAX_" + name.toUpperCase() + "_LENGTH");
  return [
    "/// Derive KMAC256 output using SP 800-185 input X (context) and customization S.",
    "/// Protocols supply a deterministic context encoding. This primitive does not implement SP 800-108.",
    "/// Invalid output widths or oversized inputs fail before allocation.",
    '#[cfg(any(feature = "native", feature = "wasm"))]',
    "pub fn derive_kmac256(" + inputs.map(([name, type]) => name + ": " + type).join(", ") + ")",
    "-> Result<Kmac256Output, CryptoError> {",
    "if !(crypto_core::contract_constants::kmac::KMAC256_MIN_OUTPUT_LENGTH..=KMAC256_MAX_OUTPUT_LENGTH)",
    ".contains(&output_length) { return Err(CryptoError::PRIMITIVE_INVALID_LENGTH); }",
    "if " + limits.join(" || ") + " { return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER); }",
    "let key = key.checked_bytes()?;", "let mut output = allocate_output(output_length)?;",
    "compute_kmac256(key, " + buffers.join(", ") + ", &mut output.bytes)?;", "Ok(output) }",
  ];
}
