// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { message } from "./generate_argon_views.mjs";
import { format, header } from "./generate_rust_views.mjs";

export function hkdfMaterial(document) {
  const messages = new Map(document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.messageType ?? []).map(type => [type.name, type]));
  const fields = name => [...messages.get("CryptoHkdf" + name).field].sort((a, b) => a.number - b.number);
  const inputs = inputOwners(fields);
  const lines = [...header];
  for (const field of fields("DeriveInputs").slice(1)) {
    const name = "Hkdf" + field.name.split("_").map(word => word[0].toUpperCase() + word.slice(1)).join("");
    const info = field.name === "info";
    lines.push("/// HKDF " + field.name.replaceAll("_", " ") + ", cleared on drop.",
      "#[derive(Zeroize, ZeroizeOnDrop" + (info ? ", PartialEq, Eq" : "") + ")]",
      "pub struct " + name + " { bytes: Vec<u8>, live: bool }",
      "impl " + name + " {",
      "/// Copy into a clearing owner after reserving the full allocation.",
      "pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> {",
      "let mut owner = Self { bytes: Vec::new(), live: true };",
      "owner.bytes.try_reserve_exact(input.len()).map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
      "owner.bytes.extend_from_slice(input); Ok(owner) }",
      "/// Borrow the stored bytes. Explicit cleanup empties the slice.",
      "pub fn as_bytes(&self) -> &[u8] { &self.bytes }",
      "pub(crate) fn validate(&self) -> Result<(), CryptoError> {",
      "if !self.live { return Err(CryptoError::" + (field.name === "input_key_material" ? "PRIMITIVE_INVALID_KEY" : "PRIMITIVE_INVALID_PARAMETER") + "); } Ok(()) }");
    if (info) lines.push("pub(crate) fn from_vec(bytes: Vec<u8>) -> Self { Self { bytes, live: true } }");
    lines.push("}");
  }
  lines.push("/// HKDF-SHA384 pseudorandom key, cleared on drop.",
    "#[derive(Zeroize, ZeroizeOnDrop)]",
    "pub struct HkdfSha384Prk { bytes: [u8; HKDF_SHA384_PRK_LENGTH], live: bool }",
    "impl HkdfSha384Prk {",
    "/// Borrow the fixed-width extracted key.",
    "pub fn as_bytes(&self) -> &[u8; HKDF_SHA384_PRK_LENGTH] { &self.bytes }",
    "pub(crate) fn validate(&self) -> Result<(), CryptoError> {",
    "if !self.live { return Err(CryptoError::PRIMITIVE_INVALID_KEY); } Ok(()) }",
    "pub(crate) fn import(bytes: &[u8]) -> Result<Self, CryptoError> {",
    "let source: &[u8; HKDF_SHA384_PRK_LENGTH] = bytes.try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
    "Ok(Self { bytes: *source, live: true }) } }",
    "/// Fixed-width output. A failed expansion drops the partially filled owner.",
    "#[derive(Zeroize, ZeroizeOnDrop)] pub struct HkdfOutput<const N: usize> { bytes: [u8; N] }",
    "impl<const N: usize> HkdfOutput<N> {",
    "/// Borrow the derived key without copying.",
    "pub fn as_bytes(&self) -> &[u8; N] { &self.bytes }",
    "/// Return the derived bytes in a clearing array.",
    "pub fn into_zeroizing(self) -> Zeroizing<[u8; N]> { Zeroizing::new(self.bytes) }",
    "pub(crate) fn try_fill(fill: impl FnOnce(&mut [u8; N]) -> Result<(), CryptoError>) -> Result<Self, CryptoError> {",
    "let mut output = Self { bytes: [0; N] }; fill(&mut output.bytes)?; Ok(output) } }");
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const request = message(files, "CryptoHkdfNativeDeriveRequest", "inputs:CryptoHkdfDeriveInputs output_length:UINT32");
  const result = message(files, "CryptoHkdfNativeDeriveResult", "suite:CryptoHkdfSuiteIdentifier derived_key:BYTES");
  const owner = request[0].name;
  const native = format([...header,
    "/// Protected inputs bound to a fixed output width. The native leaf enforces suite limits.",
    "#[derive(Zeroize, ZeroizeOnDrop)] pub struct HkdfNativeDeriveInputs<const N: usize> {",
    owner + ": HkdfDeriveInputs, }", "impl<const N: usize> HkdfNativeDeriveInputs<N> {",
    "/// Preserve optional salt presence without copying the material.",
    "pub fn as_request(&self) -> DeriveRequest<'_> { self." + owner + ".as_request() }",
    "/// Derive directly into the native clearing owner.",
    "pub fn derive(&self) -> Result<HkdfOutput<N>, CryptoError> { crate::derive::<N>(&self.as_request()) }",
    "/// Allocate transport storage only after native admission and derivation succeed.",
    "pub fn derive_result(&self) -> Result<CryptoHkdfNativeDeriveResult, CryptoError> {",
    "let derived = self.derive()?; Ok(CryptoHkdfNativeDeriveResult {",
    result[0].name + ": MessageField::some(CryptoHkdfSuiteIdentifier::from(self.as_request().suite)),",
    result[1].name + ": crypto_proto::SecretBytes::try_from_slice(derived.as_bytes())?, }) } }"]);
  const parameters = new Map([
    ["purpose", ["purpose", "DomainKeyPurpose"]], ["domain_tag", ["domain_tag", "&DomainTag"]],
    ["input_key_material", ["ikm", "&HkdfInputKeyMaterial"]], ["salt", ["salt", "Option<&HkdfSalt>"]],
    ["pseudorandom_key", ["prk", "&HkdfSha384Prk"]], ["info", ["info", "&HkdfInfo"]],
  ]);
  const extract = fields("ExtractSha384Request").toReversed();
  const expand = fields("ExpandSha384Request").slice(0, -1);
  const args = list => list.map(field => parameters.get(field.name).join(": ")).join(", ");
  message(document.file.filter(file => file.package === "reallyme.crypto.v1"), "CryptoHkdfDomainTag", "value:BYTES");
  const domainTag = format([...header,
    "/// Validated domain-separation tag, redacted in diagnostics and cleared on drop.",
    "#[derive(Zeroize, ZeroizeOnDrop, PartialEq, Eq)] pub struct DomainTag { bytes: Vec<u8> }",
    "impl DomainTag {",
    "/// Validate the scope before allocating storage for its bytes.",
    "pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> {",
    "Self::validate(input)?; let mut owner = Self { bytes: Vec::new() };",
    "owner.bytes.try_reserve_exact(input.len()).map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;",
    "owner.bytes.extend_from_slice(input); Ok(owner) }",
    "/// Borrow the validated bytes. Explicit clearing empties the slice.",
    "pub fn as_bytes(&self) -> &[u8] { &self.bytes } }"]);
  const width = "crypto_core::contract_constants::hkdf::HKDF_DOMAIN_KEY_LENGTH";
  const domainKey = format([...header,
    "const _: [(); 32] = [(); " + width + "];",
    "/// Derive a 32-byte domain-separated key using SHA3-256 HKDF.",
    "/// Returns [`CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM`] without the `sha3` feature.",
    "pub fn derive_domain_key_32(" + args(fields("DomainKey32Request")) + ") -> Result<HkdfOutput<{" + width + "}>, CryptoError> {",
    "let info = domain_info(purpose, domain_tag)?;",
    "derive(&DeriveRequest { suite: HkdfSuite::Sha3_256, ikm, salt, info: &info }) }"]);
  const sha384 = format([...header,
    "const _: [(); HKDF_SHA384_PRK_LENGTH] = [(); core::mem::size_of::<sha2::digest::Output<Sha384>>()];",
    "// RFC 5869 encodes the block counter in a single octet.",
    "const _: [(); 0] = [(); if matches!(HKDF_SHA384_PRK_LENGTH.checked_mul(255), Some(HKDF_SHA384_MAX_OUTPUT_LENGTH)) { 0 } else { 1 }];",
    "pub(crate) fn validate_expansion(length: usize) -> Result<(), CryptoError> {",
    "if !(crypto_core::contract_constants::hkdf::HKDF_MIN_OUTPUT_LENGTH..=HKDF_SHA384_MAX_OUTPUT_LENGTH).contains(&length) {",
    "return Err(CryptoError::PRIMITIVE_INVALID_LENGTH); } Ok(()) }",
    "/// Extract a protected SHA-384 pseudorandom key, preserving optional salt.",
    "pub fn extract_sha384(" + args(extract) + ") -> Result<HkdfSha384Prk, CryptoError> {",
    "crate::material::validate_ikm(ikm)?; if let Some(value) = salt { value.validate()?; } extract(salt, ikm) }",
    "/// Expand a live pseudorandom key into a fixed-width clearing owner.",
    "pub fn expand_sha384<const N: usize>(" + args(expand) + ") -> Result<HkdfOutput<N>, CryptoError> {",
    "validate_expansion(N)?; prk.validate()?; info.validate()?; expand(prk, info) }"]);
  return new Map([["material.rs", format(lines)], ["input_owners.rs", inputs],
    ["domain_tag.rs", domainTag], ["domain_key.rs", domainKey], ["native_inputs.rs", native], ["sha384.rs", sha384]]);
}

// Only public selectors can opt out of wiping. Every other stored field
// must implement Zeroize and be covered by the derived drop implementation.
function inputOwners(fields) {
  const output = [...header];
  const members = new Map([
    ["suite", ["suite", "HkdfSuite", "MESSAGE", "CryptoHkdfSuiteIdentifier"]],
    ["purpose", ["purpose", "DomainKeyPurpose", "ENUM", "HkdfDomainKeyPurpose"]],
    ["input_key_material", ["ikm", "HkdfInputKeyMaterial", "BYTES"]],
    ["salt", ["salt", "Option<HkdfSalt>", "BYTES"]],
    ["info", ["info", "HkdfInfo", "BYTES"]],
    ["pseudorandom_key", ["prk", "HkdfSha384Prk", "BYTES"]],
    ["domain_tag", ["domain_tag", "DomainTag", "MESSAGE", "CryptoHkdfDomainTag"]],
    ["output_length", ["", "", "UINT32"]],
  ]);
  for (const [message, shape] of [
    ["DeriveInputs", "suite input_key_material salt info"],
    ["ExtractSha384Request", "input_key_material salt"],
    ["ExtractSha384Result", "pseudorandom_key"],
    ["ExpandSha384Request", "pseudorandom_key info output_length"],
    ["DomainKey32Request", "input_key_material salt purpose domain_tag"],
  ]) {
    const inputs = fields(message);
    if (inputs.map(field => field.name).join(" ") !== shape) throw new TypeError("changed HKDF " + message);
    const name = "Hkdf" + message.replace(/Request$/u, "Inputs");
    const generic = inputs.some(field => field.name === "output_length");
    const parameter = generic ? "<const N: usize>" : "";
    const declarations = [], readers = [], borrows = [];
    for (const [index, field] of inputs.entries()) {
      const [member, type, kind, target] = members.get(field.name);
      const optional = field.name === "salt";
      if (field.number !== index + 1 || field.label !== "LABEL_OPTIONAL" || field.type !== "TYPE_" + kind ||
          field.typeName !== (target && ".reallyme.crypto.v1." + target) ||
          Boolean(field.proto3Optional) !== optional || (field.oneofIndex !== undefined) !== optional) {
        throw new TypeError("incompatible HKDF material " + field.name);
      }
      if (!member) continue; // The checked output length is represented by N.
      const selector = member === "purpose" || member === "suite";
      if (selector) declarations.push("#[zeroize(skip)]");
      declarations.push(member + ": " + type + ",");
      const borrow = optional ? "self.salt.as_ref()" : (selector ? "" : "&") + "self." + member;
      borrows.push(member + ": " + borrow + ",");
      const result = optional ? "Option<&HkdfSalt>" : (selector ? "" : "&") + type;
      readers.push("/// Access the validated " + field.name.replaceAll("_", " ") + ".",
        "pub fn " + member + "(&self) -> " + result + " { " + borrow + " }");
    }
    // The extract result must match the PRK input exactly. Its storage is
    // already the fixed-width HkdfSha384Prk material owner.
    if (message === "ExtractSha384Result") continue;
    output.push("/// Protected inputs for `CryptoHkdf" + message + "`.",
      "#[derive(Zeroize, ZeroizeOnDrop)]", "pub struct " + name + parameter + " {", ...declarations, "}",
      "impl" + parameter + " " + name + (generic ? "<N>" : "") + " {");
    if (message === "DeriveInputs") {
      output.push("/// Borrow exact context bytes and preserve absent versus empty salt.",
        "pub fn as_request(&self) -> DeriveRequest<'_> { DeriveRequest {", ...borrows, "} }");
    } else output.push(...readers);
    output.push("}");
  }
  return format(output);
}

// One selector determines the backend and its RFC 5869 block size. Never
// accept a new hash just because the digest crate happens to implement it.
export function hkdfProvider(document, suites) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  message(files, "CryptoHkdfNativeDeriveRequest", "inputs:CryptoHkdfDeriveInputs output_length:UINT32");
  message(files, "CryptoHkdfNativeDeriveResult", "suite:CryptoHkdfSuiteIdentifier derived_key:BYTES");
  const lines = [...header], arms = [];
  for (const {suffix, variant} of suites) {
    if (!/^(?:SHA2_(?:256|384|512)|SHA3_256)$/u.test(suffix)) throw new TypeError("unsupported HKDF selector");
    const optional = suffix === "SHA3_256";
    const module = suffix.endsWith("_256") ? suffix.toLowerCase() : "sha2";
    const width = "crypto_core::contract_constants::" + module + "::" + suffix + "_DIGEST_LENGTH";
    const digest = variant.replace(/^Sha2_/u, "Sha");
    const provider = suffix === "SHA2_512" ? "crate::sha512::derive_into" : "expand_" + suffix.toLowerCase();
    if (optional) {
      lines.push('#[cfg(feature = "sha3")]');
      arms.push('#[cfg(not(feature = "sha3"))]', "HkdfSuite::" + variant + " => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),",
        '#[cfg(feature = "sha3")]');
    }
    lines.push("const _: [(); " + width + "] = [(); core::mem::size_of::<sha2::digest::Output<" + digest + ">>()];");
    arms.push("HkdfSuite::" + variant + " => derive_checked(request, " + width + ", " + provider + "),");
  }
  lines.push("/// Derive exactly N bytes using the selected HKDF suite and its RFC 5869 limit.",
    "pub fn derive<const N: usize>(request: &DeriveRequest<'_>) -> Result<HkdfOutput<N>, CryptoError> {",
    "validate_request::<N>(request)?;", "match request.suite {", ...arms, "} }");
  return format(lines);
}
