// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { values } from "./generate_algorithm_views.mjs";
import { contract } from "./generate_dispatch_proofs.mjs";

// Bind each selector to a single reviewed parameter family. Derive widths
// from those same bytes, so a change cannot update metadata independently.
export function groupDomains(document, variants) {
  const read = contract(document);
  read("PrimeGroupDomainRequest", "group:PrimeGroupIdentifier");
  read("PrimeGroupCurveCoefficients", "a b");
  read("PrimeGroupDomainResult", "group:PrimeGroupIdentifier field_length:TYPE_UINT32 " +
    "scalar_length:TYPE_UINT32 element_length:TYPE_UINT32 modulus subgroup_order " +
    "standard_generator curve_coefficients:PrimeGroupCurveCoefficients");
  const legacy = new Map([["NIST_P192", "nistp192"], ["BRAINPOOL_P192R1", "bp192"], ["BRAINPOOL_P224R1", "bp224"]]);
  const lines = ["", "impl PrimeGroup {", "pub(super) const fn domain(self) -> Domain {", "match self {"];
  for (const {suffix, variant} of variants) {
    const dh = /^RFC5114_DH[0-9]+_[0-9]+$/u.test(suffix);
    if (!dh && !/^(?:NIST_P[0-9]+|BRAINPOOL_P[0-9]+R1)$/u.test(suffix)) {
      throw new TypeError("unreviewed prime group family");
    }
    if (legacy.has(suffix)) {
      lines.push("Self::" + variant + " => super::legacy_curves::" + legacy.get(suffix) + "::DOMAIN,");
      continue;
    }
    const parameter = "parameters::" + variant.toUpperCase() + "_";
    lines.push("Self::" + variant + " => Domain {",
      "p: " + parameter + "P,", "q: " + parameter + "Q,", "generator: " + parameter + "G,",
      dh ? "coefficients: None," : "coefficients: Some((" + parameter + "A, " + parameter + "B)),", "},");
  }
  lines.push("}", "}");
  for (const [method, field, description] of [
    ["field_len", "p", "Canonical field width including leading padding bits."],
    ["scalar_len", "q", "Canonical scalar width."],
    ["element_len", "generator", "Fixed-width DH value or uncompressed SEC1 point width."],
    ["modulus", "p", "Public prime modulus as an unsigned big-endian integer."],
    ["order", "q", "Public prime subgroup order as an unsigned big-endian integer."],
    ["standard_generator_encoding", "generator", "Public standard generator encoding."],
  ]) {
    const width = method.endsWith("_len");
    lines.push("", "/// " + description, "#[must_use]",
      "pub const fn " + method + "(self) -> " + (width ? "usize" : "&'static [u8]") + " {",
      "self.domain()." + field + (width ? ".len()" : ""), "}");
  }
  lines.push("", "/// Public coefficients (a, b) when the group is an elliptic curve.", "#[must_use]",
    "pub const fn curve_coefficients(self) -> Option<(&'static [u8], &'static [u8])> {",
    "self.domain().coefficients", "}",
    "", "/// Whether elements use uncompressed SEC1 encoding.", "#[must_use]",
    "pub const fn is_elliptic_curve(self) -> bool { self.curve_coefficients().is_some() }", "}");
  return lines;
}

// A registered Brainpool selector may be unavailable in a particular
// build. Resolve that policy before decoding or allocating any signature.
export function ecdsaDomains(document, variants) {
  const read = contract(document);
  read("EcdsaSignatureTranscodeRequest", "curve:EcdsaCurveIdentifier source_encoding:.reallyme.crypto.v1.EcdsaEncoding target_encoding:.reallyme.crypto.v1.EcdsaEncoding signature");
  read("NativeSignatureResult", "signature");
  const encodings = values(document, "EcdsaEncoding");
  if (encodings.size !== 2 || !encodings.has("DER") || !encodings.has("FIXED_WIDTH")) {
    throw new TypeError("unreviewed ECDSA encoding");
  }
  const nist = [];
  const brainpool = [];
  const widths = [];
  for (const {suffix, variant} of variants) {
    if (/^NIST_P(?:256|384|521)$/u.test(suffix)) {
      nist.push(variant);
      widths.push(`Self::${variant} => Ok(crypto_core::contract_constants::${variant.toLowerCase()}::${variant}_SECRET_KEY_LEN),`);
    } else if (/^BRAINPOOL_P(?:256|320|384|512)R1$/u.test(suffix)) {
      brainpool.push(variant);
      widths.push('#[cfg(feature = "brainpool")]',
        `Self::${variant} => Ok(crypto_core::contract_constants::ecdsa_explicit::${suffix.slice(0, -2)}_SCALAR_LEN),`);
    } else throw new TypeError("unreviewed ECDSA provider");
  }
  const openssl = 'all(feature = "brainpool-openssl", not(target_arch = "wasm32"))';
  const disabled = '#[cfg(not(feature = "brainpool"))]';
  const unsupported = "Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),";
  const patterns = type => brainpool.map(name => type + "::" + name).join(" | ");
  const lines = ["", "impl EcdsaCurve {", "pub(super) fn scalar_len(self) -> Result<usize, CryptoError> {",
    "#[cfg(" + openssl + ")]", "if matches!(self, " + patterns("Self") + ") && !crate::native_provider::is_available() {",
    "return Err(CryptoError::PROVIDER_UNSUPPORTED_BACKEND);", "}", "match self {", ...widths,
    disabled, patterns("Self") + " => " + unsupported, "}", "}", "}"];
  for (const decode of [true, false]) {
    const method = decode ? "der_to_fixed" : "fixed_to_der";
    const provider = decode ? "validate_fixed" : "fixed_to_der";
    const input = decode ? "&fixed" : "signature";
    lines.push("", decode ? "/// Decode canonical DER, retaining high-S values after scalar validation." :
      "/// Encode fixed-width r and s as canonical DER after scalar validation.",
      `pub fn ${method}(curve: EcdsaCurve, signature: &[u8]) -> Result<Vec<u8>, CryptoError> {`,
      decode ? "let fixed = encode::decode_der(curve, signature)?;" :
        "encode::validate_length(curve, signature, EcdsaEncoding::FixedWidth)?;", "match curve {");
    for (const name of nist) {
      const parse = name.toLowerCase() + "::ecdsa::Signature::from_slice(" + input + ")";
      lines.push("EcdsaCurve::" + name + " => " + parse + ".map_err(|_| CryptoError::PRIMITIVE_INVALID_SIGNATURE)",
        decode ? ".map(|_| ())," : ".and_then(|value| encode::copy_der(value.to_der().as_bytes())),");
    }
    for (const [cfg, module] of [[openssl, "brainpool"], ['all(feature = "brainpool", not(' + openssl + '))', "portable_brainpool"]]) {
      lines.push("#[cfg(" + cfg + ")]", patterns("EcdsaCurve") + " => " + module + "::" + provider + "(curve, " + input + "),");
    }
    lines.push(disabled, patterns("EcdsaCurve") + " => " + unsupported, decode ? "}?; Ok(fixed)" : "}", "}");
  }
  return lines;
}
