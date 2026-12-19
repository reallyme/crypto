// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { format, header } from "./generate_rust_views.mjs";

export function values(document, name) {
  const prefix = name.replace(/([a-z])([A-Z])/gu, "$1_$2").toUpperCase() + "_";
  const entries = document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.enumType ?? []).find(type => type.name === name)?.value;
  if (!entries?.length || entries[0].number !== 0 || entries[0].name !== prefix + "UNSPECIFIED") {
    throw new TypeError("missing algorithm sentinel: " + name);
  }
  const result = new Map();
  for (const entry of entries.slice(1)) {
    if (entry.number < 1 || !entry.name.startsWith(prefix)) throw new TypeError("invalid algorithm");
    const key = entry.name.slice(prefix.length);
    if (result.has(key)) throw new TypeError("duplicate algorithm");
    result.set(key, entry.name);
  }
  return result;
}

export function nativeName(key) {
  return key.split("_").map((word, i, words) => {
    if (word === "CHACHA20") return "ChaCha20";
    if (word === "XCHACHA20") return "XChaCha20";
    const separator = /^SHA[23]$/u.test(words[i - 1] ?? "") ? "_" : "";
    return separator + word[0] + word.slice(1).toLowerCase();
  }).join("");
}

export function label(key) {
  if (/^(?:ED25519|X25519|SECP256K1)$/u.test(key)) return nativeName(key).replace("Secp", "secp");
  if (/^P\d+$/u.test(key)) return "P-" + key.slice(1);
  return key.replaceAll("_", "-").replace("HMAC-SHA", "HMAC-SHA-")
    .replace("X-WING", "X-Wing").replace("CHACHA20-POLY1305", "ChaCha20-Poly1305")
    .replace(/(\d)(S|F)$/u, (_, digit, suffix) => digit + suffix.toLowerCase());
}

function enumeration(name, keys, open = false) {
  const lines = ["/// Closed native selections admitted by the corresponding protobuf identifier.",
    "#[derive(Debug, Clone, Copy, PartialEq, Eq" + (open ? "" : ", Hash") + ")]"];
  if (open) lines.push("#[non_exhaustive]");
  lines.push("pub enum " + name + " {");
  for (const key of keys) lines.push("/// " + label(key) + ".", nativeName(key) + ",");
  lines.push("}");
  if (!open) {
    lines.push("impl " + name + " {", "/// Canonical protocol spelling.", "pub fn as_str(self) -> &'static str { match self {");
    for (const key of keys) lines.push("Self::" + nativeName(key) + " => " + JSON.stringify(label(key)) + ",");
    lines.push("} } }", "impl core::fmt::Display for " + name + " {",
      "fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(self.as_str()) } }");
  }
  return lines;
}

export function family(document, name, keys) {
  const variants = values(document, name);
  const result = new Map();
  for (const key of keys) {
    // Only the reviewed ECDSA defaults represent these generic key identities.
    // BIP340 shares a curve but is never selected by a key alone.
    const selected = name === "SignatureAlgorithm"
      ? ({ P256: "ECDSA_P256_SHA256", P384: "ECDSA_P384_SHA384", P521: "ECDSA_P521_SHA512",
          SECP256K1: "ECDSA_SECP256K1_SHA256" }[key] ?? key)
      : name === "KeyAgreementAlgorithm" && /^P\d+$/u.test(key) ? key + "_ECDH" : key;
    if (variants.has(selected)) result.set(key, variants.get(selected));
  }
  return result;
}

export function algorithmViews(document) {
  const keys = [...values(document, "KeyAlgorithm").keys()];
  const signature = family(document, "SignatureAlgorithm", keys);
  const agreement = family(document, "KeyAgreementAlgorithm", keys);
  const kem = family(document, "KemAlgorithm", keys);
  if (keys.some(key => !signature.has(key) && !agreement.has(key) && !kem.has(key))) {
    throw new TypeError("unclassified key algorithm");
  }
  const algorithms = [...header, ...enumeration("Algorithm", keys)];
  for (const name of ["AeadAlgorithm", "HashAlgorithm", "MacAlgorithm"]) {
    algorithms.push(...enumeration(name, [...values(document, name).keys()]));
  }
  const select = selected => selected.map(key => "Self::" + nativeName(key)).join(" | ");
  algorithms.push("impl Algorithm {", "/// Whether this identifier permits signatures.",
    "pub const fn is_signature(self) -> bool { matches!(self, " + select([...signature.keys()]) + ") }",
    "/// Whether this identifier supports direct key agreement.",
    "pub const fn is_key_agreement(self) -> bool { matches!(self, " + select([...agreement.keys()]) + ") }",
    "/// Whether this identifier supports key encapsulation and decapsulation.",
    "pub const fn is_kem(self) -> bool { matches!(self, " + select([...kem.keys()]) + ") } }");
  const conversions = [...header];
  for (const [operation, name, mapping] of [
    ["signature", "SignatureAlgorithm", signature], ["key_agreement", "KeyAgreementAlgorithm", agreement], ["kem", "KemAlgorithm", kem],
  ]) {
    conversions.push("/// Return the protobuf " + operation.replaceAll("_", " ") + " selection when applicable.",
      "pub fn " + operation + "_algorithm_to_proto(algorithm: Algorithm) -> Option<" + name + "> { match algorithm {");
    for (const [key, value] of mapping) conversions.push("Algorithm::" + nativeName(key) + " => Some(" + name + "::" + value + "),");
    conversions.push(keys.filter(key => !mapping.has(key)).map(key => "Algorithm::" + nativeName(key)).join(" | ") + " => None, } }");
  }
  for (const [name, native, target] of [["AeadAlgorithm", "CoreAead", "ProtoAead"], ["HashAlgorithm", "CoreHash", "ProtoHash"]]) {
    conversions.push("impl From<" + native + "> for " + target + " { fn from(value: " + native + ") -> Self { match value {");
    for (const [key, value] of values(document, name)) conversions.push(native + "::" + nativeName(key) + " => Self::" + value + ",");
    conversions.push("} } }");
  }
  conversions.push("/// Resolve a raw signature identifier only for a supported FIPS 205 suite.",
    "pub fn slh_dsa_algorithm_from_proto(value: i32) -> Result<Algorithm, CryptoError> {",
    "let algorithm = Algorithm::try_from(&CryptoAlgorithmIdentifier {",
    "algorithm: Some(crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(value.into())),",
    "})?; if algorithm.slh_dsa_sizes().is_none() { return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM); } Ok(algorithm) }");
  const result = new Map([["algorithm.rs",format(algorithms)], ["convert.rs",format(conversions)]]);
  result.set("slh_dsa.rs", widths(keys));
  for (const [type, path] of [["KeyWrapAlgorithm", "key_wrap.rs"], ["RngOutputKind", "random.rs"]]) {
    const members = [...values(document, type).keys()];
    // These three seed sizes were introduced in descending order in the
    // native API. Preserve their discriminants independently of wire numbers.
    if (type === "RngOutputKind") {
      const seedSizes = members.filter(key => /^SLH_DSA_SEED_\d+$/u.test(key)).sort().reverse();
      for (const [i, key] of members.entries()) {
        if (/^SLH_DSA_SEED_\d+$/u.test(key)) members[i] = seedSizes.shift();
      }
    }
    result.set(path, format([...header, ...enumeration(type, members, true)]));
  }
  return result;
}

export function slhParameterSets(keys) {
  const suites = new Map();
  for (const key of keys.filter(value => value.startsWith("SLH_DSA_"))) {
    const name = /^SLH_DSA_(?:SHA2|SHAKE)_(128|192|256)[SF]$/u.exec(key);
    if (!name) throw new TypeError("unknown SLH-DSA parameter set");
    const set = key.split("_").at(-1);
    if (!suites.has(set)) suites.set(set, []);
    suites.get(set).push(key);
  }
  if (suites.size !== 6) throw new TypeError("missing FIPS 205 parameter sets");
  for (const variants of suites.values()) {
    if (variants.length !== 2) throw new TypeError("incomplete SHA2/SHAKE pair");
  }
  return suites;
}

export function slhWidthName(set, suffix) {
  // The original 128s contract predates parameter-set-independent widths.
  const category = set.slice(0, 3);
  const prefix = suffix === "SIGNATURE" ? (set === "128S" ? "SHA2_128S" : set)
    : (category === "128" ? "SHA2_128S" : category);
  return "SLH_DSA_" + prefix + "_" + suffix + "_LEN";
}

function widths(keys) {
  const fields = [["seed","KEYGEN_SEED"], ["public_key","PUBLIC_KEY"], ["secret_key","SECRET_KEY"], ["signature","SIGNATURE"]];
  const lines = [...header, "/// Exact FIPS 205 widths for a selected parameter set.",
    "#[derive(Clone, Copy)]", "pub struct SlhDsaSizes {"];
  for (const [field, suffix] of fields) lines.push("/// Byte width of the " + suffix.toLowerCase().replaceAll("_", " ") + ".", "pub " + field + ": usize,");
  lines.push("}", "impl Algorithm {", "/// Byte widths only for SLH-DSA parameter sets.",
    "pub const fn slh_dsa_sizes(self) -> Option<SlhDsaSizes> { match self {");
  for (const [set, members] of slhParameterSets(keys)) {
    const variants = members.map(key => "Self::" + nativeName(key));
    lines.push(variants.join(" | ") + " => Some(SlhDsaSizes {");
    for (const [field, suffix] of fields) {
      lines.push(field + ": slh_dsa::" + slhWidthName(set, suffix) + ",");
    }
    lines.push("}),");
  }
  lines.push("_ => None, } } }");
  return format(lines);
}

// Authentication, verification and fixed tag storage must agree on each
// digest. The SDK can build its tag type without linking a native provider.
export function hmacProviders(document, views, readWidth) {
  const keys = [...values(document, "MacAlgorithm").keys()];
  if (keys.length !== 3 || keys.some(key => !/^HMAC_SHA(?:256|384|512)$/u.test(key))) {
    throw new TypeError("review HMAC provider and tag storage");
  }
  // The tag owner is also available when no native digest is linked. Check
  // every width here as well as against the backend in provider builds.
  if (views.authenticate.outputs.join(" ") !== "tag" || views.verifyMac.inputs[0] !== "tag") {
    throw new TypeError("incompatible MAC tag projection");
  }
  const lengths = keys.map(key => {
    const bytes = readWidth(key + "_TAG_LENGTH");
    if (bytes * 8 !== Number(key.slice("HMAC_SHA".length))) throw new TypeError("inconsistent HMAC tag width");
    return bytes;
  });
  const capacity = keys[lengths.indexOf(Math.max(...lengths))] + "_TAG_LENGTH";
  const widths = [...header];
  for (const key of keys) {
    widths.push("/// Full tag length in bytes for " + label(key) + ".",
      "pub use crypto_core::contract_constants::hmac::" + key + "_TAG_LENGTH;");
  }
  widths.push("fn tag_length(algorithm: MacAlgorithm) -> usize { match algorithm {");
  const providers = [...header];
  const suites = keys.map(key => {
    const variant = "MacAlgorithm::" + nativeName(key);
    const digest = "Hmac<sha2::" + nativeName(key.slice("HMAC_".length)) + ">";
    const width = key + "_TAG_LENGTH";
    widths.push(variant + " => " + width + ",");
    providers.push("const _: [(); crate::" + width + "] = [(); core::mem::size_of::<sha2::digest::Output<" + digest + ">>()];");
    return {variant, digest};
  });
  widths.push("} }",
    "/// Full-length HMAC tag. Clones retain independent clearing storage.",
    "#[derive(Clone, Zeroize, ZeroizeOnDrop)]",
    "pub struct HmacTag { bytes: [u8; " + capacity + "], len: usize }",
    "impl HmacTag {",
    "/// Accept only a complete tag for the selected algorithm.",
    "pub fn from_slice(algorithm: MacAlgorithm, input: &[u8]) -> Result<Self, CryptoError> {",
    "let len = tag_length(algorithm);",
    "if input.len() != len { return Err(CryptoError::PRIMITIVE_INVALID_TAG); }",
    "let mut tag = Self { bytes: [0; " + capacity + "], len };",
    "tag.bytes.get_mut(..len).ok_or(CryptoError::PRIMITIVE_INVALID_TAG)?.copy_from_slice(input);",
    "Ok(tag) }",
    "/// Borrow the tag without its unused storage.",
    "pub fn as_bytes(&self) -> &[u8] { &self.bytes[..self.len] }",
    "/// Length of the tag in bytes.",
    "pub fn len(&self) -> usize { self.len }",
    "/// Whether the tag has been cleared.",
    "pub fn is_empty(&self) -> bool { self.len == 0 }",
    "/// Export only the transmitted tag bytes.",
    "pub fn into_vec(self) -> Vec<u8> { self.as_bytes().to_vec() } }");
  for (const [method, shape] of [["authenticate", views.authenticate], ["verify", views.verifyMac]]) {
    const verify = method === "verify";
    // The wire verifier carries the tag first. Preserve the native API's key,
    // message, tag order without changing the authentication inputs.
    const fields = verify ? [...shape.inputs.slice(1), shape.inputs[0]] : shape.inputs;
    const args = fields.map(field => field === "key" ? "key: &HmacKey" : (field === "tag" ? "expected_tag" : field) + ": &[u8]");
    const result = verify ? "()" : "HmacTag";
    providers.push(verify ? "/// Verify the full tag using the selected digest." : "/// Compute the full tag using the selected digest.",
      "pub fn " + method + "(algorithm: MacAlgorithm, " + args.join(", ") + ") -> Result<" + result + ", CryptoError> {");
    if (verify) providers.push("let expected_tag = HmacTag::from_slice(algorithm, expected_tag)?;");
    providers.push("match algorithm {");
    for (const {variant, digest} of suites) {
      const inputs = verify ? "key, message, &expected_tag" : "algorithm, key, message";
      providers.push(variant + " => " + method + "_with::<" + digest + ">(" + inputs + "),");
    }
    providers.push("} }");
  }
  return new Map([["tag_length.rs", format(widths)], ["providers.rs", format(providers)]]);
}

// Project only the exact oneof alternatives reviewed by all three SDKs.
// Read each field once so a getter cannot replace a validated selector.
export function typescriptIdentifier(branches) {
  const schemas = new Set(["CryptoAlgorithmIdentifierSchema"]);
  const cases = [];
  for (const {field, suite, leaves} of branches) {
    schemas.add(field.kind + "Schema");
    cases.push('      case "' + field.key + '": {');
    if (suite) {
      const names = leaves.map(leaf => leaf.key).join(", ");
      cases.push("        const { " + names + ", $unknown } = value;",
        '        if ($unknown?.length) throw new ReallyMeCryptoError("invalid-input");');
      for (const leaf of leaves) {
        schemas.add(leaf.kind + "Schema");
        cases.push("        requireSelector(" + leaf.kind + "Schema, " + leaf.key + ");");
      }
      cases.push("        const snapshot = create(" + field.kind + "Schema, { " + names + " });");
    } else {
      cases.push("        requireSelector(" + field.kind + "Schema, value);");
    }
    cases.push("        return create(CryptoAlgorithmIdentifierSchema, {",
      "          algorithm: { case: kind, " + (suite ? "value: snapshot" : "value") + " },",
      "        });", "      }");
  }
  return [
    'import { create, type DescEnum } from "@bufbuild/protobuf";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    "import {", "  CryptoAlgorithmFamily, CryptoVerificationStatus,",
    "  type CryptoAlgorithmIdentifier, type CryptoVerificationResult,",
    ...[...schemas].sort().map(schema => "  " + schema + ","),
    '} from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";', "",
    "// Sparse enum numbers reserve space for future suites.",
    "function requireSelector(schema: DescEnum, code: unknown): void {",
    "  if (code === 0 || !schema.values.some(entry => entry.number === code)) {",
    '    throw new ReallyMeCryptoError("invalid-input");', "  }", "}", "",
    "export function requireIdentifier(identifier: CryptoAlgorithmIdentifier | undefined): CryptoAlgorithmIdentifier {",
    "  try {", "    const selected = identifier?.algorithm;",
    '    if (!selected || identifier?.$unknown?.length) throw new ReallyMeCryptoError("invalid-input");',
    "    const { case: kind, value } = selected;",
    "    switch (kind) {", ...cases, "    }", "  } catch {",
    '    throw new ReallyMeCryptoError("invalid-input");', "  }",
    '  throw new ReallyMeCryptoError("invalid-input");', "}",
  ];
}
