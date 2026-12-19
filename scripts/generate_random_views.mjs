// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { nativeName, values } from "./generate_algorithm_views.mjs";
import { format, header, origin } from "./generate_rust_views.mjs";

// Only the six named CSPRNG products have standalone native owners.
// Other purposes are used for individual provider seed components.
const products = new Map([
  ["AEAD_NONCE_12", "nonce"], ["ARGON2_SALT_16", "salt"], ["ARGON2_SALT_32", "salt"],
  ["AES_256_GCM_KEY", "secret"], ["ML_KEM_1024_SEED", "secret"], ["ML_DSA_87_SEED", "secret"],
]);
const components = new Map([
  ["ED25519_SEED", "ed25519::ED25519_SEED_LENGTH"],
  ["SLH_DSA_SHA2_128S_SEED", "slh_dsa::SLH_DSA_SHA2_128S_KEYGEN_SEED_LEN"],
  ["SLH_DSA_SEED_16", "slh_dsa::SLH_DSA_SHA2_128S_KEYGEN_SEED_LEN"],
  ["SLH_DSA_SEED_24", "slh_dsa::SLH_DSA_192_KEYGEN_SEED_LEN"],
  ["SLH_DSA_SEED_32", "slh_dsa::SLH_DSA_256_KEYGEN_SEED_LEN"],
]);

function reviewedPurposes(document) {
  const purposes = values(document, "RngOutputKind");
  const reviewed = ["GENERIC", ...products.keys(), ...components.keys()];
  if (purposes.size !== reviewed.length || reviewed.some(key => !purposes.has(key))) {
    throw new TypeError("review random output purposes");
  }
  return purposes;
}

export function randomPolicy(document) {
  const purposes = reviewedPurposes(document);
  const widths = [...header, "impl RngOutputKind {",
    "/// Required size of a named output. Generic fills accept caller-selected lengths.",
    "pub const fn output_length(self) -> Option<usize> { match self { Self::Generic => None,"];
  const inbound = [], outbound = [];
  for (const [key, symbol] of purposes) {
    const name = nativeName(key);
    if (key !== "GENERIC") {
      const width = products.has(key) ? "csprng::" + key + "_LENGTH" : components.get(key);
      if (!width) throw new TypeError("missing random width " + key);
      widths.push("Self::" + name + " => Some(crate::contract_constants::" + width + "),");
    }
    inbound.push("Some(ProtoRngOutputKind::" + symbol + ") => Ok(Self::" + name + "),");
    outbound.push("RngOutputKind::" + name + " => Self::" + symbol + ",");
  }
  widths.push("} }",
    "/// Reject an incompatible buffer before calling the entropy provider.",
    "pub fn validate_length(self, length: usize) -> Result<(), crate::CryptoError> {",
    "if self.output_length().is_some_and(|required| required != length) {",
    "return Err(crate::CryptoError::PRIMITIVE_INVALID_LENGTH); } Ok(()) } }");
  const conversion = [...header,
    "impl TryFrom<EnumValue<ProtoRngOutputKind>> for RngOutputKind { type Error = CryptoError;",
    "fn try_from(value: EnumValue<ProtoRngOutputKind>) -> Result<Self, Self::Error> { match value.as_known() {",
    ...inbound, "Some(ProtoRngOutputKind::RNG_OUTPUT_KIND_UNSPECIFIED) | None => Err(CryptoError::PRIMITIVE_INVALID_PARAMETER), } } }",
    "impl From<RngOutputKind> for ProtoRngOutputKind { fn from(value: RngOutputKind) -> Self { match value {",
    ...outbound, "} } }"];
  return new Map([["random_widths.rs", format(widths)], ["random_conversion.rs", format(conversion)]]);
}

export function randomBindings(document) {
  const messages = document.file.find(file => file.name === origin).messageType;
  const fields = name => [...messages.find(item => item.name === name).field].sort((a, b) => a.number - b.number);
  reviewedPurposes(document);
  const random = ["GENERIC", ...Array.from(products).filter(([, kind]) => kind !== "secret").map(([key]) => key)];
  for (const [message, name, type] of [["CryptoRandomBytesRequest", "output_length", "TYPE_UINT64"],
    ["CryptoRandomBytesResult", "value", "TYPE_BYTES"]]) {
    const [purpose, data, ...extra] = fields(message);
    if (purpose.name !== "purpose" || purpose.typeName !== ".reallyme.crypto.v1.RngOutputKind" ||
        purpose.type !== "TYPE_ENUM" || data.name !== name || data.type !== type || extra.length ||
        [purpose, data].some((f, i) => f.label !== "LABEL_OPTIONAL" || f.number !== i + 1 ||
          f.proto3Optional || f.oneofIndex !== undefined)) {
      throw new TypeError("invalid random output contract");
    }
  }
  return random;
}

export function randomOperations(document) {
  const lines = [...header,
    "const _: fn(&mut [u8], RngOutputKind) -> Result<(), OperationError> = self::fill_bytes;"];
  for (const key of randomBindings(document)) {
    if (key === "GENERIC") continue;
    const method = "generate_" + key.toLowerCase();
    const policy = products.get(key) === "salt" ? "RandomSalt" : "RandomNonce";
    lines.push("/// Generate a fresh " + key.replaceAll("_", "-") + " with OS entropy.",
      '#[cfg(feature = "csprng")]',
      "pub fn " + method + "() -> Result<crypto_csprng::" + nativeName(key) + ", OperationError> {",
      "let _policy = bind_operation_policy(SecretMaterialOperation::" + policy + ");",
      "crypto_csprng::" + method + "(&mut crypto_csprng::OsSecureRandom).map_err(|_| randomness_unavailable()) }");
  }
  return new Map([["random_operations.rs", format(lines)]]);
}

// Keep the purpose and admitted length private. Both borrowed fills and
// owned products must match the request before entering a provider.
function requestOwner() {
  return format([...header,
    "/// Checked native projection of CryptoRandomBytesRequest.",
    "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
    "pub struct RandomBytesRequest { purpose: RngOutputKind, output_length: usize }",
    "impl RandomBytesRequest {",
    "/// Exact output purpose.", "pub fn purpose(&self) -> RngOutputKind { self.purpose }",
    "/// Requested octet count.", "pub fn output_length(&self) -> usize { self.output_length }",
    "fn check_length(&self, length: usize) -> Result<(), CryptoError> {",
    "if length != self.output_length { return Err(CryptoError::PRIMITIVE_INVALID_LENGTH); } Ok(()) }",
    "/// A length mismatch leaves caller storage untouched. Provider failure clears it.",
    "pub fn fill(&self, rng: &mut impl SecureRandom, output: &mut [u8]) -> Result<(), CryptoError> {",
    "self.check_length(output.len())?;",
    "fill_guarded(output, |bytes| rng.fill_secure(bytes, self.purpose)) }",
    "/// Generate a nonempty fixed-width value with the requested purpose.",
    "pub fn generate<const N: usize>(&self, rng: &mut impl SecureRandom) -> Result<RandomBytes<N>, CryptoError> {",
    "self.check_length(N)?; crate::generate_bytes::<N>(rng, self.purpose) }",
    "/// Export only a live result with the same purpose and width.",
    "pub fn to_result<const N: usize>(&self, value: &RandomBytes<N>) -> Result<CryptoRandomBytesResult, CryptoError> {",
    "self.check_length(N)?;",
    "if value.purpose() != Some(self.purpose) { return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER); }",
    "random_result(self.purpose, value.as_bytes()) } }"]);
}

export function randomProducts(document) {
  randomBindings(document);
  const owners = [...header], outputs = [...header], generate = [...header];
  for (const [key, category] of products) {
    const kind = nativeName(key);
    const name = kind === "Aes256GcmKey" ? kind + "Material" : kind;
    const width = key + "_LENGTH";
    const method = "generate_" + key.toLowerCase().replace(/^aes_/u, "aes");
    const secret = category === "secret";
    const salt = category === "salt";
    const guarded = secret || salt;
    const array = "[u8; " + width + "]";
    const storage = secret ? "SecretBox<" + array + ">" : array;
    owners.push("/// Generated " + key.replaceAll("_", "-") + " bytes.",
      guarded ? "#[derive(Zeroize, ZeroizeOnDrop)]" : "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]",
      "pub struct " + name + " { bytes: " + storage + "," + (guarded ? "live: bool," : "") + "}",
      "impl " + name + " {",
      "/// Borrow the fixed-width output without allocating a second copy.",
      "pub " + (secret ? "" : "const ") + "fn as_bytes(&self) -> &" + array + " {",
      secret ? "self.bytes.expose_secret()" : "&self.bytes", "}",
      "pub(crate) fn new(bytes: " + storage + ") -> Self { Self { bytes," + (guarded ? "live: true," : "") + "} }");
    if (guarded) owners.push('#[cfg(feature = "proto")] pub(crate) fn is_live(&self) -> bool { self.live }');
    owners.push("}");
    if (salt) {
      owners.push("impl PartialEq for " + name + " { fn eq(&self, other: &Self) -> bool { bool::from(self.bytes.ct_eq(&other.bytes)) } }",
        "impl Eq for " + name + " {}",
        "impl core::hash::Hash for " + name + " { fn hash<H: core::hash::Hasher>(&self, state: &mut H) { core::hash::Hash::hash(&self.bytes, state); } }",
        "impl core::fmt::Debug for " + name + " { fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {",
        'formatter.write_str("' + name + '(<redacted>)") } }');
    }
    outputs.push("impl TryFrom<&" + name + "> for CryptoRandomBytesResult { type Error = CryptoError;",
      "fn try_from(value: &" + name + ") -> Result<Self, Self::Error> {");
    if (guarded) outputs.push("if !value.is_live() { return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER); }");
    outputs.push("random_result(RngOutputKind::" + kind + ", value.as_bytes()) } }");
    generate.push("/// Generate a fresh " + key.replaceAll("_", "-") + " using the supplied secure provider.",
      "pub fn " + method + "(rng: &mut impl SecureRandom) -> Result<" + name + ", CryptoError> {",
      "let output = " + (secret ? "generate_secret" : "generate_bytes") + "::<" + width + ">(rng, RngOutputKind::" + kind + ")?;",
      "Ok(" + name + "::new(output" + (secret ? "" : ".into_bytes()") + ")) }");
  }
  return new Map([["proto_helpers_requests.rs", requestOwner()],
    ["random_products.rs", format(owners)], ["random_outputs.rs", format(outputs)], ["random_generators.rs", format(generate)]]);
}
