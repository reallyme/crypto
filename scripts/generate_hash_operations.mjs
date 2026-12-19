// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { byteReader } from "./generate_sdk_widths.mjs";
import { label } from "./generate_algorithm_views.mjs";
import { message } from "./generate_argon_views.mjs";
import { bufferProjections, hashProfiles } from "./generate_buffer_bindings.mjs";
import { header as nativeHeader } from "./generate_rust_views.mjs";

// Contexts are native owners. Only the selector, input, accepted length and
// final digest cross the contract boundary. Never serialize backend state.
export function incrementalBindings(document) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  message(files, "CryptoIncrementalHashStartRequest", "algorithm:HashAlgorithm");
  message(files, "CryptoIncrementalHashUpdateRequest", "input:BYTES");
  message(files, "CryptoIncrementalHashUpdateResult", "processed_bytes:UINT64");
  message(files, "CryptoIncrementalHashFinalizeRequest", "");
  message(files, "CryptoHashResult", "algorithm:CryptoAlgorithmIdentifier digest:BYTES");
  const outputs = new Map();
  const contexts = [];
  for (const {key, module, variant, family} of hashProfiles(document)) {
    if (key !== "SHA2_256" && key !== "SHA3_256") continue;
    const name = variant + "Hasher";
    contexts.push({key, family, name});
    const limit = key + "_MAX_INPUT_BYTES";
    outputs.set(module.replace("_", "-"), [...nativeHeader,
      "use crypto_proto::contract_constants::incremental_hash::" + limit + ";",
      "/// Exclusively owned " + label(key) + " context. Clearing invalidates the transcript.",
      "#[derive(Default, Zeroize, ZeroizeOnDrop)]",
      "pub struct " + name + " { backend: Backend, processed_bytes: u64 }",
      "impl " + name + " {",
      "/// Start a fresh transcript without allocating.",
      "#[must_use] pub fn new() -> Self { Self::default() }",
      "/// Reject an oversized chunk before absorbing any of its bytes.",
      "pub fn update(&mut self, input: &[u8]) -> Result<(), CryptoError> {",
      "let state = self.backend.active_state()?;",
      "let length = u64::try_from(input.len()).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;",
      "let remaining = " + limit + ".checked_sub(self.processed_bytes).ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?;",
      "if length > remaining { return Err(CryptoError::PRIMITIVE_INVALID_LENGTH); }",
      "let next = self.processed_bytes.checked_add(length).ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?;",
      "state.update(input);",
      "self.processed_bytes = next; Ok(()) }",
      "/// Total accepted bytes, excluding rejected chunks.",
      "#[must_use] pub fn processed_bytes(&self) -> u64 { self.processed_bytes }",
      "/// Consume the transcript into a clearing digest owner.",
      "pub fn finalize(mut self) -> Result<" + variant + "Digest, CryptoError> {",
      "self.backend.finish(self.processed_bytes) } }"]);
  }
  outputs.set("crypto", incrementalContext(contexts));
  return outputs;
}

// Derive the final label from the same profile that constructed the state.
// Consuming finalize moves the leaf, so each leaf must own its destructor.
function incrementalContext(contexts) {
  const states = [], start = [], update = [], finish = [], cleanup = [];
  for (const {key, family, name} of contexts) {
    const cfg = '#[cfg(feature = "' + family + '")]';
    const variant = name.split("_")[0];
    const type = "crate::" + family + "::" + name;
    const algorithm = "HashAlgorithm::HASH_ALGORITHM_" + key;
    states.push(cfg, variant + "(" + type + "),");
    start.push(cfg, "Some(" + algorithm + ") => State::" + variant + "(" + type + "::new()),");
    update.push(cfg, "State::" + variant + "(state) => { state.update(request.input.as_slice())?; state.processed_bytes() },");
    finish.push(cfg, "State::" + variant + "(state) => (" + algorithm +
      ", crypto_proto::SecretBytes::try_from_slice(state.finalize()?.as_bytes())?),");
    cleanup.push(cfg, "const _: [(); 0] = [(); if core::mem::needs_drop::<" + type + ">() { 0 } else { 1 }];",
      cfg, "const _: fn() = require_drop_cleanup::<" + type + ">;");
  }
  return [...nativeHeader,
    "fn require_drop_cleanup<T: ZeroizeOnDrop>() {}", ...cleanup,
    "/// Caller-owned transcript. Only the inputs and final digest cross the wire.",
    "#[derive(Zeroize)] pub struct IncrementalHash { state: State }",
    "#[derive(Zeroize)] enum State {", ...states, "}",
    "// Each active variant owns a clearing leaf, including after a consuming finalize.",
    "impl ZeroizeOnDrop for IncrementalHash {}",
    "impl IncrementalHash {",
    "/// Reject unknown and unavailable algorithms before starting a transcript.",
    "pub fn start(request: &CryptoIncrementalHashStartRequest) -> Result<Self, CryptoError> {",
    "let state = match request.algorithm.as_known() {", ...start,
    "_ => return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM), }; Ok(Self { state }) }",
    "/// Return the cumulative length only after the leaf accepts the whole chunk.",
    "pub fn update(&mut self, request: &CryptoIncrementalHashUpdateRequest) -> Result<CryptoIncrementalHashUpdateResult, CryptoError> {",
    "let processed_bytes = match &mut self.state {", ...update, "}; Ok(CryptoIncrementalHashUpdateResult { processed_bytes }) }",
    "/// Consume the transcript and label the digest with its original selector.",
    "pub fn finalize(self, _request: &CryptoIncrementalHashFinalizeRequest) -> Result<CryptoHashResult, CryptoError> {",
    "let (algorithm, digest) = match self.state {", ...finish, "};",
    "Ok(CryptoHashResult { algorithm: MessageField::some(CryptoAlgorithmIdentifier {",
    "algorithm: Some(Algorithm::Hash(EnumValue::from(algorithm))), }), digest, }) } }"];
}

export function digestBindings(document) {
  const {hash} = bufferProjections(document);
  const input = hash.inputs[0];
  const outputs = new Map();
  const routes = [...nativeHeader];
  const dispatch = [];
  for (const {key, id, family, module, variant, operation} of hashProfiles(document)) {
    const pkg = module.replace("_", "-");
    const name = variant + "Digest";
    const width = key + "_DIGEST_LENGTH";
    const bits = key.split("_")[1];
    const title = label(key).replace("SHA2-", "SHA-");
    const cfg = 'feature = "' + family + '"';
    const lines = outputs.get(pkg) ?? [...nativeHeader, "", "use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};"];
    const visibility = bits === "256" ? "pub(crate) " : "";
    lines.push("", "/// Length of a " + title + " digest in bytes.",
      "pub use crypto_proto::contract_constants::" + module + "::" + width + ";",
      "/// " + title + " digest. Clones own separately wiped storage.",
      "#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]",
      "pub struct " + name + " { " + visibility + "bytes: [u8; " + width + "] }",
      "impl " + name + " {", "/// Borrow the fixed-size digest.",
      "pub fn as_bytes(&self) -> &[u8; " + width + "] { &self.bytes }",
      "/// Export the digest into a clearing array owner.",
      "pub fn into_bytes(self) -> Zeroizing<[u8; " + width + "]> { Zeroizing::new(self.bytes) } }",
      "impl core::fmt::Debug for " + name + " {",
      "fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {",
      'write!(f, "' + name + '(len={})", ' + width + ') } }',
      "/// Compute " + title + " directly into its clearing owner.",
      "pub fn " + operation + "(message: &[u8]) -> " + name + " {",
      "let mut digest = " + name + " { bytes: [0; " + width + "] };");
    if (family === "sha2") {
      const initial = bits === "256" ? "" : "crate::hash_message::SHA" + bits + "_INITIAL_STATE, ";
      lines.push("crate::hash_message::hash(message, " + initial + "&mut digest.bytes);");
    } else {
      lines.push("use sha3::Digest;", "let mut hasher = sha3::" + variant + "::new();",
        "hasher.update(message);", "hasher.finalize_into((&mut digest.bytes).into());");
    }
    lines.push("digest }");
    outputs.set(pkg, lines);
    routes.push("", "#[cfg(" + cfg + ")]", "/// Compute " + title + " in a fixed-size owner.", "#[must_use]",
      "pub fn " + id + "(" + input + ": &[u8]) -> crypto_" + module + "::" + name + " {",
      "let _policy = bind_operation_policy(SecretMaterialOperation::Hash);",
      "crypto_" + module + "::" + operation + "(" + input + ") }");
    dispatch.push("#[cfg(" + cfg + ")]", "HashAlgorithm::" + variant + " => guarded_digest(" + id + "(input).as_bytes()),",
      "#[cfg(not(" + cfg + "))]", "HashAlgorithm::" + variant + " => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),");
  }
  routes.push("", "/// Compute a selected digest and retain its clearing owner.",
    "pub fn digest(algorithm: HashAlgorithm, input: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {",
    '#[cfg(not(any(feature = "sha2", feature = "sha3")))] let _ = input;',
    "match algorithm {", ...dispatch, "} }");
  outputs.set("crypto", routes);
  return outputs;
}

// A signing input may be imported. A circuit output is minted only by the
// sponge, even though both storage owners happen to have the same width.
export function protectedDigest(document, modules, target) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const signing = target === "p256";
  const identifier = target === "key_identifier";
  const width = identifier ? "SUBJECT_KEY_IDENTIFIER_LEN" : signing ? "P256_SHA256_DIGEST_LEN" : "DIGEST_BYTES";
  const name = identifier ? "SubjectKeyIdentifier" : signing ? "P256Sha256Digest" : "Poseidon2Digest";
  const lines = [...nativeHeader];
  const read = byteReader(modules, target);
  if (signing) {
    message(files, "CryptoP256LowSVerifyRequest", "signature_der:BYTES sha256_digest:BYTES public_key_sec1:BYTES");
    if (read(width) !== byteReader(modules, "sha2_256")("SHA2_256_DIGEST_LENGTH") || read(width) !== 32) {
      throw new TypeError("inconsistent P-256 signing digest");
    }
    lines.push("/// An owned SHA-256 digest for P-256 ECDSA. Distinct from a message,",
      "/// it cannot be cloned or formatted and its storage is cleared on drop.");
    for (const trait of ["Clone", "Debug", "Display"]) {
      const path = trait === "Clone" ? trait : "core::fmt::" + trait;
      lines.push("///", "/// ```compile_fail", "/// fn require<T: " + path + ">() {}",
        "/// require::<crypto_p256::" + name + ">();", "/// ```");
    }
  } else if (identifier) {
    message(files, "CryptoSubjectKeyIdentifierResult", "identifier:BYTES");
    if (read(width) !== 20) throw new TypeError("invalid method (1) identifier digest width");
    lines.push("/// Clearing owner for the RFC 5280 method (1) subject key identifier.");
  } else if (target === "poseidon2") {
    message(files, "CryptoPoseidon2HashRequest", "input:BYTES");
    message(files, "CryptoPoseidon2HashResult", "digest:BYTES");
    if (read(width) !== 32) throw new TypeError("invalid BN254 field encoding width");
    read("MAX_INPUT_BYTES");
    lines.push("const _: fn(&[u8]) -> Result<Poseidon2Digest, CryptoError> = self::hash_bytes;",
      "/// A canonical, big-endian BN254 field element returned by Poseidon2.");
  } else {
    throw new TypeError("unknown protected digest");
  }
  lines.push("#[derive(Zeroize, ZeroizeOnDrop)]", "pub struct " + name + " { bytes: [u8; " + width + "] }",
    "impl " + name + " {", "/// Borrow the fixed-width digest without copying.",
    "pub fn as_bytes(&self) -> &[u8; " + width + "] { &self.bytes }");
  if (signing) {
    lines.push("/// Take ownership of an exactly sized SHA-256 digest.",
      "pub fn new(bytes: [u8; " + width + "]) -> Self { Self { bytes } }",
      "/// Copy a digest into protected storage. The caller must clear the source.",
      "pub fn try_from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {",
      "let source: &[u8; " + width + "] = bytes.try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;",
      "Ok(Self::new(*source)) }");
  }
  lines.push("}");
  return lines;
}
