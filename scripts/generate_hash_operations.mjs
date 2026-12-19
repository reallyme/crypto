// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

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
  for (const {key, module, variant} of hashProfiles(document)) {
    if (key !== "SHA2_256" && key !== "SHA3_256") continue;
    const name = variant + "Hasher";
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
  return outputs;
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
      "#[cfg(not(" + cfg + "))]", "HashAlgorithm::" + variant + " => Err(OperationError::PROVIDER_UNSUPPORTED_ALGORITHM),");
  }
  routes.push("", "/// Compute a selected digest and retain its clearing owner.",
    "pub fn digest(algorithm: HashAlgorithm, input: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, OperationError> {",
    '#[cfg(not(any(feature = "sha2", feature = "sha3")))] let _ = input;',
    "match algorithm {", ...dispatch, "} }");
  outputs.set("crypto", routes);
  return outputs;
}
