// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { byteReader } from "./generate_sdk_widths.mjs";
import { format, header } from "./generate_rust_views.mjs";

// Both native entry points take the scalar first, while the wire request
// carries the message first. Rust's type checker cannot distinguish two
// transposed 32-byte slices.
export function bip340Operations({bipInputs, signature}) {
  const [message, secret, randomness] = bipInputs;
  const [sig, , key] = signature.verify.inputs;
  return {
    sign: {...signature.sign, inputs: [secret, message, randomness]},
    verify: {...signature.verify, inputs: [sig, message, key + "_xonly"]},
  };
}

export function bip340Provider(views, modules) {
  const read = byteReader(modules, "SECP256K1");
  const fields = new Map([
    ["secret_key", ["SECP256K1_SECRET_KEY_LEN", "KEY"]],
    ["message32", ["BIP340_SCHNORR_MESSAGE_LEN", "PARAMETER"]],
    ["aux_rand32", ["BIP340_SCHNORR_AUX_RAND_LEN", "PARAMETER"]],
    ["public_key_xonly", ["BIP340_SCHNORR_PUBLIC_KEY_LEN", "KEY"]],
    ["signature", ["BIP340_SCHNORR_SIGNATURE_LEN", "SIGNATURE"]],
  ]);
  const lines = [...header];
  for (const [name, {inputs, outputs}] of Object.entries(bip340Operations(views))) {
    const signing = name === "sign";
    if (outputs.join() !== (signing ? "signature" : "")) throw new TypeError("invalid BIP-340 response");
    lines.push(signing ? "/// Sign a BIP-340 message with explicit auxiliary randomness." :
      "/// Verify a BIP-340 signature with an x-only public key.",
      "pub fn " + name + "_bip340_schnorr(" + inputs.map(field => field + ": &[u8]").join(", ") +
      ") -> Result<" + (signing ? "Vec<u8>" : "()") + ", CryptoError> {");
    for (const field of inputs) {
      const [width, reason] = fields.get(field);
      if (read(width) !== (field === "signature" ? 64 : 32)) throw new TypeError("invalid BIP-340 width for " + field);
      lines.push("let " + field + ": &[u8; crate::" + width + "] = " + field + ".try_into()",
        ".map_err(|_| CryptoError::PRIMITIVE_INVALID_" + reason + ")?;");
    }
    lines.push(name + "(" + inputs.join(", ") + ")", "}");
  }
  return format(lines);
}

export function bip340Facade(signature) {
  const lines = [];
  for (const action of ["derive", "sign", "verify"]) {
    const suffix = action === "derive" ? "_public_key" : "";
    const method = action + "_bip340";
    lines.push("pub use crate::operations::signature::" + method + suffix + " as " + method + "_schnorr" + suffix + ";");
  }
  for (const [method, shape] of [["generate", signature.generate_keypair], ["derive", signature.generate_keypair_from_seed]]) {
    const derive = method === "derive";
    lines.push("/// " + (derive ? "Reconstruct" : "Generate") + " a BIP-340 keypair with an x-only public key.",
      "pub fn generate_bip340_schnorr_keypair" + (derive ? "_from_secret_key" : "") +
      "(" + shape.inputs.map(field => field + ": &[u8]").join(", ") + ") -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {",
      "crate::operations::signature::" + method + "_bip340_key_pair(" + shape.inputs.join(", ") + ")",
      ".map(|pair| (" + shape.outputs.map(field => "pair." + field).join(", ") + ")) }");
  }
  return lines;
}
