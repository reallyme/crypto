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
    lines.push(name + "_schnorr(" + inputs.join(", ") + ")", "}");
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

// The SDK exposes the schema order. Each backend consumes its own reviewed
// order, with the same fixed-width checks before invoking any provider.
const bipFields = new Map([
  ["message32", ["message32", "Message"]],
  ["secret_key", ["secretKey", "SecretKey"]],
  ["aux_rand32", ["auxRand32", "AuxRand"]],
  ["public_key_xonly", ["publicKeyXOnly", "PublicKey"]],
  ["public_key", ["publicKey", "PublicKey"]],
  ["signature", ["signature", "Signature"]],
]);

function bipMethods(views) {
  const {sign, verify} = bip340Operations(views);
  const derive = views.signature.generate_keypair_from_seed;
  if (derive.inputs.join() !== "secret_key" || derive.outputs.join() !== "public_key,secret_key") {
    throw new TypeError("unexpected BIP-340 keypair");
  }
  return [
    ["derivePublicKey", derive.inputs, derive.inputs, derive.outputs[0]],
    ["sign", views.bipInputs, sign.inputs, sign.outputs[0]],
    ["verify", verify.inputs, verify.inputs, null],
  ];
}

export function swiftBip340(views) {
  const methods = bipMethods(views);
  const name = field => bipFields.get(field)[0];
  const width = field => "PrimitiveWidths.bip340Schnorr" + bipFields.get(field)[1] + "Length";
  const symbol = method => "Bip340Schnorr" + method[0].toUpperCase() + method.slice(1);
  const lines = [...header, "", "/// BIP-340 over an explicit message digest and auxiliary randomness.",
    "public struct ReallyMeRustCAbiBip340Schnorr: Sendable {"];
  for (const [method] of methods) lines.push("  private let " + method + "Function: " + symbol(method) + "Function");
  lines.push("", "  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {");
  for (const [method] of methods) lines.push("    " + method + "Function = try library.load" + symbol(method) + "()");
  lines.push("  }");
  for (const [method, inputs, native, output] of methods) {
    const params = inputs.map(key => name(key) + ": [UInt8]").join(", ");
    lines.push("", "  public func " + method + "(" + params + ")",
      "    throws(ReallyMeCryptoError)" + (output ? " -> [UInt8]" : ""), "  {", "    guard",
      inputs.map(key => "      " + name(key) + ".count == " + width(key)).join(",\n"),
      "    else {", "      throw ReallyMeCryptoError.invalidInput", "    }");
    if (output) lines.push("    var " + name(output) + " = [UInt8](repeating: 0, count: " + width(output) + ")");
    const args = [];
    let indent = "    ";
    for (const key of output ? [...native, output] : native) {
      const buffer = name(key) + "Buffer";
      lines.push(indent + (args.length ? "" : "let status = ") + name(key) + ".withUnsafe" +
        (key === output ? "Mutable" : "") + "BufferPointer { " + buffer + " in");
      args.push(buffer + ".baseAddress, " + buffer + ".count");
      indent += "  ";
    }
    lines.push(indent + method + "Function(", args.map(arg => indent + "  " + arg).join(",\n"), indent + ")");
    for (const _ of args) {
      indent = indent.slice(2);
      lines.push(indent + "}");
    }
    lines.push("    try ReallyMeRustCAbiStatus.throwIfError(status)");
    if (output) lines.push("    return " + name(output));
    lines.push("  }");
  }
  lines.push("", "  public func deriveKeyPair(",
    "    secretKey: [UInt8]",
    "  ) throws(ReallyMeCryptoError) -> ReallyMeSignatureKeyPair {",
    "    ReallyMeSignatureKeyPair(",
    "      publicKey: try derivePublicKey(secretKey: secretKey), secretKey: secretKey)",
    "  }", "}", "");
  return lines.join("\n");
}

export function typescriptBip340(views) {
  const name = key => key === "public_key_xonly" ? "publicKey" : bipFields.get(key)[0];
  const width = key => "BIP340_SCHNORR_" +
    bipFields.get(key)[1].replace(/([a-z])([A-Z])/gu, "$1_$2").toUpperCase() + "_LENGTH";
  const [, sign, verify] = bipMethods(views);
  const params = fields => fields.map(key => name(key) + ": Uint8Array").join(", ");
  const checks = fields => fields.map(key => "    ensureBytes(" + name(key) + ", " + width(key) + ");");
  const args = sign[1].map(name).join(", ");
  return [...header, "",
    'import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import { bindPrimeKeys } from "../primeKeys.js";',
    'import { ensureBytes, readIndependentProviderBytes } from "../validateBytes.js";',
    'import { SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH } from "./curveWidths.js";',
    'import type { ReallyMeSignatureKeyPair } from "./sdk-models.js";',
    'import {', ...[...new Set([...sign[1], ...verify[1]].map(width))].map(key => "  " + key + ","),
    '} from "./primitiveWidths.js";', "",
    "const SEC1_EVEN_Y_PREFIX = 0x02;", "",
    "type Bip340 = Readonly<{",
    "  generateKeyPair: () => ReallyMeSignatureKeyPair;",
    "  deriveKeyPair: (secretKey: Uint8Array) => ReallyMeSignatureKeyPair;",
    "  derivePublicKey: (secretKey: Uint8Array) => Uint8Array;",
    "  sign: (" + params(sign[1]) + ") => Uint8Array;",
    "  verify: (" + params(verify[1]) + ") => void;",
    "}>;", "",
    "/** BIP-340 with explicit auxiliary randomness and x-only public keys. */",
    "export const ReallyMeBip340Schnorr: Bip340 = Object.freeze({",
    "  ...bindPrimeKeys({ utils: secp256k1.utils, getPublicKey: schnorr.getPublicKey }, {",
    "    secret: BIP340_SCHNORR_SECRET_KEY_LENGTH, publicKey: BIP340_SCHNORR_PUBLIC_KEY_LENGTH,",
    "  }),", "",
    "  sign(" + params(sign[1]) + "): Uint8Array {", ...checks(sign[1]),
    "    let signature: Uint8Array;", "    try {",
    "      signature = schnorr.sign(" + args + ");", "    } catch {",
    '      throw new ReallyMeCryptoError("invalid-input");', "    }",
    "    return readIndependentProviderBytes(signature, " + width(sign[3]) + ", [" + args + "]);",
    "  },", "",
    "  verify(" + params(verify[1]) + "): void {", ...checks(verify[1]),
    "    // Noble folds an unliftable x-coordinate into false. Preserve the",
    "    // distinct invalid-input error before checking the signature.",
    "    const compressed = new Uint8Array(SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH);",
    "    compressed[0] = SEC1_EVEN_Y_PREFIX;", "    compressed.set(publicKey, 1);",
    "    try {", "      secp256k1.Point.fromBytes(compressed);", "    } catch {",
    '      throw new ReallyMeCryptoError("invalid-input");', "    }",
    "    try {", "      if (schnorr.verify(" + verify[1].map(name).join(", ") + ")) return;", "    } catch {",
    '      throw new ReallyMeCryptoError("invalid-signature");', "    }",
    '    throw new ReallyMeCryptoError("invalid-signature");', "  },", "});", ""].join("\n");
}
