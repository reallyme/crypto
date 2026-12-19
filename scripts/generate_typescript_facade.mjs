// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { rsaDerEncodings } from "./generate_sdk_algorithms.mjs";
import { header } from "./generate_rust_views.mjs";
import { sdkOperations } from "./generate_sdk_operations.mjs";

// Narrow the selector to the family admitted by each KDF operation. The
// generated unions in algorithms.ts are subsets of the protobuf enum.
function parameter(key, type) {
  if (type === "ReallyMeKdfAlgorithm") {
    const selector = {
      hkdf_derive: "ReallyMeHkdfAlgorithm",
      kdf_derive_key: "ReallyMePbkdf2Algorithm",
      jwa_concat_kdf_sha256_derive: "ReallyMeJwaConcatKdfAlgorithm",
      kmac256_derive: "ReallyMeKmacKdfAlgorithm",
    }[key];
    if (!selector) throw new TypeError("missing KDF selector projection");
    return selector;
  }
  if (type === "bytes") return "Uint8Array";
  if (type === "uint32" || type === "length") return "number";
  return type;
}

export function typescriptFacade(document) {
  const encodings = rsaDerEncodings(document);
  const algorithms = new Set();
  const models = new Set();
  const symmetric = [
    "  processOperationResponse: (request: Uint8Array) => Uint8Array;",
    "  processOperationResponseJson: (requestJson: Uint8Array) => Uint8Array;",
  ];
  const asymmetric = [];
  for (const {name, key, params, family, result} of sdkOperations(document)) {
    const target = ["Signature", "KeyAgreement", "Kem", "Hpke"].includes(family) ? asymmetric : symmetric;
    const args = params.map(([field, type]) => {
      const selected = parameter(key, type);
      if (field === "algorithm" || field === "suite") algorithms.add(selected);
      return field + ": " + selected;
    });
    const output = result === "bytes" ? "Uint8Array" : result;
    if (output.startsWith("ReallyMe")) models.add(output);
    const method = key === "rsa_verify" ? "verifyRsa" : name;
    target.push("  " + method + ": (" + args.join(", ") + ") => " + output + ";");
  }
  return [...header, "",
    'import type { Argon2idKdfVersion } from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";',
    'import type { ' + [...algorithms].sort().join(", ") + ' } from "./algorithms.js";',
    'import type { ' + [...models].sort().join(", ") + ' } from "./sdk-models.js";', "",
    "export const rsaDerEncodings = Object.freeze({",
    ...Array.from(encodings, ([name, id]) => "  " + name + ": " + id + ","),
    "});",
    "export type ReallyMeRsaPublicKeyDerEncoding = keyof typeof rsaDerEncodings;", "",
    "export type SymmetricOperations = Readonly<{", ...symmetric, "}>;", "",
    "export type AsymmetricOperations = Readonly<{", ...asymmetric, "}>;", "",
    "export type ReallyMeCryptoFacade = SymmetricOperations & AsymmetricOperations;", "",
  ].join("\n");
}
