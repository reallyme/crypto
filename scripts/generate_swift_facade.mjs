// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { swiftAeadProfile } from "./generate_aead_bindings.mjs";
import { values } from "./generate_algorithm_views.mjs";
import { swiftCase } from "./generate_native_adapters.mjs";
import { header } from "./generate_rust_views.mjs";
import { pbkdf2Suites } from "./generate_sdk_widths.mjs";
import { fixedSignatureMethods, responseTransports, sdkOperations } from "./generate_sdk_operations.mjs";

function swiftType(type) {
  return ({ bytes: "[UInt8]", uint32: "UInt32", length: "Int",
    Argon2idKdfVersion: "ReallyMeArgon2idKdfVersion" })[type] ?? type;
}

// Provider selection must precede library lookup. In particular an unsupported
// request must fail identically whether or not a Rust provider is installed.
function route(key, id) {
  if (key === "aead_seal" || key === "aead_open") {
    return swiftAeadProfile(id).owner;
  }
  const owner = signatureOwner(key, id);
  if (owner === "Secp256k1") return key === "signature_derive_key_pair" ? "secp" : "local";
  return owner ? "rust" : "unsupported";
}

// Explicit library overloads and instance dispatch share one suite table.
// A caller choosing a Rust library cannot silently acquire a local signer.
function signatureOwner(key, id) {
  const rsa = id.startsWith("RSA_");
  const bip340 = id === "BIP340_SCHNORR_SECP256K1_SHA256";
  if (key === "rsa_verify") return rsa ? "Rsa" : null;
  if (key === "bip340_schnorr_sign") return bip340 ? "Bip340Schnorr" : null;
  if (rsa) return null;
  if (bip340) return ["signature_verify", "signature_derive_key_pair"].includes(key) ? "Bip340Schnorr" : null;
  if (id === "ECDSA_SECP256K1_SHA256") return "Secp256k1";
  if (id.startsWith("SLH_DSA_")) return key === "signature_derive_key_pair" ? null : "SlhDsa";
  if (id === "ED25519") return "Ed25519";
  if (id.startsWith("ML_DSA_")) return "MlDsa";
  const nist = /^ECDSA_(P256_SHA256|P384_SHA384|P521_SHA512)$/u.exec(id);
  if (nist) return nist[1].split("_")[0] + "Ecdsa";
  throw new TypeError("unreviewed Swift signature provider " + id);
}

function staticSignature(document, key, name, declarations, output, args, library) {
  const groups = new Map();
  for (const id of values(document, "SignatureAlgorithm").keys()) {
    const owner = signatureOwner(key, id);
    const local = owner === "Secp256k1";
    const allowed = library ? !local || key === "signature_derive_key_pair" : local;
    const target = allowed ? owner : null;
    const selectors = groups.get(target) ?? [];
    selectors.push("." + swiftCase(id));
    groups.set(target, selectors);
  }
  const parameters = library ? [...declarations, "rustCAbiLibrary: ReallyMeRustCAbiLibrary"] : declarations;
  const lines = ["  public static func " + name + "(", "    " + parameters.join(",\n    "),
    "  ) throws(ReallyMeCryptoError)" + output + " {", "    switch algorithm {"];
  for (const [owner, selectors] of groups) {
    lines.push("    case " + selectors.join(",\n      ") + ":");
    if (!owner) {
      lines.push("      throw ReallyMeCryptoError.unsupportedAlgorithm");
      continue;
    }
    const inputs = ["MlDsa", "SlhDsa"].includes(owner) ? args : args.slice(1);
    const labels = owner === "Bip340Schnorr" && name === "verify" ?
      inputs.map(arg => arg.replace(/^message:/u, "message32:").replace(/^publicKey:/u, "publicKeyXOnly:")) : inputs;
    const call = name + "(" + labels.join(", ") + ")";
    if (owner !== "Secp256k1") {
      lines.push("      return try ReallyMeRustCAbi" + owner + "(library: rustCAbiLibrary)", "        ." + call);
    } else if (name.endsWith("KeyPair")) {
      lines.push("      let pair = try ReallyMeSecp256k1." + call,
        "      return ReallyMeSignatureKeyPair(publicKey: pair.publicKey, secretKey: pair.secretKey)");
    } else {
      const line = "      return try ReallyMeSecp256k1." + call;
      lines.push(...(line.length > 100
        ? ["      return try ReallyMeSecp256k1." + name + "(", "        " + labels.join(", ") + ")"]
        : [line]));
    }
  }
  return [...lines, "    }", "  }", ""];
}

function invoke(target, name, args) {
  if (target === "unsupported") return ["throw ReallyMeCryptoError.unsupportedAlgorithm"];
  if (target === "secp") {
    return ["let pair = try ReallyMeSecp256k1.deriveKeyPair(secretKey: secretKey)",
      "return ReallyMeSignatureKeyPair(publicKey: pair.publicKey, secretKey: pair.secretKey)"];
  }
  const inputs = target === "rust" ? [...args, "rustCAbiLibrary: requireRustCAbiLibrary()"] : args;
  return ["return try Self." + name + "(", ...inputs.map((line, i) => "  " + line + (i + 1 < inputs.length ? "," : "")), ")"];
}

function body(document, {key, family}, name, args) {
  if (family === "Aead" || family === "Signature") {
    const groups = new Map();
    for (const id of values(document, family + "Algorithm").keys()) {
      const target = route(key, id);
      const selectors = groups.get(target) ?? [];
      selectors.push("." + swiftCase(id));
      groups.set(target, selectors);
    }
    const lines = ["switch algorithm {"];
    for (const [target, selectors] of groups) {
      lines.push("case " + selectors.join(",\n  ") + ":", ...invoke(target, name, args).map(line => "  " + line));
    }
    return [...lines, "}"];
  }
  const rust = ["Kem", "Hpke", "KeyWrap"].includes(family) || ["argon2id_derive", "kmac256_derive"].includes(key);
  return invoke(rust ? "rust" : "local", name, args);
}

// KEM derivation has one selector. Requiring a second family choice in
// the method name allowed contradictory choices for the same request.
function staticKem(document, name, declarations, output, args) {
  const lines = ["  public static func " + name + "(", ...declarations.map(field => "    " + field + ","),
    "    rustCAbiLibrary: ReallyMeRustCAbiLibrary", "  ) throws(ReallyMeCryptoError)" + output + " {",
    "    switch algorithm {"];
  const suites = new Map([["MlKem", []], ["XWing", []]]);
  for (const id of values(document, "KemAlgorithm").keys()) {
    const owner = id === "X_WING_768" ? "XWing" : /^ML_KEM_(512|768|1024)$/u.test(id) ? "MlKem" : null;
    if (!owner) throw new TypeError("unreviewed Swift KEM provider " + id);
    suites.get(owner).push("." + swiftCase(id));
  }
  const method = name.replace("KemKeyPair", "KeyPair");
  for (const [owner, selectors] of suites) {
    if (!selectors.length) throw new TypeError("missing Swift KEM provider " + owner);
    lines.push("    case " + selectors.join(", ") + ":",
      "      return try ReallyMeRustCAbi" + owner + "(library: rustCAbiLibrary)",
      "        ." + method + "(" + args.join(", ") + ")");
  }
  return [...lines, "    }", "  }", ""];
}

export function swiftFacade(document) {
  const lines = [...header, "", "extension ReallyMeCrypto {"];
  for (const operation of sdkOperations(document)) {
    const {key, params, result} = operation;
    const names = key === "argon2id_derive" ? ["deriveArgon2idKey"]
      : key === "bip340_schnorr_sign" ? ["sign"] : [operation.name];
    // Swift overloads signing on the auxiliary randomness. The selector
    // is fixed by this branch and checked before calling the provider.
    const fields = key === "bip340_schnorr_sign" ? [["algorithm", "ReallyMeSignatureAlgorithm"], ...params] : params;
    const unlabeled = field => ["algorithm", "suite", "bytes"].includes(field);
    const declarations = fields.map(([field, type]) => (unlabeled(field) ? "_ " : "") + field + ": " + swiftType(type));
    const args = fields.map(([field]) => unlabeled(field) ? field : field + ": " + field);
    const output = result === "void" ? "" : " -> " + swiftType(result);
    if (operation.family === "Mac" || key === "hkdf_derive" || key === "kdf_derive_key") {
      lines.push("  public static func " + operation.name + "(", "    " + declarations.join(",\n    "),
        "  ) throws(ReallyMeCryptoError)" + output + " {");
      if (key === "kdf_derive_key") {
        // Static and instance calls must admit precisely the same PBKDF2 profiles.
        const suites = new Map(pbkdf2Suites(document).map(({selector, method}) => [selector, method]));
        lines.push("    switch algorithm {");
        for (const id of values(document, "KdfAlgorithm").keys()) {
          const method = suites.get(id);
          lines.push("    case ." + swiftCase(id) + ":");
          if (method) lines.push("      return try ReallyMePbkdf2." + method + "(",
            "        " + args.slice(1).join(",\n        "), "      )");
          else lines.push("      throw ReallyMeCryptoError.unsupportedAlgorithm");
        }
        lines.push("    }");
      } else {
        const owner = operation.family === "Mac" ? "ReallyMeHmac" : "ReallyMeHkdf";
        lines.push("    try " + owner + "." + operation.name + "(", "      " + args.join(",\n      "), "    )");
      }
      lines.push("  }", "");
    }
    if (operation.family === "KeyAgreement") {
      const pair = key === "key_agreement_derive_key_pair";
      if (!pair && key !== "key_agreement_derive_shared_secret") throw new TypeError("unbound agreement method");
      const method = pair ? "deriveKeyPair" : "deriveSharedSecret";
      lines.push("  public static func " + operation.name + "(", declarations.map(arg => "    " + arg).join(",\n"),
        "  ) throws(ReallyMeCryptoError)" + output + " {", "    switch algorithm {");
      for (const id of values(document, "KeyAgreementAlgorithm").keys()) {
        const selector = swiftCase(id);
        const provider = "ReallyMe" + selector[0].toUpperCase() + selector.slice(1);
        lines.push("    case ." + selector + ":", "      " + (pair ? "let keyPair = " : "return ") +
          "try " + provider + "." + method + "(" + args.slice(1).join(", ") + ")");
        if (pair) lines.push("      return " + result + "(publicKey: keyPair.publicKey, secretKey: keyPair.secretKey)");
      }
      lines.push("    }", "  }", "");
    }
    if (operation.family === "Hpke" || key === "rsa_verify") {
      const provider = key === "rsa_verify" ? "Rsa" : "Hpke";
      const method = operation.name.replace(/Hpke$/u, "Base");
      lines.push("  public static func " + operation.name + "(",
        ...declarations.map(parameter => "    " + parameter + ","), "    rustCAbiLibrary: ReallyMeRustCAbiLibrary",
        "  ) throws(ReallyMeCryptoError)" + output + " {",
        "    try ReallyMeRustCAbi" + provider + "(library: rustCAbiLibrary)." + method + "(",
        "      " + fields[0][0] + ": " + args.join(",\n      "), "    )", "  }", "");
    }
    if (operation.family === "Kem") {
      lines.push(...staticKem(document, operation.name, declarations, output, args));
    }
    if (operation.family === "Signature" && key !== "rsa_verify") {
      if (["signature_generate_key_pair", "signature_sign", "signature_verify"].includes(key)) {
        lines.push(...staticSignature(document, key, names[0], declarations, output, args, false));
      }
      lines.push(...staticSignature(document, key, names[0], declarations, output, args, true));
      // Public-only derivation uses the same secret field, without exporting
      // a second copy of that secret in a key pair.
      if (key === "signature_derive_key_pair") {
        const method = "deriveBip340SchnorrPublicKey";
        const inputs = declarations.slice(1);
        if (inputs.length !== 1 || inputs[0] !== "secretKey: [UInt8]") throw new TypeError("unexpected BIP-340 seed");
        lines.push("  public static func " + method + "(", "    " + inputs[0] + ",",
          "    rustCAbiLibrary: ReallyMeRustCAbiLibrary", "  ) throws(ReallyMeCryptoError) -> [UInt8] {",
          "    try ReallyMeRustCAbiBip340Schnorr(library: rustCAbiLibrary)",
          "      .derivePublicKey(" + args[1] + ")",
          "  }", "", "  public func " + method + "(", "    " + inputs[0],
          "  ) throws(ReallyMeCryptoError) -> [UInt8] {",
          ...invoke("rust", method, args.slice(1)).map(line => "    " + line), "  }", "");
      }
    }
    for (const name of names) {
      lines.push("  public func " + name + "(", "    " + declarations.join(",\n    "),
        "  ) throws(ReallyMeCryptoError)" + output + " {",
        ...body(document, operation, name, args).flatMap(line => line.split("\n")).map(line => "    " + line),
        "  }", "");
    }
  }
  for (const [method, input] of responseTransports(document)) {
    const sig = "  public func " + method + "(_ " + input + ": [UInt8]) throws(ReallyMeCryptoError) -> [UInt8] {";
    lines.push(input === "request" ? "  /// Execute a binary CryptoOperationRequest." :
      "  /// Execute a permitted non-secret ProtoJSON request. Secret-bearing selectors fail before value decoding.",
      "  /// Returns a binary CryptoOperationResponse containing the generated result or error.",
      ...(sig.length > 100
        ? ["  public func " + method + "(", "    _ " + input + ": [UInt8]", "  ) throws(ReallyMeCryptoError) -> [UInt8] {"]
        : [sig]),
      "    let library = try requireRustCAbiLibrary()",
      "    return try ReallyMeRustCAbiOperationResponseProcessor(library: library)",
      "      ." + method + "(" + input + ")", "  }", "");
  }
  lines.pop();
  return [...lines, "}", ""].join("\n");
}

export function swiftSecp256k1(document, views) {
  if (!values(document, "SignatureAlgorithm").has("ECDSA_SECP256K1_SHA256") ||
      !values(document, "KeyAlgorithm").has("SECP256K1") ||
      views.affine.outputs.join(" ") !== "x y") throw new TypeError("missing secp256k1 operation");
  const lines = [...header, "",
    "/// SHA-256 ECDSA with compressed SEC1 keys and compact low-S signatures.",
    "public enum ReallyMeSecp256k1 {"];
  for (const field of ["SecretKey", "CompressedPublicKey", "Signature"]) {
    lines.push("  public static let " + field[0].toLowerCase() + field.slice(1) +
      "Length = CurveWidths.secp256k1" + field + "Length");
  }
  const methods = fixedSignatureMethods(views);
  methods.push({method: "decompressPublicKey", args: views.affine.inputs.map(swiftName), outputs: ["sec1"]});
  for (const {method, args, outputs} of methods) {
    const result = outputs.length === 2 ? " -> (" + outputs.map(name => swiftName(name) + ": [UInt8]").join(", ") + ")" :
      outputs.length ? " -> [UInt8]" : "";
    const parameters = args.map(name => name + ": [UInt8]").join(", ");
    const call = args.map(name => name + ": " + name).join(", ");
    lines.push("");
    if (method === "decompressPublicKey") lines.push("  /// Return the uncompressed SEC1 representation of a validated point.");
    const sig = "  public static func " + method + "(" + parameters + ") throws(ReallyMeCryptoError)" + result + " {";
    if (sig.length > 100) {
      if (args.length === 0) {
        lines.push("  public static func " + method + "() throws(ReallyMeCryptoError)", "   " + result, "  {");
      } else {
        const ret = result ? "  ) throws(ReallyMeCryptoError)" + result + " {" : "  ) throws(ReallyMeCryptoError) {";
        if (ret.length > 100) {
          lines.push("  public static func " + method + "(",
            args.map(name => "    " + name + ": [UInt8]").join(",\n"),
            "  ) throws(ReallyMeCryptoError)", "   " + result, "  {");
        } else {
          lines.push("  public static func " + method + "(",
            args.map(name => "    " + name + ": [UInt8]").join(",\n"), ret);
        }
      }
    } else {
      lines.push(sig);
    }
    if (method === "deriveKeyPair") {
      lines.push("    (publicKey: try derivePublicKey(secretKey: secretKey), secretKey: secretKey)");
    } else lines.push("    try Secp256k1Provider." + method + "(" + call + ")");
    lines.push("  }");
  }
  return [...lines, "}", ""].join("\n");
}

function swiftName(value) {
  return value.replace(/_([a-z])/gu, (_, letter) => letter.toUpperCase());
}

// Derive the public labels and the linked functions from the same contracts.
// The C ABI places the RSA key first even though the SDK takes the signature first.
export function swiftAsymmetricProviders(document, bindings) {
  const operations = new Map([...sdkOperations(document)].map(op => [op.key, op]));
  const lines = [...header];
  for (const family of ["Hpke", "Rsa"]) {
    const functions = bindings.filter(binding => binding.name.startsWith(family));
    const property = name => name[0].toLowerCase() + name.slice(1);
    const methods = functions.map(binding => property(binding.name.slice(family.length)));
    const rsa = family === "Rsa";
    const expected = rsa ? "verifyPkcs1v15 verifyPss" : "sealBase openBase";
    if (methods.join(" ") !== expected) throw new TypeError("unexpected Swift provider operations");
    lines.push("", rsa ? "/// Verification-only RSA for document interoperability." :
      "/// HPKE Base mode through the selected Rust library, including on iOS 16.",
      "public struct ReallyMeRustCAbi" + family + ": Sendable {");
    functions.forEach(({alias}, index) => lines.push("  private let " + methods[index] + "Function: " + alias));
    lines.push("", "  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {");
    functions.forEach(({name}, index) => lines.push("    " + methods[index] + "Function = try library.load" + name + "()"));
    lines.push("  }");
    for (const key of rsa ? ["rsa_verify"] : ["hpke_seal", "hpke_open"]) {
      const {name, params, result} = operations.get(key);
      const method = name.replace(/Hpke$/u, "Base");
      const output = result === "void" ? "" : " -> " + swiftType(result);
      lines.push("", "  public func " + method + "(",
        params.map(([field, type]) => "    " + field + ": " + swiftType(type)).join(",\n"),
        "  ) throws(ReallyMeCryptoError)" + output + " {");
      if (rsa) {
        functions.forEach(({fields}, index) => lines.push(...rsaVerification(fields, methods[index])));
        lines.push("    throw ReallyMeCryptoError.unsupportedAlgorithm");
      } else {
        lines.push("    try RustHpkeBuffer." + method + "(",
          ...params.map(([field]) => "      " + field + ": " + field + (field === "suite" ? ".parameters" : "") + ","),
          "      function: " + method + "Function", "    )");
      }
      lines.push("  }");
    }
    lines.push("}");
  }
  return [...lines, ""].join("\n");
}

function rsaVerification(fields, method) {
  const profile = method.slice("verify".length);
  const suite = profile[0].toLowerCase() + profile.slice(1) + "Suite";
  const pointers = fields.filter(([, kind]) => kind === "input").map(([name]) => name);
  const argumentsList = fields.map(([name, kind]) => {
    if (kind === "input") return swiftName(name) + "Buffer.baseAddress";
    if (kind === "length" && pointers.includes(name.slice(0, -4)) && name.endsWith("_len")) {
      return swiftName(name.slice(0, -4)) + "Buffer.count";
    }
    if (name === "public_key_encoding" && kind === "selector") return "publicKeyEncoding.rawValue";
    if (name === "salt_len" && kind === "length") return "suite.saltLength";
    if (kind === "selector" && name.endsWith("_suite")) return "suite." + swiftName(name);
    throw new TypeError("unknown RSA buffer parameter");
  });
  if (pointers.join() !== "public_key_der,message,signature") throw new TypeError("unexpected RSA input order");
  const lines = ["    if let suite = " + suite + "(for: algorithm) {"];
  pointers.forEach((field, i) => lines.push("  ".repeat(i + 3) + (i ? "" : "let status = ") +
    swiftName(field) + ".withUnsafeBufferPointer { " + swiftName(field) + "Buffer in"));
  lines.push("            " + method + "Function(", "              " + argumentsList.join(",\n              "), "            )");
  for (let i = pointers.length; i > 0; i--) lines.push("  ".repeat(i + 2) + "}");
  return [...lines, "      return try ReallyMeRustCAbiStatus.throwIfError(status)", "    }"];
}
