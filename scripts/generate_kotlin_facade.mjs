// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { bufferProjections } from "./generate_buffer_bindings.mjs";
import { kotlinMethod } from "./generate_value_adapters.mjs";
import { values } from "./generate_algorithm_views.mjs";
import { header } from "./generate_rust_views.mjs";
import { sdkOperations } from "./generate_sdk_operations.mjs";

function kotlinType(type) {
  return ({bytes: "ByteArray", uint32: "UInt", length: "Int", void: "Unit"})[type] ?? type;
}

const symmetric = "ReallyMeCryptoSymmetricFacade";

function provider(key, method) {
  // RSA needs a DER format, BIP340 signing needs auxiliary randomness,
  // and SLH-DSA reconstruction takes three separate seed components.
  if (key.startsWith("RSA_")) return null;
  if (key === "BIP340_SCHNORR_SECP256K1_SHA256") return method === "sign" ? null : "Bip340Schnorr";
  if (key.startsWith("SLH_DSA_")) return method === "deriveKeyPair" ? null : "SlhDsa";
  if (key.startsWith("ML_DSA_")) return "MlDsa";
  if (key.startsWith("ML_KEM_")) return "MlKem";
  if (key === "X_WING_768") return "XWing";
  if (key === "ED25519") return "Ed25519";
  if (key === "X25519") return "X25519";
  if (key === "ECDSA_SECP256K1_SHA256") return "Secp256k1";
  const nist = /^ECDSA_(P256|P384|P521)_SHA\d+$/u.exec(key);
  if (nist) return nist[1] + "Ecdsa";
  if (/^P(256|384|521)_ECDH$/u.test(key)) return key.split("_")[0] + "Ecdh";
  throw new TypeError("unreviewed Kotlin provider " + key);
}

function dispatch(document, family, method, args, result) {
  const type = family + "Algorithm";
  const groups = new Map();
  for (const key of values(document, type).keys()) {
    const owner = provider(key, method);
    const keys = groups.get(owner) ?? [];
    keys.push("ReallyMe" + type + "." + key);
    groups.set(owner, keys);
  }
  const lines = ["when (algorithm) {"];
  for (const [owner, keys] of groups) {
    const target = keys.length === 1 ? keys[0] + " -> " : keys.join(",\n    ") + ",\n    -> ";
    if (!owner) {
      lines.push("    " + target + "throw ReallyMeCryptoException.UnsupportedAlgorithm()");
      continue;
    }
    const inputs = ["MlDsa", "SlhDsa", "MlKem", "XWing"].includes(owner) ? args : args.slice(1);
    const call = "ReallyMe" + owner + ".";
    const operation = method.replace(/(?:Kem|KeyAgreement)KeyPair$/u, "KeyPair");
    const invocation = call + operation + "(" + inputs.join(", ") + ")";
    if (result.endsWith("KeyPair")) {
      lines.push("    " + target + "{", "        val (publicKey, secret) = " + invocation,
        "        " + result + "(publicKey = publicKey, secretKey = secret)", "    }");
    } else if (keys.length === 1 && 12 + target.length + invocation.length > 120) {
      lines.push("    " + target.trimEnd(), "        ReallyMe" + owner,
        "            ." + operation + "(" + inputs.join(", ") + ")");
    } else {
      lines.push("    " + target + invocation);
    }
  }
  return [...lines, "}"];
}

function methodLines(name, params, result, body) {
  const declared = params.map(([key, type]) => key + ": " + type);
  return [...(name === "processOperationResponse" ? [] : [""]), "    @JvmStatic", ...kotlinMethod(name, declared, result, body.flatMap(line => line.split("\n")))];

}

export function kotlinFacade(document) {
  const lines = [...header, "", "package me.really.crypto", "", "import me.really.crypto.v1.Argon2idKdfVersion", "",
    "/** Typed provider routes for the supported operation requests. */", "public object ReallyMeCrypto {"];
  for (const suffix of ["", "Json"]) {
    const name = "processOperationResponse" + suffix;
    const input = "request" + suffix;
    lines.push(...methodLines(name, [[input, "ByteArray"]], "ByteArray", [symmetric + "." + name + "(" + input + ")"]));
  }
  const rsa = ["", "/** RSA verification for signed documents and certificates. */", "public object ReallyMeRsa {"];
  const hpke = ["", "/** RFC 9180 Base mode using the configured Rust provider. */", "public object ReallyMeHpke {"];
  for (const {name, family, key, params: inputs, result: output} of sdkOperations(document)) {
    const params = inputs.map(([field, type]) => [field, kotlinType(type)]);
    const result = kotlinType(output);
    const args = params.map(([field]) => field);
    let body;
    if (key === "hash") body = ["ReallyMeDigest.hash(" + args.join(", ") + ")"];
    else if (key === "rsa_verify") {
      const invocation = name + "(" + args.join(", ") + ")";
      body = ["ReallyMeRsa." + invocation];
      rsa.push(...kotlinMethod(name, params.map(([field, type]) => field + ": " + type), result,
        ["RsaVerification." + invocation]));
    }
    else if (key === "jwa_concat_kdf_sha256_derive" || key === "kmac256_derive") {
      const id = key.replace(/_derive$/u, "").toUpperCase();
      const provider = key === "kmac256_derive" ? "ReallyMeKmac." + name : "ReallyMeJwaConcatKdf.deriveSha256";
      body = ["when (algorithm) {", "    ReallyMeKdfAlgorithm." + id + " ->",
        "        " + provider + "(" + args.slice(1).join(", ") + ")",
        "    else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()", "}"];
    }
    else if (key === "bip340_schnorr_sign") body = ["ReallyMeBip340Schnorr.sign(" + args.join(", ") + ")"];
    else if (family === "Hpke") {
      const method = name.replace(/Hpke$/u, "");
      const invocation = method + "(" + args.join(", ") + ")";
      body = ["ReallyMeHpke." + invocation];
      hpke.push(...kotlinMethod(method, params.map(([field, type]) => field + ": " + type), result,
        ["ReallyMeRustProtocols." + invocation]), "");
    }
    else if (["Signature", "KeyAgreement", "Kem"].includes(family)) body = dispatch(document, family, name, args, result);
    else body = [symmetric + "." + name + "(" + args.join(", ") + ")"];
    lines.push(...methodLines(name, params, result, body));
  }
  // Keep the JCE verification surface independently auditable from JNI.
  return new Map([
    ["CryptoFacade.kt", [...lines, "}", ...hpke.slice(0, -1), "}", ""].join("\n")],
    ["RsaApi.kt", [...header, "", "package me.really.crypto", ...rsa, "}", ""].join("\n")],
  ]);
}

// Bind the algorithm and all of its widths together before provider admission.
// The JNI boundary receives only sizes selected by these generated routes.
export function kotlinPostQuantum(document) {
  const views = bufferProjections(document);
  const pair = "Pair<ByteArray, ByteArray>";
  const lines = [...header, "", "package me.really.crypto"];
  const kem = values(document, "KemAlgorithm");
  if (!kem.has("X_WING_768")) throw new TypeError("missing X-Wing selector");
  for (const [owner, family, constants] of [
    ["MlKem", "kem", ["SECRET_KEY_LENGTH", "ENCAPSULATION_RANDOMNESS_LENGTH", "SHARED_SECRET_LENGTH"]],
    ["XWing", "kem", ["SECRET_KEY_LENGTH", "ENCAPSULATION_SEED_LENGTH", "SHARED_SECRET_LENGTH"]],
    ["MlDsa", "signature", ["SECRET_SEED_LENGTH"]],
    ["SlhDsa", "signature", []],
  ]) {
    const signing = family === "signature";
    const algorithm = signing ? "ReallyMeSignatureAlgorithm" : "ReallyMeKemAlgorithm";
    const operations = views[family];
    const wing = owner === "XWing";
    const slh = owner === "SlhDsa";
    const prefix = wing ? "PrimitiveWidths.X_WING_" : "LatticeWidths." + (signing ? "ML_DSA_" : "ML_KEM_");
    lines.push("", "public object ReallyMe" + owner + " {");
    for (const key of constants) {
      const rhs = prefix + key.replace("ENCAPSULATION", "ENCAPS");
      const declaration = "    public const val " + key + ": Int =";
      lines.push(...(declaration.length + rhs.length < 120 ? [declaration + " " + rhs] : [declaration, "        " + rhs]));
    }
    if (slh) {
      lines.push("    /** Sizes in bytes for this exact parameter set. */",
        "    public fun sizes(algorithm: ReallyMeSignatureAlgorithm): SlhDsaParameters = SlhDsaParameters.sizes(algorithm)");
    }
    const provider = signing ? "PostQuantumSignature" : "PostQuantumKem";
    lines.push("", "    private fun provider(algorithm: " + algorithm + "): " + provider + " {");
    if (wing) lines.push("        if (algorithm != ReallyMeKemAlgorithm.X_WING_768) throw ReallyMeCryptoException.UnsupportedAlgorithm()");
    else lines.push("        val config = " + (slh ? "sizes" : "suite") + "(algorithm)");
    const widths = wing ? ["PrimitiveWidths.X_WING_768_PUBLIC_KEY_LENGTH", "SECRET_KEY_LENGTH",
      "PrimitiveWidths.X_WING_768_CIPHERTEXT_LENGTH", "SHARED_SECRET_LENGTH"] :
      slh ? ["config.publicKey", "config.secretKey", "config.signature"] :
      signing ? ["config.publicKeyLength", "SECRET_SEED_LENGTH", "config.signatureLength"] :
      ["config.publicKeyLength", "SECRET_KEY_LENGTH", "config.ciphertextLength", "SHARED_SECRET_LENGTH"];
    lines.push("        return " + provider + "(", "            algorithm,",
      ...widths.map(value => "            " + value + ","), "        )", "    }");
    function bind(name, shape, result, expanded) {
      const args = expanded ?? shape.inputs.map(field => field === "secret_key" && owner === "MlDsa" ? "secretSeed" :
        field.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
      const params = ["algorithm: " + algorithm, ...args.map(name => name + ": ByteArray")];
      const call = slh && name === "deriveKeyPair" ? "deriveSlhDsaKeyPair(algorithm, " + args.join(", ") + ")" :
        "provider(algorithm)." + name + "(" + args.join(", ") + ")";
      lines.push("", ...kotlinMethod(name, params, result, [call]));
    }
    bind("generateKeyPair", operations.generate_keypair, pair);
    bind("deriveKeyPair", operations.generate_keypair_from_seed, pair, slh ? ["skSeed", "skPrf", "pkSeed"] : undefined);
    if (!slh) bind("derivePublicKey", operations.generate_keypair_from_seed, "ByteArray");
    if (signing) {
      bind("sign", operations.sign, "ByteArray");
      bind("verify", operations.verify, "Unit");
    } else {
      bind("encapsulate", operations.encapsulate, "ReallyMeKemEncapsulation");
      bind("decapsulate", operations.decapsulate, "ByteArray");
    }
    lines.push("}");
  }
  return [...lines, ""].join("\n");
}

// Fixed suites share the signature operation shapes. BIP-340 selects the
// dedicated sign request because its auxiliary randomness has no default.
export function kotlinFixedSignatures(document) {
  const {signature, bipInputs} = bufferProjections(document);
  const lines = [...header, "", "package me.really.crypto"];
  const algorithms = values(document, "SignatureAlgorithm");
  for (const [selector, prefix, description] of [
    ["ED25519", "ED25519", "Plain Ed25519 over the full message with a seed as the secret key."],
    ["ECDSA_SECP256K1_SHA256", "SECP256K1", "SHA-256 over the full message, compressed SEC1 keys and compact low-S signatures."],
    ["BIP340_SCHNORR_SECP256K1_SHA256", "BIP340_SCHNORR", "BIP-340 with x-only keys, a 32-byte message and explicit auxiliary randomness."],
  ]) {
    if (!algorithms.has(selector)) throw new TypeError("missing fixed signature selector " + selector);
    const owner = provider(selector, "verify");
    const bip = prefix === "BIP340_SCHNORR";
    const key = prefix === "SECP256K1" ? "COMPRESSED_PUBLIC_KEY_LENGTH" : "PUBLIC_KEY_LENGTH";
    const widths = ["SECRET_KEY_LENGTH", key, ...(bip ? ["MESSAGE_LENGTH", "AUX_RAND_LENGTH"] : []), "SIGNATURE_LENGTH"];
    const source = bip ? "PrimitiveWidths" : "CurveWidths";
    lines.push("", "/** " + description + " */", "public object ReallyMe" + owner + " {",
      ...widths.map(width => "    public const val " + width + ": Int = " + source + "." + prefix + "_" + width));
    const pair = "Pair<ByteArray, ByteArray>";
    for (const [method, inputs, result] of [
      ["generateKeyPair", signature.generate_keypair.inputs, pair],
      ["deriveKeyPair", signature.generate_keypair_from_seed.inputs, pair],
      ["derivePublicKey", signature.generate_keypair_from_seed.inputs, "ByteArray"],
      ["sign", bip ? bipInputs : signature.sign.inputs, "ByteArray"],
      ["verify", signature.verify.inputs, "Unit"],
    ]) {
      const args = inputs.map(name => bip && name === "message" ? "message32" :
        name.replace(/_([a-z])/gu, (_, letter) => letter.toUpperCase()));
      const call = method === "deriveKeyPair" ?
        "deriveOwnedKeyPair(secretKey, SECRET_KEY_LENGTH, ::derivePublicKey)" :
        owner + "Provider." + method + "(" + args.join(", ") + ")";
      lines.push("", ...kotlinMethod(method, args.map(name => name + ": ByteArray"), result, [call]));
    }
    lines.push("}");
  }
  return [...lines, ""].join("\n");
}
