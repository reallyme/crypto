// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { label, nativeName, values } from "./generate_algorithm_views.mjs";
import { format, header, origin, verifyMessage } from "./generate_rust_views.mjs";
import { responseTransports } from "./generate_sdk_operations.mjs";

const bytes = "Uint8Array";
const number = "number";

function wasmName(key) {
  return nativeName(key).replace(/^X?ChaCha20/u, word => word.toLowerCase())
    .replace(/^./u, c => c.toLowerCase()).replaceAll("_", "");
}

// Only the package's existing operation families are projected. A new field
// must acquire an explicit ABI position before the package can be generated.
export function wasmDeclarations(document) {
  return render(document);
}

function render(document, record) {
  const messages = new Map(document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.messageType ?? []).map(message => [message.name, message]));
  function fields(name) {
    const type = messages.get(name);
    if (!type?.field?.length) throw new TypeError("missing WASM contract " + name);
    return [...type.field].sort((a, b) => a.number - b.number);
  }
  const named = (field, name) => field?.typeName === ".reallyme.crypto.v1." + name;
  function branch(type, key) {
    const field = fields(type).find(item => item.name === key);
    if (field?.oneofIndex !== 0 || field.type !== "TYPE_MESSAGE" || field.proto3Optional) {
      throw new TypeError("missing WASM branch " + key);
    }
    return field;
  }
  const lines = [...header, "", "export type ReallyMeWasmInitOutput = Readonly<{", "  memory: unknown;", "}>;", "",
    "export declare function initSync(module: {", "  module: Uint8Array;", "}): ReallyMeWasmInitOutput;"];
  const symbols = new Set();
  function declare(name, parameters, result) {
    if (symbols.has(name)) throw new TypeError("duplicate WASM export");
    symbols.add(name);
    record?.(name, parameters, result);
    const args = parameters.map(([key, type]) => key + ": " + type);
    lines.push("", "export declare function " + name + "(" +
      (args.length < 2 ? args.join() : "\n  " + args.join(",\n  ") + ",\n") + "): " + result + ";");
  }
  for (const [method, input] of responseTransports(document)) declare(method, [[input, bytes]], bytes);

  function parameter(field) {
    if (field.label !== "LABEL_OPTIONAL" || field.oneofIndex !== undefined || field.proto3Optional) {
      throw new TypeError("unsupported WASM parameter presence");
    }
    const scalar = field.name === "output_length" ? field.type === "TYPE_UINT32"
      : field.name === "kdf_version" ? named(field, "Argon2idKdfVersion")
      : field.name === "public_key_encoding" ? named(field, "RsaPublicKeyDerEncoding") : undefined;
    if (scalar === false || (scalar === undefined && field.type !== "TYPE_BYTES")) {
      throw new TypeError("invalid WASM input type");
    }
    return [field.jsonName, scalar ? number : bytes];
  }
  function operation(key, order, output, project = args => args) {
    const input = branch("CryptoOperationRequest", key);
    const result = branch("CryptoOperationResult", key);
    if (result.number !== input.number) throw new TypeError("mismatched WASM operation");
    const [selector, ...data] = fields(input.typeName.split(".").at(-1));
    const [identity, ...payload] = fields(result.typeName.split(".").at(-1));
    if (![selector, identity].every(f => f.name === "algorithm" && named(f, "CryptoAlgorithmIdentifier")) ||
        data.length !== order.length || new Set(order).size !== data.length ||
        payload.map(f => f.name).join(" ") !== output) throw new TypeError("incompatible WASM operation " + key);
    const params = order.map(name => {
      const field = data.find(f => f.name === name);
      if (!field) throw new TypeError("missing WASM argument " + key);
      return parameter(field);
    });
    const verification = named(result, "CryptoVerificationResult");
    if (verification ? !named(payload[0], "CryptoVerificationStatus") || !named(payload[1], "CryptoError") :
        payload.some(field => parameter(field)[1] !== bytes)) throw new TypeError("invalid WASM result");
    const returns = verification ? "void" : payload.length === 1 ? bytes : "unknown";
    return (name, prefix = [], dynamic = false) => declare(name, [...prefix, ...project(params)], dynamic ? "unknown" : returns);
  }

  const open = operation("aead_open", ["key", "nonce", "aad", "ciphertext_with_tag"], "plaintext");
  const seal = operation("aead_seal", ["key", "nonce", "aad", "plaintext"], "ciphertext_with_tag");
  for (const key of values(document, "AeadAlgorithm").keys()) {
    open(wasmName(key) + "Open");
    seal(wasmName(key) + "Seal");
  }
  const wrap = operation("key_wrap", ["wrapping_key", "key_to_wrap"], "wrapped_key");
  const unwrap = operation("key_unwrap", ["wrapping_key", "wrapped_key"], "key");
  for (const key of values(document, "KeyWrapAlgorithm").keys()) {
    unwrap(wasmName(key) + "UnwrapKey");
    wrap(wasmName(key) + "WrapKey");
  }
  operation("argon2id_derive", ["kdf_version", "secret", "salt"], "derived_key")("argon2idDeriveKey");
  operation("kmac256_derive", ["key", "context", "customization", "output_length"], "derived_key")("kmac256Derive");
  const suite = [["suite", number]];
  operation("hpke_open", ["recipient_secret_key", "encapsulated_key", "info", "aad", "ciphertext"], "plaintext")("hpkeOpenBase", suite);
  operation("hpke_seal", ["recipient_public_key", "info", "aad", "plaintext"], "encapsulated_key ciphertext")("hpkeSealBase", suite);

  const pair = "public_key secret_key";
  const generateKem = operation("kem_generate_key_pair", [], pair);
  const deriveKem = operation("kem_derive_key_pair", ["secret_key"], pair);
  const encapsulate = operation("kem_encapsulate", ["public_key"], "ciphertext shared_secret");
  const decapsulate = operation("kem_decapsulate", ["ciphertext", "secret_key"], "shared_secret");
  for (const key of values(document, "KemAlgorithm").keys()) {
    const name = wasmName(key);
    generateKem(name + "GenerateKeypair");
    deriveKem(name + "DeriveKeypair");
    encapsulate(name + "Encapsulate");
    decapsulate(name + "Decapsulate");
  }
  const generate = operation("signature_generate_key_pair", [], pair);
  const derive = operation("signature_derive_key_pair", ["secret_key"], pair);
  const sign = operation("signature_sign", ["secret_key", "message"], "signature");
  const verify = operation("signature_verify", ["public_key", "message", "signature"], "status error");
  const signatures = values(document, "SignatureAlgorithm");
  for (const key of signatures.keys()) {
    if (!key.startsWith("ML_DSA_")) continue;
    const name = wasmName(key);
    generate(name + "GenerateKeypair");
    derive(name + "DeriveKeypair");
    sign(name + "Sign");
    verify(name + "Verify");
  }

  // FIPS 205 derives the private input from three independently sized seeds.
  // The suite-selected JS bridge exposes opaque results until validated.
  const deriveSlh = operation("signature_derive_key_pair", ["secret_key"], pair,
    ([[, type]]) => ["skSeed", "skPrf", "pkSeed"].map(part => [part, type]));
  if (!signatures.has("SLH_DSA_SHA2_128S")) throw new TypeError("missing SLH-DSA suite");
  generate("slhDsaGenerateKeypair", suite);
  deriveSlh("slhDsaDeriveKeypair", suite);
  sign("slhDsaSign", suite, true);
  verify("slhDsaVerify", suite, true);

  const rsa = ["public_key_der", "public_key_encoding", "message", "signature"];
  const params = fields("CryptoRsaPssParams");
  if (!named(params[0], "RsaHashAlgorithm") || !named(params[1], "RsaHashAlgorithm") ||
      params[2]?.type !== "TYPE_UINT32" || !params[2].proto3Optional ||
      params.map(f => f.name).join(" ") !== "message_hash mgf1_hash salt_length") throw new TypeError("invalid PSS parameters");
  const pss = params.map(field => [field.jsonName + (field.proto3Optional ? "" : "Suite"), number]);
  for (const [name, hashes] of [["rsaVerifyPkcs1v15", [["hashSuite", number]]], ["rsaVerifyPss", pss]]) {
    operation("rsa_verify", rsa, "status error", args => [...args.slice(0, 2), ...hashes, ...args.slice(2)])(name);
  }
  return lines.join("\n") + "\n";
}

// Bind only reviewed suites. A new registered algorithm must have a native
// implementation and matching widths before it can enter this bridge.
function latticeExports(document, signatures, family) {
  const wing = family === "X_WING";
  const kem = wing || family === "ML_KEM";
  const suiteType = kem ? "KemAlgorithm" : "SignatureAlgorithm";
  const schema = document.file.find(file => file.name === origin);
  if (kem) verifyMessage(schema, "CryptoKemConformanceEncapsulateRequest", ["public_key", "encapsulation_randomness"]);
  const lines = [...header];
  const suites = [...values(document, suiteType).keys()].filter(key => key.startsWith(family + "_"));
  if (!suites.length) throw new TypeError("missing WASM lattice suite");
  // Every shared helper relies on equal widths across the parameter sets.
  // Bind to schema constants and have rustc prove the equalities.
  const shared = kem ? ["SECRET_KEY", "SHARED_SECRET", "ENCAPS_RANDOMNESS"] : ["SECRET_SEED"];
  if (wing) {
    lines.push("use crypto_core::contract_constants::x_wing::{X_WING_SECRET_KEY_LEN, X_WING_SHARED_SECRET_LEN};",
      '#[cfg(feature = "test-vectors")]', "use crypto_core::contract_constants::x_wing::X_WING_ENCAPS_SEED_LEN;");
  }
  for (const field of wing ? [] : shared) {
    const common = family + "_" + field.replace("SECRET_SEED", "SECRET_KEY") + "_LEN";
    const member = key => "crypto_core::contract_constants::" + key.toLowerCase() + "::" + key + "_" + field + "_LEN";
    const gate = field === "ENCAPS_RANDOMNESS" ? ['#[cfg(feature = "test-vectors")]'] : [];
    lines.push(...gate, "const " + common + ": usize = " + member(suites[0]) + ";");
    for (const key of suites.slice(1)) {
      lines.push(...gate, "const _: [(); " + common + "] = [(); " + member(key) + "];");
    }
  }
  for (const key of suites) {
    if (!/^(?:X_WING_768|ML_KEM_(?:512|768|1024)|ML_DSA_(?:44|65|87))$/u.test(key)) {
      throw new TypeError("unreviewed WASM lattice suite");
    }
    const id = key.toLowerCase();
    const backend = wing ? "crypto_x_wing" : kem ? "crypto_" + id : "crypto_runtime::" + id;
    const pk = key + "_PUBLIC_KEY_LEN";
    const out = key + (kem ? "_CIPHERTEXT_LEN" : "_SIGNATURE_LEN");
    lines.push("use crypto_core::contract_constants::" + (wing ? "x_wing" : id) + "::{" + pk + ", " + out + "};");
    function emit(suffix, params, type, body, vector = false) {
      const symbol = wasmName(key) + suffix;
      const sig = signatures.get(symbol);
      const names = params.map(name => name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
      const result = type === "()" ? "void" : type === "JsValue" ? "unknown" : bytes;
      if (!vector && (!sig || sig.result !== result || sig.args.length !== names.length ||
          sig.args.some(([name, kind], i) => name !== names[i] || kind !== bytes))) {
        throw new TypeError("incompatible WASM signature " + symbol);
      }
      const action = suffix.replace(/([a-z])([A-Z])/gu, "$1_$2").toLowerCase();
      if (vector) lines.push('#[cfg(feature = "test-vectors")]');
      lines.push("#[wasm_bindgen(js_name = " + symbol + ")]",
        "/// " + label(key) + " " + action.replaceAll("_", " ") + (vector ? " for conformance tests." : "."),
        "pub fn " + id + "_" + action + "(" + params.map(name => name + ": &Uint8Array").join(", ") +
        ") -> Result<" + type + ", JsValue> {", ...body, "}");
    }
    const pair = backend + "::generate_" + id + "_keypair";
    const publishKey = "keypair_to_js(public, secret, " + pk + (kem ? ", " + family + "_SECRET_KEY_LEN" : "") + ")";
    emit("GenerateKeypair", [], "JsValue", [
      "let (public, secret) = " + pair + "().map_err(map_crypto_error)?;",
      publishKey,
    ]);
    emit("DeriveKeypair", ["secret_key"], "JsValue", [
      "let seed = copy_secret(secret_key)?;",
      ...(wing ? ["let (public, secret) = " + pair + "_derand(&seed).map_err(map_crypto_error)?;"] : [
        "let seed = seed.as_slice().try_into().map_err(|_| invalid_input())?;",
        "let (public, secret) = " + pair + "_from_seed(seed).map_err(map_crypto_error)?;",
      ]),
      publishKey,
    ]);
    const publicKey = "let public_key = copy_exact(public_key, " + pk + ")?;";
    const secretKey = "let secret_key = copy_secret(secret_key)?;";
    if (kem) {
      const enc = backend + "::" + id + "_encapsulate";
      for (const vector of [false, true]) {
        const args = vector ? ["public_key", "randomness"] : ["public_key"];
        const body = [publicKey];
        if (vector) {
          const width = wing ? "X_WING_ENCAPS_SEED_LEN" : "ML_KEM_ENCAPS_RANDOMNESS_LEN";
          body.push("let randomness = Zeroizing::new(copy_exact(randomness, " + width + ")?);");
        }
        const call = vector ? "_derand(&public_key, &randomness)" : "(&public_key)";
        body.push("let (ciphertext, secret) = " + enc + call + ".map_err(map_crypto_error)?;",
          "encapsulation_to_js(ciphertext, secret, " + out + ", " + family + "_SHARED_SECRET_LEN)");
        emit(vector ? "EncapsulateDerand" : "Encapsulate", args, "JsValue", body, vector);
      }
      emit("Decapsulate", ["ciphertext", "secret_key"], bytes, [
        "let ciphertext = copy_exact(ciphertext, " + out + ")?;", secretKey,
        "let secret = " + backend + "::" + id + "_decapsulate(&ciphertext, &secret_key).map_err(map_crypto_error)?;",
        "decapsulation_to_js(secret, " + family + "_SHARED_SECRET_LEN)",
      ]);
    } else {
      const message = "let message = Zeroizing::new(copy_bounded(message, MAX_WASM_INPUT_LENGTH)?);";
      emit("Sign", ["secret_key", "message"], bytes, [secretKey, message,
        "let signature = " + backend + "::sign_" + id + "(&secret_key, &message).map_err(map_crypto_error)?;",
        "signature_to_js(signature, " + out + ")",
      ]);
      emit("Verify", ["public_key", "message", "signature"], "()", [publicKey,
        "let signature = copy_exact(signature, " + out + ")?;", message,
        backend + "::verify_" + id + "(&public_key, &message, &signature).map_err(map_crypto_error)",
      ]);
    }
  }
  return format(lines);
}

// Keep the selector as a JsValue until parse_suite rejects coercion,
// fractional numbers and unregistered protobuf values.
function slhExports(signatures) {
  const lines = [...header];
  for (const [suffix, helper, output] of [
    ["GenerateKeypair", "generate", "JsValue"], ["DeriveKeypair", "derive_keypair", "JsValue"],
    ["Sign", "sign_message", "Uint8Array"], ["Verify", "verify_signature", "()"],
  ]) {
    const symbol = "slhDsa" + suffix;
    const sig = signatures.get(symbol);
    if (sig?.args[0]?.[0] !== "suite" || sig.args[0][1] !== number || sig.result !== "unknown" ||
        sig.args.slice(1).some(([, type]) => type !== bytes)) throw new TypeError("invalid SLH-DSA contract");
    const args = sig.args.slice(1).map(([key]) => key.replace(/[A-Z]/gu, c => "_" + c.toLowerCase()));
    const params = ["suite: &JsValue", ...args.map(key => key + ": &Uint8Array")];
    const name = suffix.replace(/([a-z])([A-Z])/gu, "$1_$2").toLowerCase();
    lines.push("#[wasm_bindgen(js_name = " + symbol + ")]",
      "/// SLH-DSA " + name.replaceAll("_", " ") + " with a registered protobuf suite.",
      "pub fn slh_dsa_" + name + "(" + params.join(", ") + ") -> Result<" + output + ", JsValue> {",
      helper + "(" + ["parse_suite(suite)?", ...args].join(", ") + ")", "}");
  }
  return format(lines);
}

// Numeric parameters must reach validation before JavaScript converts them
// to integers. Keep the public argument order shared with the TS declarations.
function numericExports(document, signatures) {
  const schema = document.file.find(file => file.name === origin);
  const fields = schema.messageType.find(type => type.name === "CryptoHpkeBaseSealConformanceRequest")?.field;
  const order = "suite recipient_public_key encapsulation_randomness info aad plaintext";
  if (fields?.map(field => field.name).join(" ") !== order ||
      fields.some((field, i) => field.number !== i + 1 || field.label !== "LABEL_OPTIONAL" ||
        field.proto3Optional || field.oneofIndex !== undefined || (i === 0
          ? field.type !== "TYPE_MESSAGE" || field.typeName !== ".reallyme.crypto.v1.HpkeSuiteIdentifier"
          : field.type !== "TYPE_BYTES"))) throw new TypeError("invalid HPKE conformance request");
  const seal = signatures.get("hpkeSealBase");
  const vector = {args: fields.map((field, i) => [field.jsonName, i ? bytes : number]), result: seal.result};
  const groups = new Map();
  for (const [module, symbol, helper, description, implementation] of [
    ["argon2id", "argon2idDeriveKey", "derive_key", "Derive a key with a versioned Argon2id profile."],
    ["kmac", "kmac256Derive", "derive", "Derive key material with KMAC256.", "derive_kmac"],
    ["hpke", "hpkeSealBase", "seal_base", "Seal one HPKE Base-mode message."],
    ["hpke", "hpkeSealBaseDerand", "seal_base_derand", "Seal deterministically for conformance tests."],
    ["hpke", "hpkeOpenBase", "open_base", "Open one HPKE Base-mode message."],
    ["rsa", "rsaVerifyPkcs1v15", "verify_pkcs1v15", "Verify an RSASSA-PKCS1-v1_5 signature."],
    ["rsa", "rsaVerifyPss", "verify_pss", "Verify an RSASSA-PSS signature."],
  ]) {
    const testOnly = symbol === "hpkeSealBaseDerand";
    const {args, result} = testOnly ? vector : signatures.get(symbol);
    const lines = groups.get(module) ?? [...header];
    const params = [];
    const values = [];
    for (const [key, kind] of args) {
      const name = key.replace(/[A-Z]/gu, c => "_" + c.toLowerCase());
      if (kind === bytes) {
        params.push(name + ": &Uint8Array");
        values.push(name);
      } else if (kind === number) {
        params.push(name + ": &JsValue");
        const integer = "crate::validate_number::exact_u32(" + name + ").ok_or_else(crate::map_error::invalid_input)?";
        values.push(key === "outputLength" ? "usize::try_from(" + integer + ").map_err(|_| crate::map_error::invalid_input())?" : integer);
      } else throw new TypeError("invalid WASM scalar");
    }
    const output = new Map([[bytes, bytes], ["void", "()"], ["unknown", "JsValue"]]).get(result);
    if (!output) throw new TypeError("invalid WASM result");
    const prefix = module === "kmac" ? "kmac_256" : module;
    if (testOnly) lines.push('#[cfg(feature = "test-vectors")]');
    lines.push("#[wasm_bindgen(js_name = " + symbol + ")]", "/// " + description,
      "pub fn " + prefix + "_" + helper + "(" + params.join(", ") + ") -> Result<" + output + ", JsValue> {",
      (implementation ?? helper) + "(" + values.join(", ") + ")", "}");
    groups.set(module, lines);
  }
  return Array.from(groups, ([module, lines]) => [module + ".rs", format(lines)]);
}

function responseExports(signatures) {
  const lines = [...header];
  for (const json of [false, true]) {
    const symbol = json ? "processOperationResponseJson" : "processOperationResponse";
    const signature = signatures.get(symbol);
    if (signature?.result !== bytes || signature.args.length !== 1 || signature.args[0][1] !== bytes) {
      throw new TypeError("invalid WASM response transport");
    }
    const method = json ? "process_operation_response_json" : "process_operation_response";
    const limit = json ? "MAX_CRYPTO_PROTO_JSON_BYTES" : "MAX_CRYPTO_PROTO_MESSAGE_BYTES";
    const arg = signature.args[0][0].replace(/[A-Z]/gu, c => "_" + c.toLowerCase());
    lines.push("#[wasm_bindgen(js_name = " + symbol + ")]",
      "/// Execute one " + (json ? "ProtoJSON" : "binary protobuf") + " request and return a binary `CryptoOperationResponse`.",
      "#[must_use]", "pub fn " + method + "(" + arg + ": &Uint8Array) -> Uint8Array {",
      "let " + arg + " = bounded_request(" + arg + ", " + limit + ");",
      "let output: Zeroizing<Vec<u8>> = " + method + "_request(" + arg + ".as_slice());",
      "Uint8Array::from(output.as_slice())", "}");
  }
  return format(lines);
}

// Only package-owned functions can populate the trusted provider. The
// generated list excludes initialization and all test-vector entry points.
export function bundledWasmBindings(document, metadata) {
  const key = "[reallyme.crypto.sdk.v1.registration]";
  const registrations = metadata.file.find(file => file.name === "reallyme/crypto/sdk/v1/providers.proto")
    .enumType.find(type => type.name === "SdkProvider").value;
  const hosts = registrations.filter(entry => entry.options?.[key]?.wasmOpenProbe !== undefined);
  const host = hosts[0]?.options[key];
  const algorithm = host?.wasmOpenProbe?.match(/^AEAD_ALGORITHM_(.+)$/u)?.[1];
  if (hosts.length !== 1 || hosts[0].name !== "SDK_PROVIDER_RUST_WASM" ||
      !host.typescript || !values(document, "AeadAlgorithm").has(algorithm)) {
    throw new TypeError("invalid WASM probe registration");
  }
  const probe = wasmName(algorithm) + "Open";
  const names = [];
  let arity;
  render(document, (name, parameters) => {
    names.push("  " + name + ",");
    if (name === probe && parameters.every(([, type]) => type === bytes)) arity = parameters.length;
  });
  if (!arity) throw new TypeError("missing WASM probe signature");
  return [...header, "", 'import type { ReallyMeWasmProvider } from "./wasmProviderBindings.js";',
    "import {", ...names, '} from "../wasm/reallyme_crypto_wasm.js";', "",
    "export const bundledWasmFunctions = Object.freeze({", ...names,
    "}) satisfies ReallyMeWasmProvider;", "",
    "export const wasmProbe = " + JSON.stringify(probe) + ";",
    "export const probeInputs = () => [" + Array(arity).fill("new Uint8Array(0)").join(", ") + "];", ""].join("\n");
}

// Emit the actual wasm-bindgen functions from the same parameter order as
// TypeScript. The private Rust helpers own validation and secret lifetimes.
export function wasmExports(document) {
  const signatures = new Map();
  render(document, (name, args, result) => signatures.set(name, {args, result}));
  function binding(key, suffix, description, body) {
    const symbol = wasmName(key) + suffix;
    const signature = signatures.get(symbol);
    if (!signature || signature.result !== bytes || signature.args.some(([, type]) => type !== bytes)) {
      throw new TypeError("unsupported buffer export");
    }
    const rustNames = {ciphertextWithTag: "ciphertext", wrappingKey: "kek", keyToWrap: "key_data", wrappedKey: "wrapped_key"};
    const args = signature.args.map(([name]) => rustNames[name] ?? name);
    const rust = key.toLowerCase() + "_" + suffix.replace(/([a-z])([A-Z])/gu, "$1_$2").toLowerCase();
    return ["#[wasm_bindgen(js_name = " + symbol + ")]", "/// " + description,
      "pub fn " + rust + "(" + args.map(name => name + ": &Uint8Array").join(", ") + ") -> Result<Uint8Array, JsValue> {",
      body(args.join(", ")), "}"];
  }
  const aead = [...header];
  for (const key of values(document, "AeadAlgorithm").keys()) {
    const length = key === "XCHACHA20_POLY1305" ? "CHACHA20_POLY1305_KEY_LENGTH" : key + "_KEY_LENGTH";
    aead.push(...binding(key, "Seal", "Seal plaintext with " + label(key) + " and return `ciphertext || tag`.",
      args => "seal_" + key.toLowerCase() + "(" + args + ")"));
    aead.push(...binding(key, "Open", "Authenticate and open " + label(key) + " `ciphertext || tag`.",
      args => "open_aead(AeadAlgorithm::" + nativeName(key) + ", " + length + ", " + key + "_NONCE_LENGTH, " + args + ")"));
  }
  const wrap = [...header];
  for (const key of values(document, "KeyWrapAlgorithm").keys()) {
    for (const action of ["Wrap", "Unwrap"]) {
      wrap.push(...binding(key, action + "Key", action + " key material with " + label(key) + ".",
        args => action.toLowerCase() + "(KeyWrapAlgorithm::" + nativeName(key) + ", " + args + ", " + key + "_KEK_LENGTH)"));
    }
  }
  return new Map([["operation_response.rs", responseExports(signatures)], ...numericExports(document, signatures), ["slh_dsa.rs", slhExports(signatures)], ["status.rs", wasmStatus(sdkDescriptor())], ["aead.rs", format(aead)], ["key_wrap.rs", format(wrap)],
    ["x_wing.rs", latticeExports(document, signatures, "X_WING")],
    ["ml_kem.rs", latticeExports(document, signatures, "ML_KEM")],
    ["ml_dsa.rs", latticeExports(document, signatures, "ML_DSA")]]);
}

// Keep untrusted return values unknown until each operation validates them.
// Named wrappers forward only the contract arguments, even for JavaScript callers.
function wasmErrors(metadata) {
  const options = metadata.file.find(file => file.name.endsWith("/adapter_constants.proto")).options;
  const modules = options["[reallyme.crypto.contract.v1.constant_registry]"].modules;
  const status = modules.find(module => module.nativeModule === "wasm_status").constants;
  const seen = new Set();
  const errors = status.map(field => {
    const code = Number(field.unsignedValue);
    if (!/^WASM_ERROR_[A-Z]+(?:_[A-Z]+)*$/u.test(field.nativeName) ||
        field.unit !== "UNIT_IDENTIFIER" || field.nativeType !== "NATIVE_TYPE_U32" ||
        !Number.isInteger(code) || code < 1 || code > 0xffff_ffff || seen.has(code)) {
      throw new TypeError("invalid WASM status");
    }
    seen.add(code);
    const key = field.nativeName.slice("WASM_ERROR_".length).toLowerCase().replaceAll("_", "-");
    return {code, key, symbol: field.nativeName};
  });
  const labels = new Set(errors.map(error => error.key));
  if (labels.size !== errors.length || !labels.has("provider-failure")) throw new TypeError("invalid WASM status");
  return errors;
}

function wasmStatus(metadata) {
  const entries = wasmErrors(metadata);
  return format([...header, "#[derive(Clone, Copy, Debug, Eq, PartialEq)]", "#[repr(u32)]",
    "enum WasmErrorCode {", ...entries.map(({symbol}) =>
      nativeName(symbol.slice("WASM_ERROR_".length)) + " = crypto_core::contract_constants::wasm_status::" + symbol + ","),
    "}", "impl WasmErrorCode {", "const fn value(self) -> u32 { self as u32 }", "}"]);
}

export function wasmProviderBindings(document, metadata) {
  const errors = wasmErrors(metadata);
  const bindings = [];
  const methods = [];
  render(document, (name, parameters) => {
    const args = parameters.map(([key]) => key).join(", ");
    bindings.push("  const " + name + " = resolve(" + JSON.stringify(name) + ");");
    methods.push("    " + name + ": (" + args + ") => " + name + "(" + args + "),");
  });
  return [...header, "", "export type ReallyMeCryptoErrorCode =",
    ...errors.map(({key}, i) => "  | " + JSON.stringify(key) + (i === errors.length - 1 ? ";" : "")), "",
    "// JavaScript callers can supply arbitrary values despite the declaration.",
    "// Validate before Error can stringify an object or retain sensitive bytes.",
    "function safeErrorCode(value: unknown): ReallyMeCryptoErrorCode {",
    "  switch (value) {",
    ...errors.map(({key}) => "    case " + JSON.stringify(key) + ":"),
    "      return value;",
    "    default:", '      return "invalid-input";', "  }", "}", "",
    "export class ReallyMeCryptoError extends Error {",
    "  readonly code: ReallyMeCryptoErrorCode;", "",
    "  constructor(code: ReallyMeCryptoErrorCode) {",
    "    const category = safeErrorCode(code);",
    "    super(category);",
    '    this.name = "ReallyMeCryptoError";',
    "    this.code = category;",
    '    Object.defineProperty(this, "code", { configurable: false, writable: false });',
    "  }", "}", "",
    "export const wasmErrorCode = (error: unknown): ReallyMeCryptoErrorCode => {",
    "  switch (error) {",
    ...errors.flatMap(({code, key}) => ["    case " + code + ":", "      return " + JSON.stringify(key) + ";"]),
    "    default:", '      return "provider-failure";', "  }", "};", "",
    'type Operations = Omit<typeof import("./wasmModuleTypes.js"), "initSync">;',
    "export type ReallyMeWasmProvider = {",
    "  readonly [K in keyof Operations]: (...args: Parameters<Operations[K]>) => unknown;", "};", "",
    "export type WasmArgument = Parameters<Operations[keyof Operations]>[number];",
    "export type WasmCallable = (...args: ReadonlyArray<WasmArgument>) => unknown;", "",
    "export const bindWasmProvider = (",
    "  resolve: (name: keyof Operations) => WasmCallable,",
    "): ReallyMeWasmProvider => {", ...bindings, "  return {", ...methods, "  };", "};", ""].join("\n");
}
