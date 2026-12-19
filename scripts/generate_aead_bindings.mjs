// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { swiftCase } from "./generate_native_adapters.mjs";
import { kotlinMethod } from "./generate_value_adapters.mjs";
import { label, nativeName, values } from "./generate_algorithm_views.mjs";
import { format, header } from "./generate_rust_views.mjs";

// Kotlin uses platform AES-GCM. Keep the remaining ABI spellings stable and
// derive both sides of each JNI call from the same checked operation shape.
const providers = new Map([
  ["AES_256_GCM_SIV", ["Aes256GcmSiv", "aes256GcmSiv", "AES_GCM_SIV"]],
  ["CHACHA20_POLY1305", ["ChaCha20Poly1305", "chacha20Poly1305", "CHACHA20_POLY1305"]],
  ["XCHACHA20_POLY1305", ["XChaCha20Poly1305", "xchacha20Poly1305", "XCHACHA20_POLY1305"]],
]);

function jniProjection(key, method, action, shape, id, symbol, common) {
  const [api, prefix, width] = providers.get(key);
  const name = prefix + nativeName(method.toUpperCase()) + "Native";
  const kt = shape.inputs.map(input => input.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
  const rust = shape.inputs.map(input => input === "ciphertext_with_tag" ? "ciphertext" : input);
  const params = kt.map(input => "        " + input + ": ByteArray,");
  const validation = [...kt];
  validation.splice(2, 0, width + "_NONCE_LENGTH");
  return {
    kotlin: [
      ...kotlinMethod(method + api, kt.map(input => input + ": ByteArray"), "ByteArray"),
      "        RustAead.validate" + nativeName(method.toUpperCase()) + "Input(" + validation.join(", ") + ")",
      "        return RustAead.invokeNative { " + name + "(" + kt.join(", ") + ") }",
      "    }", "",
      "    @JvmStatic",
      "    private external fun " + name + "(",
      ...params,
      "    ): ByteArray?", "",
    ],
    rust: [
      "/// Kotlin " + api + " " + method + " entry point.",
      "#[no_mangle]",
      'pub extern "system" fn Java_me_really_crypto_ReallyMeRustAead_' + name + "<'local>(",
      "env: EnvUnowned<'local>, class: JClass<'local>,",
      ...rust.map(field => field + ": JByteArray<'local>,"),
      ") -> jbyteArray {",
      method + "_native(env, class, rm_crypto_" + id + "_" + action + ",",
      common + "_KEY_LEN, " + symbol + "_NONCE_LEN, " + common + "_TAG_LEN,",
      rust.join(", ") + ")",
      "}",
    ],
  };
}

export function kotlinAead(document, views) {
  const lines = [...header, "", "package me.really.crypto", "",
    "/** Rust-only AEAD providers. Load the native library before use. */",
    "public object ReallyMeRustAead {"];
  const aliases = new Map([["KEY_LENGTH", "AEAD_KEY_LENGTH"], ["TAG_LENGTH", "AEAD_TAG_LENGTH"],
    ["MAX_INPUT_LENGTH", "MAX_JNI_BYTE_INPUT_LENGTH"]]);
  for (const [, , width] of providers.values()) {
    aliases.set(width + "_NONCE_LENGTH", width.startsWith("XCHACHA") ? width + "_NONCE_LENGTH" : "AEAD_NONCE_LENGTH");
  }
  for (const [key, value] of aliases) lines.push("    public const val " + key + ": Int = PrimitiveWidths." + value);
  lines.push("");
  for (const binding of jniBindings(document, views)) lines.push(...binding.kotlin);
  return [...lines.slice(0, -1), "}", ""].join("\n");
}

function* suites(document) {
  const algorithms = values(document, "AeadAlgorithm");
  for (const key of algorithms.keys()) {
    const id = key.toLowerCase().replace(/^aes_/u, "aes");
    const module = /^aes(128|192|256)_gcm$/u.test(id) ? "aes256_gcm"
      : id === "aes256_gcm_siv" ? id : /^x?chacha20_poly1305$/u.test(id) ? "chacha20_poly1305" : undefined;
    if (!module) throw new TypeError("unreviewed native AEAD");

    const symbol = id.toUpperCase();
    const common = symbol.replace(/^XCHACHA/u, "CHACHA");
    yield {key, module, id, symbol, common};
  }
  if (algorithms.size !== 6) throw new TypeError("incomplete AEAD family");
}

const directions = [["encrypt", "seal"], ["decrypt", "open"]];

function* jniBindings(document, views) {
  for (const {key, id, symbol, common} of suites(document)) {
    if (!providers.has(key)) continue;
    for (const [action, method] of directions) {
      yield jniProjection(key, method, action, views[method], id, symbol, common);
    }
  }
}

export function aeadBindings(document, views, swift, files, lane, emitter) {
  const groups = new Map();
  for (const {key, module, id, symbol, common} of suites(document)) {
    const lines = groups.get(module) ?? [...header];
    const emit = emitter(key, lines, swift, id);
    const suite = "crate::aead_buffers::Suite { algorithm: crypto_core::AeadAlgorithm::" + nativeName(key) +
      ", key_len: " + common + "_KEY_LEN, nonce_len: " + symbol + "_NONCE_LEN, tag_len: " + common + "_TAG_LEN }";
    // Preserve the Swift package’s existing linked-provider surface.
    const linked = swiftAeadProfile(key).linked;
    for (const [action, method] of directions) {
      const name = field => field === "ciphertext_with_tag" ? "ciphertext" : field;
      const inputs = views[method].inputs.map(name);
      const outputs = views[method].outputs.map(name);
      emit(action, {inputs, outputs, lengthOut: outputs[0] + "_len_out", swiftLength: "Int", groupOutput: true},
        "aead_buffers::process", [suite, "crate::aead_buffers::Direction::" + nativeName(method.toUpperCase())], linked);
    }
    groups.set(module, lines);
  }
  if (lane === "ffi") {
    const native = [...header];
    for (const binding of jniBindings(document, views)) native.push(...binding.rust);
    files.set("kotlin_aead.rs", format(native));
    for (const [module, lines] of groups) files.set(module + ".rs", format(lines));
  }
}

// AES-GCM has a platform provider in both native SDKs. Derive the selector,
// key width and complete argument order together so that equal-typed byte
// slots cannot change independently of their operation contract.
export function platformGcm(document, views, lane) {
  const swift = lane === "swift";
  const profiles = [...suites(document)].filter(({module}) => module === "aes256_gcm");
  const names = profiles.map(({key}) => {
    const bits = key.split("_")[1];
    return {key, bits, stem: "aes" + bits, method: bits === "256" ? "" : "Aes" + bits + "Gcm"};
  });
  const lines = [...header, ""];
  if (!swift) lines.push("package me.really.crypto", "");
  const doc = "AES-GCM with a separate nonce and an appended authentication tag. The default key size is 256 bits.";
  if (swift) {
    lines.push("/// " + doc, "public enum ReallyMeAesGcm {");
    for (const {stem} of names) lines.push("  public static let " + stem + "KeyLength = PrimitiveWidths." + stem + "GcmKeyLength");
    lines.push("  public static let keyLength = aes256KeyLength", "  public static let nonceLength = PrimitiveWidths.aeadNonceLength",
      "  public static let tagLength = PrimitiveWidths.aeadTagLength", "",
      "  static func keyLength(for algorithm: ReallyMeAeadAlgorithm) throws(ReallyMeCryptoError) -> Int {",
      "    switch algorithm {", ...names.map(({stem}) => "    case ." + stem + "Gcm: return " + stem + "KeyLength"),
      "    default: throw .unsupportedAlgorithm", "    }", "  }", "");
  } else {
    lines.push("/** " + doc + " */", "public object ReallyMeAesGcm {");
    for (const {key, bits} of names) lines.push("    public const val AES_" + bits + "_KEY_LENGTH: Int = PrimitiveWidths." + key + "_KEY_LENGTH");
    lines.push("    public const val KEY_LENGTH: Int = AES_256_KEY_LENGTH", "    public const val NONCE_LENGTH: Int = PrimitiveWidths.AEAD_NONCE_LENGTH",
      "    public const val TAG_LENGTH: Int = PrimitiveWidths.AEAD_TAG_LENGTH", "",
      "    internal fun keyLength(algorithm: ReallyMeAeadAlgorithm): Int =", "        when (algorithm) {",
      ...names.map(({key, bits}) => "            ReallyMeAeadAlgorithm." + key + " -> AES_" + bits + "_KEY_LENGTH"),
      "            else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()", "        }", "");
  }
  for (const [, action] of directions) {
    const fields = views[action].inputs.map(field => field.replace(/_([a-z])/gu, (_, letter) => letter.toUpperCase()));
    for (const {key, stem, method} of names) {
      if (swift) {
        lines.push("  public static func " + action + method + "(",
          fields.map(field => "    " + field + ": [UInt8]").join(",\n"),
          "  ) throws(ReallyMeCryptoError) -> [UInt8] {",
          "    try " + action + "(", "      algorithm: ." + stem + "Gcm,",
          fields.map(field => "      " + field + ": " + field).join(",\n"), "    )", "  }", "");
      } else {
        lines.push(...kotlinMethod(action + method, fields.map(field => field + ": ByteArray"), "ByteArray",
          ["AesGcmProvider." + action + "(ReallyMeAeadAlgorithm." + key + ", " + fields.join(", ") + ")"]), "");
      }
    }
  }
  lines.pop();
  return [...lines, "}", ""].join("\n");
}

// AES-192 is callable directly through the ABI, but normal SDK dispatch uses
// CryptoKit even when a library is supplied. Linkage and routing are distinct.
export function swiftAeadProfile(key) {
  const name = nativeName(key);
  const selector = swiftCase(key);
  switch (key) {
    case "AES_128_GCM":
    case "AES_192_GCM":
    case "AES_256_GCM":
      return {name, selector, owner: "local", linked: key === "AES_192_GCM", api: "ReallyMeAesGcm",
        suffix: key === "AES_256_GCM" ? "" : name, keyWidth: selector + "KeyLength", nonceWidth: "aeadNonceLength"};
    case "CHACHA20_POLY1305":
      return {name, selector, owner: "local", linked: false, api: "ReallyMeChaCha20Poly1305", suffix: "",
        keyWidth: "aeadKeyLength", nonceWidth: "aeadNonceLength"};
    case "AES_256_GCM_SIV":
    case "XCHACHA20_POLY1305":
      return {name, selector, owner: "rust", linked: true, suffix: name, keyWidth: "aeadKeyLength",
        nonceWidth: key === "XCHACHA20_POLY1305" ? selector + "NonceLength" : "aeadNonceLength"};
    default:
      throw new TypeError("unreviewed Swift AEAD provider " + key);
  }
}

export function swiftAead(document, views) {
  const profiles = [...suites(document)].map(({key}) => swiftAeadProfile(key));
  const properties = [], loaders = [], methods = [], dispatch = [];
  const local = profiles.find(profile => profile.selector === "chacha20Poly1305");
  if (!local || local.linked || local.owner !== "local") throw new TypeError("missing CryptoKit ChaChaPoly provider");
  const chacha = ["/// CryptoKit ChaCha20-Poly1305 with a detached nonce and appended authentication tag.",
    "public enum " + local.api + " {",
    "  public static let keyLength = PrimitiveWidths." + local.keyWidth,
    "  public static let nonceLength = PrimitiveWidths." + local.nonceWidth,
    "  public static let tagLength = PrimitiveWidths.aeadTagLength"];
  for (const [action, method] of directions) {
    const inputs = views[method].inputs.map(field => field.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
    const params = inputs.map(field => field + ": [UInt8]");
    const args = inputs.map(field => field + ": " + field);
    const signature = fields => [...fields.map((field, i) => "    " + field + (i + 1 < fields.length ? "," : "")),
      "  ) throws(ReallyMeCryptoError) -> [UInt8] {"];
    chacha.push("", "  public static func " + method + "(", ...signature(params),
      "    guard key.count == keyLength, nonce.count == nonceLength else { throw ReallyMeCryptoError.invalidInput }",
      "    return try " + method + "Validated(" + args.join(", ") + ")", "  }");
    for (const {name, selector, linked, keyWidth, nonceWidth} of profiles) {
      if (!linked) continue;
      const fn = selector + nativeName(method.toUpperCase()) + "Function";
      properties.push("  private let " + fn + ": RustCAbiAeadFunction");
      loaders.push("    " + fn + " = try library.load" + name + nativeName(action.toUpperCase()) + "()");
      methods.push("", "  public func " + method + name + "(", ...signature(params),
        "    try RustAeadBuffer." + method + "(");
      for (const field of inputs) {
        methods.push("      " + field + ": " + field + ",");
        if (field === "key") methods.push("      expectedKeyLength: PrimitiveWidths." + keyWidth + ",");
        if (field === "nonce") methods.push("      expectedNonceLength: PrimitiveWidths." + nonceWidth + ",");
      }
      methods.push("      function: " + fn, "    )", "  }");
    }
    for (const library of [false, true]) {
      const fields = ["_ algorithm: ReallyMeAeadAlgorithm", ...params];
      if (library) fields.push("rustCAbiLibrary: ReallyMeRustCAbiLibrary");
      dispatch.push("  public static func " + method + "(", ...signature(fields), "    switch algorithm {");
      for (const {selector, owner, api, suffix} of profiles) {
        dispatch.push("    case ." + selector + ":");
        if (owner === "rust" && !library) {
          dispatch.push("      throw ReallyMeCryptoError.unsupportedAlgorithm");
          continue;
        }
        const target = owner === "rust" ? "ReallyMeRustCAbiAead(library: rustCAbiLibrary)" : api;
        dispatch.push("      return try " + target + "." + method + suffix + "(",
          "        " + args.join(", "), "      )");
      }
      dispatch.push("    }", "  }", "");
    }
  }
  return [...header, "", ...chacha, "}", "", "/// Direct bindings for the linked Rust AEAD suites.",
    "public struct ReallyMeRustCAbiAead: Sendable {", ...properties, "",
    "  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {", ...loaders,
    "  }", ...methods, "}", "", "extension ReallyMeCrypto {", ...dispatch.slice(0, -1), "}", ""].join("\n");
}

// Derive selector admission and dispatch together. An unknown selector must
// fail before attempting to load a provider, including on the direct API.
export function typescriptAead(document, views) {
  const widths = new Set(["AEAD_TAG_LENGTH"]);
  const lines = [...header, "",
    'import type { ReallyMeAeadAlgorithm } from "./algorithms.js";',
    'import type { SymmetricOperations } from "./operations.js";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import { MAX_CRYPTO_PROTO_MESSAGE_BYTES } from "./wireLimits.js";',
    'import { ensureByteArrayAtMost, ensureBytes, readIndependentProviderBytes } from "../validateBytes.js";',
    'import { requireReallyMeWasmProvider, requireTrustedReallyMeWasmProvider } from "../wasmProvider.js";',
    'import type { ReallyMeWasmProvider } from "../wasmProvider.js";',
    "",
    "type Resolve = () => ReallyMeWasmProvider;", "",
    "type Suite = Readonly<{",
    "  keyLength: number;", "  nonceLength: number;",
    ...directions.map(([, method]) => "  " + method + ": (" +
      views[method].inputs.map(name => name + ": Uint8Array").join(", ") + ") => unknown;"),
    "}>;", "",
    "function suite(algorithm: ReallyMeAeadAlgorithm, resolve: Resolve): Suite {", "  switch (algorithm) {"];
  for (const {key, id} of suites(document)) {
    const prefix = id.replace(/_([a-z])/gu, (_, letter) => letter.toUpperCase());
    const keyWidth = key.replace(/_SIV$/u, "").replace(/^XCHACHA/u, "CHACHA") + "_KEY_LENGTH";
    const nonce = key.startsWith("XCHACHA") ? key + "_NONCE_LENGTH" : "AEAD_NONCE_LENGTH";
    widths.add(keyWidth);
    widths.add(nonce);
    lines.push('    case "' + label(key) + '": {',
      "      const provider = requireTrustedReallyMeWasmProvider(resolve());",
      "      return {", "        keyLength: " + keyWidth + ", nonceLength: " + nonce + ",",
      "        seal: provider." + prefix + "Seal, open: provider." + prefix + "Open,", "      };", "    }");
  }
  lines.push('    default: throw new ReallyMeCryptoError("unsupported-algorithm");', "  }", "}", "");
  lines.splice(header.length + 1, 0, 'import { ' + [...widths].join(", ") + ' } from "./primitiveWidths.js";');
  const bound = [], direct = [];
  for (const [, method] of directions) {
    const fields = views[method].inputs.map(input => input.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
    const open = method === "open";
    const body = fields.at(-1);
    const args = ["algorithm", ...fields].join(", ");
    const declarations = ["  algorithm: ReallyMeAeadAlgorithm,", ...fields.map(field => "  " + field + ": Uint8Array,")];
    lines.push("function " + method + "(", "  resolve: Resolve,", ...declarations, "): Uint8Array {",
      "  const selected = suite(algorithm, resolve);",
      "  ensureBytes(key, selected.keyLength);", "  ensureBytes(nonce, selected.nonceLength);",
      "  ensureByteArrayAtMost(aad, MAX_CRYPTO_PROTO_MESSAGE_BYTES);",
      "  ensureByteArrayAtMost(" + body + ", MAX_CRYPTO_PROTO_MESSAGE_BYTES" + (open ? " + AEAD_TAG_LENGTH" : "") + ");");
    if (open) lines.push("  if (" + body + ".length < AEAD_TAG_LENGTH) {",
      '    throw new ReallyMeCryptoError("invalid-input");', "  }");
    lines.push("  return readIndependentProviderBytes(",
      "    selected." + method + "(" + fields.join(", ") + "),",
      "    " + body + ".length " + (open ? "-" : "+") + " AEAD_TAG_LENGTH,",
      "    [" + fields.join(", ") + "],", "  );", "}", "");
    bound.push("    " + method + "(" + args + ") { return " + method + "(resolve, " + args + "); },");
    direct.push("  " + method + "WithProvider(", "    provider: ReallyMeWasmProvider,",
      ...declarations.map(line => "  " + line), "  ): Uint8Array {",
      "    return " + method + "(() => provider, " + args + ");", "  },");
  }
  return [...lines, 'export function bindAead(resolve: Resolve): Pick<SymmetricOperations, "seal" | "open"> {',
    "  return {", ...bound, "  };", "}", "", "export const ReallyMeAead = Object.freeze({",
    "  ...bindAead(requireReallyMeWasmProvider),", ...direct, "});", ""].join("\n");
}
