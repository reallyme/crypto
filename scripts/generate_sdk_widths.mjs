// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { values } from "./generate_algorithm_views.mjs";
import { kotlinMethod } from "./generate_value_adapters.mjs";
import { format, header } from "./generate_rust_views.mjs";

export function byteReader(modules, family) {
  const fields = modules.find(module => module.name === family.toLowerCase())?.constants;
  return name => {
    const entry = fields?.find(field => field.name === name);
    const size = Number(entry?.value);
    if (entry?.type !== "usize" || entry.unit !== "UNIT_BYTES" ||
        !Number.isSafeInteger(size) || size <= 0 || size > 0x7fff_ffff) {
      throw new TypeError("invalid contract byte width: " + name);
    }
    return size;
  };
}

export function renderWidths(family, widths, lane) {
  const entries = [...widths];
  const type = family + "Widths";
  const file = type[0].toLowerCase() + type.slice(1);
  if (lane === "typescript") {
    const lines = entries.map(([name, bytes]) => "export const " + name + " = " + bytes + ";");
    return [file + ".ts", [...header, "", ...lines, ""].join("\n")];
  }
  if (lane === "kotlin") {
    const lines = entries.map(([name, bytes]) => "    const val " + name + ": Int = " + bytes);
    return [type + ".kt", [...header, "", "package me.really.crypto", "",
      "internal object " + type + " {", ...lines, "}", ""].join("\n")];
  }
  if (lane !== "swift") throw new TypeError("invalid width projection");
  const lines = entries.map(([name, bytes]) => {
    const key = name.toLowerCase().replace(/_([a-z0-9])/gu, (_, part) => part.toUpperCase());
    return "  static let " + key + " = " + bytes;
  });
  return [type + ".swift", [...header, "", "enum " + type + " {", ...lines, "}", ""].join("\n")];
}

// Project only sizes consumed by the SDKs. In particular, never export the
// entire registry of implementation limits or silently substitute a missing unit.
export function primitiveWidths(metadata, lane) {
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const widths = new Map();
  function project(module, prefix, suffixes) {
    const read = byteReader(modules, module);
    for (const suffix of suffixes) {
      const name = prefix + "_" + suffix;
      widths.set(name.replace(/_LEN$/u, "_LENGTH"), read(name));
    }
  }
  project("aes256_gcm", "AES", ["128_GCM_KEY_LENGTH", "192_GCM_KEY_LENGTH", "256_GCM_KEY_LENGTH"]);
  const aes = byteReader(modules, "aes256_gcm");
  const siv = byteReader(modules, "aes256_gcm_siv");
  const chacha = byteReader(modules, "chacha20_poly1305");
  // The SDKs share validation for these three properties. Refuse to emit
  // that shared path if a provider starts requiring a different width.
  for (const field of ["KEY_LENGTH", "NONCE_LENGTH", "TAG_LENGTH"]) {
    const width = aes("AES_256_GCM_" + field);
    if (width !== siv("AES_256_GCM_SIV_" + field) || width !== chacha("CHACHA20_POLY1305_" + field)) {
      throw new TypeError("inconsistent AEAD byte width");
    }
    widths.set("AEAD_" + field, width);
  }
  widths.set("XCHACHA20_POLY1305_NONCE_LENGTH", chacha("XCHACHA20_POLY1305_NONCE_LENGTH"));
  if (lane === "typescript") widths.set("CHACHA20_POLY1305_KEY_LENGTH", chacha("CHACHA20_POLY1305_KEY_LENGTH"));
  if (lane === "kotlin") {
    const maximum = byteReader(modules, "adapter_limits")("MAX_JNI_BYTE_INPUT_LENGTH");
    if (maximum + widths.get("AEAD_TAG_LENGTH") > 0x7fff_ffff) throw new TypeError("JNI ciphertext overflow");
    widths.set("MAX_JNI_BYTE_INPUT_LENGTH", maximum);
  }
  project("hmac", "HMAC", ["MAX_KEY_LENGTH", "SHA256_TAG_LENGTH", "SHA384_TAG_LENGTH", "SHA512_TAG_LENGTH"]);
  project("concat_kdf", "JWA_CONCAT_KDF", ["SHA256_DIGEST_LENGTH", "MAX_INFO_LENGTH",
    "MIN_SHARED_SECRET_LENGTH", "MAX_SHARED_SECRET_LENGTH", "MIN_ALGORITHM_ID_LENGTH", "MIN_OUTPUT_LENGTH"]);
  project("hkdf", "HKDF", ["MIN_OUTPUT_LENGTH"]);
  const limits = metadata.file.find(file => file.name === "reallyme/crypto/sdk/v1/selectors.proto")
    ?.options?.["[reallyme.crypto.sdk.v1.kdf_limits]"];
  for (const name of ["hkdfMinInputKeyMaterialLength", "hkdfMaxInputLength", "hkdfMaxOutputLength",
    "jwaConcatKdfMaxOutputLength"]) {
    const value = limits?.[name];
    if (!Number.isSafeInteger(value) || value < 1 || value > 0x7fff_ffff) throw new TypeError("invalid KDF byte bound");
    widths.set(name.replace(/[A-Z]/gu, letter => "_" + letter).toUpperCase(), value);
  }
  // RFC 5869 uses a one-byte block counter. JWA encodes the output bit count
  // in four bytes and the JVM provider uses a signed Int for that value.
  if (limits.hkdfMinInputKeyMaterialLength > limits.hkdfMaxInputLength ||
      limits.hkdfMaxOutputLength < widths.get("HKDF_MIN_OUTPUT_LENGTH") ||
      limits.hkdfMaxOutputLength > 255 * widths.get("HMAC_SHA256_TAG_LENGTH") ||
      limits.jwaConcatKdfMaxOutputLength < widths.get("JWA_CONCAT_KDF_MIN_OUTPUT_LENGTH") ||
      limits.jwaConcatKdfMaxOutputLength * 8 > 0x7fff_ffff ||
      widths.get("JWA_CONCAT_KDF_SHA256_DIGEST_LENGTH") !== widths.get("HMAC_SHA256_TAG_LENGTH") ||
      widths.get("JWA_CONCAT_KDF_MIN_SHARED_SECRET_LENGTH") > widths.get("JWA_CONCAT_KDF_MAX_SHARED_SECRET_LENGTH") ||
      widths.get("JWA_CONCAT_KDF_MIN_ALGORITHM_ID_LENGTH") > widths.get("JWA_CONCAT_KDF_MAX_INFO_LENGTH") ||
      3 * widths.get("JWA_CONCAT_KDF_MAX_INFO_LENGTH") + 16 > 0x7fff_ffff) {
    throw new TypeError("inconsistent SDK KDF limits");
  }
  project("kmac", "KMAC256", ["MIN_KEY_LENGTH", "MAX_KEY_LENGTH", "MAX_CONTEXT_LENGTH",
    "MAX_CUSTOMIZATION_LENGTH", "MIN_OUTPUT_LENGTH", "MAX_OUTPUT_LENGTH"]);
  project("argon2id", "ARGON2ID", ["DERIVED_KEY_LENGTH", "SALT_MIN_LENGTH", "SALT_MAX_LENGTH", "SECRET_MAX_LENGTH"]);
  project("argon2id", "ARGON2ID", ["SECRET_MIN_LENGTH"]);
  for (const input of ["SECRET", "SALT"]) {
    const prefix = "ARGON2ID_" + input;
    if (widths.get(prefix + "_MIN_LENGTH") > widths.get(prefix + "_MAX_LENGTH")) {
      throw new TypeError("inconsistent Argon2id input limits");
    }
  }
  project("x_wing", "X_WING", ["SECRET_KEY_LEN", "SHARED_SECRET_LEN", "768_PUBLIC_KEY_LEN", "768_CIPHERTEXT_LEN"]);
  if (lane === "kotlin") project("x_wing", "X_WING", ["ENCAPS_SEED_LEN"]);
  project("secp256k1", "BIP340_SCHNORR", ["PUBLIC_KEY_LEN", "AUX_RAND_LEN", "MESSAGE_LEN", "SIGNATURE_LEN"]);
  widths.set("BIP340_SCHNORR_SECRET_KEY_LENGTH", byteReader(modules, "secp256k1")("SECP256K1_SECRET_KEY_LEN"));
  project("aes_kw", "AES", ["128_KW_KEK_LENGTH", "192_KW_KEK_LENGTH", "256_KW_KEK_LENGTH",
    "KW_BLOCK_LENGTH", "KW_INTEGRITY_CHECK_LENGTH", "KW_MIN_KEY_DATA_LENGTH", "KW_MAX_KEY_DATA_LENGTH",
    "KW_MIN_WRAPPED_KEY_LENGTH", "KW_MAX_WRAPPED_KEY_LENGTH"]);
  for (const bound of ["MIN", "MAX"]) {
    const data = widths.get("AES_KW_" + bound + "_KEY_DATA_LENGTH");
    const wrapped = widths.get("AES_KW_" + bound + "_WRAPPED_KEY_LENGTH");
    if (data % widths.get("AES_KW_BLOCK_LENGTH") !== 0 ||
        data + widths.get("AES_KW_INTEGRITY_CHECK_LENGTH") !== wrapped) {
      throw new TypeError("inconsistent key wrap bounds");
    }
  }
  return renderWidths("Primitive", widths, lane);
}

// JNI uses nonnegative status codes. The C ABI uses negative failures.
// Neither transport may silently treat a failure as a success.
export function nativeStatuses(metadata, moduleName, prefix, direction) {
  const fields = parseContractConstantsDescriptor(metadata).modules.find(module => module.name === moduleName)?.constants;
  const codes = new Set(), entries = new Map();
  for (const {name, value, type, unit} of fields ?? []) {
    const code = Number(value);
    const key = name.slice(prefix.length);
    if (type !== "i32" || unit !== "UNIT_IDENTIFIER" || !name.startsWith(prefix) ||
        !/^[A-Z]+(?:_[A-Z]+)*$/u.test(key) || entries.has(key) ||
        !Number.isInteger(code) || code < -2147483648 || code > 2147483647 ||
        code * direction < 0 || codes.has(code) || (code === 0) !== (key === "OK")) {
      throw new TypeError("invalid native status");
    }
    codes.add(code);
    entries.set(key, code);
  }
  if (!codes.has(0)) throw new TypeError("missing native success status");
  return entries;
}

export function kotlinStatus(metadata) {
  const entries = nativeStatuses(metadata, "kotlin_native_status", "KOTLIN_NATIVE_", 1);
  const transport = parseContractConstantsDescriptor(metadata).modules.find(item => item.name === "kotlin_transport");
  const version = transport?.constants.find(field => field.name === "KOTLIN_RESULT_ABI_VERSION");
  if (version?.type !== "i32" || version.unit !== "UNIT_IDENTIFIER" || Number(version.value) <= 0) {
    throw new TypeError("invalid Kotlin result ABI version");
  }
  return [...header, "", "package me.really.crypto", "",
    "internal const val KOTLIN_RESULT_ABI_VERSION: Int = " + version.value, "",
    "/** Compact JNI status codes keep backend details out of SDK failures. */",
    "public enum class ReallyMeNativeStatus(public val code: Int) {",
    ...Array.from(entries).sort((a, b) => a[1] - b[1]).map(([key, code]) => "    " + key + "(" + code + "),"), "}", "",
  ].join("\n");
}

// Numeric values and signedness come from the same registry as Swift.
// Require a description for each new native failure before exposing it.
export function rustStatus(metadata) {
  const entries = nativeStatuses(metadata, "ffi_status", "CRYPTO_", -1);
  const descriptions = new Map([
    ["AUTHENTICATION_FAILED", "AEAD tag verification (decryption authentication) failed"],
    ["BUFFER_TOO_SMALL", "The caller-provided output buffer was too small for the result"],
    ["INTERNAL_ERROR", "An unexpected internal failure, including a caught panic"],
    ["INVALID_ARGUMENT", "A pointer/length argument was invalid, null where required, or malformed"],
    ["INVALID_CIPHERTEXT", "The ciphertext was malformed or had an invalid length"],
    ["INVALID_KEY", "A supplied key had the wrong length or otherwise failed validation"],
    ["INVALID_SIGNATURE", "The signature was structurally invalid or did not verify"],
    ["OK", "Operation succeeded"],
  ]);
  const lines = [...header.slice(0, -1), "// source: reallyme/crypto/contract/v1/adapter_constants.proto",
    "/// Signed 32-bit C ABI status (`rm_crypto_status_t`). Success is zero and failures are negative.",
    "pub type CryptoStatus = i32;"];
  for (const [key, code] of entries) {
    if (!descriptions.has(key)) throw new TypeError("unreviewed native status");
    lines.push("/// " + descriptions.get(key) + " (`" + code + "`).",
      "pub use crypto_core::contract_constants::ffi_status::CRYPTO_" + key + ";");
    descriptions.delete(key);
  }
  if (descriptions.size) throw new TypeError("missing native status");
  return format(lines);
}

export function swiftStatus(metadata) {
  const lines = [...header, "", "/// Status values returned by the native crypto ABI.", "public enum ReallyMeRustCAbiStatus {"];
  for (const [name, code] of nativeStatuses(metadata, "ffi_status", "CRYPTO_", -1)) {
    const key = name.toLowerCase().replace(/_([a-z])/gu, (_, c) => c.toUpperCase());
    lines.push("  public static let " + key + ": Int32 = " + code);
  }
  return [...lines, "}", ""].join("\n");
}

export function pbkdf2Suites(document) {
  const macs = values(document, "MacAlgorithm");
  const pending = new Set(["SHA256", "SHA512"]);
  const suites = [];
  for (const selector of values(document, "KdfAlgorithm").keys()) {
    if (!selector.startsWith("PBKDF2_")) continue;
    const mac = selector.slice("PBKDF2_".length);
    const hash = mac.replace(/^HMAC_/u, "");
    if (!mac.startsWith("HMAC_") || !pending.delete(hash)) throw new TypeError("unreviewed PBKDF2 provider");
    if (!macs.has(mac)) throw new TypeError("missing PBKDF2 MAC selector");
    suites.push({ selector, hash, method: "deriveHmacSha" + hash.slice(3) });
  }
  if (pending.size) throw new TypeError("missing PBKDF2 provider selector");
  return suites;
}

function nativePbkdf2(document, projection, lane) {
  // The native projection represents output_length by the destination size.
  const names = [...projection.inputs, "outputLength"];
  const parameters = names.map(name => {
    if (lane === "swift") {
      const kind = name === "iterations" ? "UInt32" : name === "outputLength" ? "Int" : "[UInt8]";
      return "    " + name + ": " + kind;
    }
    const kind = name === "iterations" ? "UInt" : name === "outputLength" ? "Int" : "ByteArray";
    return name + ": " + kind;
  });
  const methods = [];
  for (const {selector, hash, method} of pbkdf2Suites(document)) {
    if (lane === "swift") {
      const mac = "hmacSha" + hash.slice(3);
      methods.push("", "  public static func " + method + "(",
        parameters.join(",\n"), "  ) throws(ReallyMeCryptoError) -> [UInt8] {", "    try derive(",
        ...names.map(name => "      " + name + ": " + name + ","),
        "      hashLength: PrimitiveWidths." + mac + "TagLength,",
        "      authenticate: { (key, message) throws(ReallyMeCryptoError) in",
        "        try ReallyMeHmac.authenticate(." + mac + ", key: key, message: message)",
        "      }", "    )", "  }");
      continue;
    }
    const call = "Pbkdf2Provider.derive(ReallyMeKdfAlgorithm." + selector + ", " + names.join(", ") + ")";
    methods.push("", ...kotlinMethod(method, parameters, "ByteArray", [call]));
  }
  return methods;
}

// A shared password/salt range is valid only while both schema ranges agree.
// The evaluation budget counts whole digest blocks, including a partial last block.
export function pbkdf2Limits(metadata, lane, document, projection) {
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const read = byteReader(modules, "pbkdf2");
  const hmac = byteReader(modules, "hmac");
  const entries = modules.find(module => module.name === "pbkdf2")?.constants;
  const limits = new Map();
  for (const bound of ["MIN", "MAX"]) {
    const prefix = "PBKDF2_" + bound;
    const password = read(prefix + "_PASSWORD_LENGTH");
    if (password !== read(prefix + "_SALT_LENGTH")) throw new TypeError("different PBKDF2 input bounds");
    limits.set(bound + "_INPUT_LENGTH", password);
    limits.set(bound + "_OUTPUT_LENGTH", read(prefix + "_OUTPUT_LENGTH"));
  }
  for (const hash of ["SHA256", "SHA512"]) {
    const size = read("PBKDF2_" + hash + "_OUTPUT_LENGTH");
    if (size !== hmac("HMAC_" + hash + "_TAG_LENGTH")) throw new TypeError("inconsistent PBKDF2 block size");
    if (lane !== "swift") limits.set(hash + "_OUTPUT_LENGTH", size);
  }
  const recommendations = ["RECOMMENDED_MIN_ITERATIONS_SHA256", "RECOMMENDED_MIN_ITERATIONS_SHA512"];
  for (const key of ["MODERN_MIN_ITERATIONS", "MAX_ITERATIONS", "MAX_HMAC_EVALUATIONS", ...recommendations]) {
    const entry = entries.find(field => field.name === "PBKDF2_" + key);
    const budget = key.endsWith("EVALUATIONS");
    const value = Number(entry?.value);
    if (entry?.type !== (budget ? "u64" : "u32") || entry.unit !== (budget ? "UNIT_EVALUATIONS" : "UNIT_ITERATIONS") ||
        !Number.isSafeInteger(value) || value <= 0 || (!budget && value > 0x7fff_ffff)) {
      throw new TypeError("invalid PBKDF2 work limit");
    }
    limits.set(key.replace(/^MODERN_/u, ""), value);
  }
  if (limits.get("MAX_ITERATIONS") > limits.get("MAX_HMAC_EVALUATIONS")) {
    throw new TypeError("unreachable PBKDF2 work factor");
  }
  for (const key of recommendations) {
    const value = limits.get(key);
    if (value < limits.get("MIN_ITERATIONS") || value > limits.get("MAX_ITERATIONS")) {
      throw new TypeError("PBKDF2 recommendation outside accepted iteration bounds");
    }
  }
  const lines = [...header, ""];
  if (lane === "kotlin") lines.push("package me.really.crypto", "", "public object ReallyMePbkdf2 {");
  else if (lane === "swift") lines.push("public enum ReallyMePbkdf2 {");
  else if (lane !== "typescript") throw new TypeError("unsupported PBKDF2 lane");
  for (const [key, value] of limits) {
    const recommended = recommendations.includes(key);
    const count = recommended || key.endsWith("ITERATIONS");
    if (recommended) {
      const indent = lane === "typescript" ? "" : lane === "swift" ? "  " : "    ";
      if (lane === "kotlin") lines.push("");
      lines.push(indent + "/** Suggested minimum for new password keys. Existing records use the admission floor. */");
    }
    const budget = key.endsWith("EVALUATIONS");
    if (lane === "typescript") {
      lines.push("export const PBKDF2_" + key + " = " + value + ";");
    } else if (lane === "swift") {
      const name = key.toLowerCase().replace(/_([a-z])/gu, (_, c) => c.toUpperCase());
      const type = count ? ": UInt32" : budget ? ": UInt64" : "";
      lines.push("  " + (budget ? "" : "public ") + "static let " + name + type + " = " + value);
    } else {
      const [type, suffix] = count ? ["UInt", "u"] : budget ? ["Long", "L"] : ["Int", ""];
      if (key === "MIN_ITERATIONS") lines.push("", "    /** Minimum work factor for public derivation. */");
      if (key === "MAX_ITERATIONS") lines.push("", "    /** Upper bound checked before provider dispatch. */");
      const visibility = budget || key.startsWith("SHA") ? "internal" : "public";
      lines.push("    " + visibility + " const val " + key + ": " + type + " = " + value + suffix);
    }
  }
  if (lane !== "typescript") lines.push(...nativePbkdf2(document, projection, lane));
  if (lane === "typescript") return ["pbkdf2Limits.ts", [...lines, ""].join("\n")];
  return ["Pbkdf2Limits." + (lane === "swift" ? "swift" : "kt"), [...lines, "}", ""].join("\n")];
}

// Project only the widths published in the C header. The C ABI predates the
// registry's naming convention. Its numeric definitions are checked against
// these exact entries, including the modern PBKDF2 floor.
export function abiWidths(metadata) {
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const outputs = new Map();
  const names = new Set();
  function emit(module, symbol, source) {
    const field = modules.find(item => item.name === module)?.constants.find(item => item.name === source);
    const iterations = source.endsWith("_ITERATIONS");
    const value = Number(field?.value);
    if (!field || names.has(symbol) || field.unit !== (iterations ? "UNIT_ITERATIONS" : "UNIT_BYTES") ||
        field.type !== (iterations ? "u32" : "usize") || !Number.isSafeInteger(value) || value <= 0) {
      throw new TypeError("invalid ABI limit " + symbol);
    }
    names.add(symbol);
    const entries = outputs.get(module) ?? [];
    entries.push({symbol, source, value});
    outputs.set(module, entries);
  }
  for (const bits of [128, 192, 256]) {
    for (const field of ["KEY", "NONCE", "TAG"]) {
      // All GCM key sizes use the registry's common nonce and tag widths.
      const origin = field === "KEY" ? bits : 256;
      emit("aes256_gcm", "AES" + bits + "_GCM_" + field + "_LEN", "AES_" + origin + "_GCM_" + field + "_LENGTH");
    }
    emit("aes_kw", "AES" + bits + "_KW_KEK_LEN", "AES_" + bits + "_KW_KEK_LENGTH");
  }
  for (const [module, prefix, fields] of [
    ["aes_kw", "AES_KW", ["BLOCK", "MIN_KEY_DATA", "MAX_KEY_DATA", "MIN_WRAPPED_KEY"]],
    ["aes256_gcm_siv", "AES_256_GCM_SIV", ["KEY", "NONCE", "TAG"]],
    ["chacha20_poly1305", "CHACHA20_POLY1305", ["KEY", "NONCE", "TAG"]],
    ["chacha20_poly1305", "XCHACHA20_POLY1305", ["NONCE"]],
    ["kmac", "KMAC256", ["MIN_KEY", "MAX_KEY", "MAX_CONTEXT", "MAX_CUSTOMIZATION", "MAX_OUTPUT"]],
    ["argon2id", "ARGON2ID", ["DERIVED_KEY"]],
  ]) {
    for (const field of fields) {
      const base = prefix + "_" + field;
      emit(module, base.replace(/^AES_256/u, "AES256") + "_LEN", base + "_LENGTH");
    }
  }
  emit("aes_kw", "AES_KW_INTEGRITY_LEN", "AES_KW_INTEGRITY_CHECK_LENGTH");
  for (const bound of ["MIN", "MAX"]) {
    for (const field of ["PASSWORD", "SALT", "OUTPUT"]) {
      emit("pbkdf2", "PBKDF2_" + field + "_" + bound + "_LEN", "PBKDF2_" + bound + "_" + field + "_LENGTH");
    }
    emit("pbkdf2", "PBKDF2_ITERATIONS_" + bound, "PBKDF2_" + (bound === "MIN" ? "MODERN_MIN" : bound) + "_ITERATIONS");
  }
  // Preserve the C header's field names while resolving each size from its
  // primitive. Compact ECDSA uses the fixed JOSE encoding, never DER.
  emit("ed25519", "ED25519_PUBLIC_KEY_LEN", "PUBLIC_KEY_LENGTH");
  emit("ed25519", "ED25519_SIGNATURE_LEN", "ED25519_SIGNATURE_LENGTH");
  emit("secp256k1", "SECP256K1_SIGNATURE_LEN", "SECP256K1_ECDSA_JOSE_SIGNATURE_LEN");
  emit("secp256k1", "SECP256K1_PUBLIC_KEY_UNCOMPRESSED_LEN", "SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LEN");
  emit("x25519", "X25519_SECRET_KEY_LEN", "X25519_PRIVATE_KEY_LEN");
  for (const digest of ["SHA256", "SHA512"]) {
    const tag = "HMAC_" + digest + "_TAG";
    emit("hmac", tag + "_LEN", tag + "_LENGTH");
  }
  for (const [module, prefix, fields] of [
    ["ed25519", "ED25519", ["SECRET_KEY"]],
    ["secp256k1", "SECP256K1", ["SECRET_KEY", "PUBLIC_KEY_COMPRESSED"]],
    ["x25519", "X25519", ["PUBLIC_KEY", "SHARED_SECRET"]],
    ["slh_dsa", "SLH_DSA_SHA2_128S", ["KEYGEN_SEED", "PUBLIC_KEY", "SECRET_KEY", "SIGNATURE"]],
  ]) {
    for (const field of fields) {
      const name = prefix + "_" + field + "_LEN";
      emit(module, name, name);
    }
  }
  return outputs;
}
