// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { swiftBufferBindings } from "./generate_transport_bindings.mjs";
import { format, header, origin, verifyMessage } from "./generate_rust_views.mjs";

function keyOwner(bits) {
  const name = "Aes" + bits + "KwKek";
  const size = "AES_" + bits + "_KW_KEK_LENGTH";
  return [
    "/// RFC 3394 key-encryption key for AES-" + bits + ".",
    "#[derive(Zeroize, ZeroizeOnDrop)]",
    "pub struct " + name + " { bytes: [u8; " + size + "] }",
    "impl " + name + " {",
    "/// Reject a key whose width differs from the selected algorithm.",
    "pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> {",
    "let bytes = input.try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;",
    "Ok(Self { bytes }) }",
    "/// Borrow the key without allocating another owner.",
    "pub fn as_bytes(&self) -> &[u8; " + size + "] { &self.bytes } }",
  ];
}

function outputOwner(name, wrapped) {
  const description = wrapped ? "wrapped ciphertext" : "plaintext key material";
  return [
    "/// RFC 3394 " + description + ".",
    ...(wrapped ? ["#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]"] : []),
    "pub struct " + name + " { bytes: Zeroizing<Vec<u8>> }",
    "impl " + name + " {",
    "/// Borrow the " + description + ".",
    "pub fn as_bytes(&self) -> &[u8] { &self.bytes }",
    "/// Length in bytes.",
    "pub fn len(&self) -> usize { self.bytes.len() }",
    "/// Whether the buffer is empty.",
    "pub fn is_empty(&self) -> bool { self.bytes.is_empty() }",
    ...(wrapped ? [
      "/// Copy ciphertext to caller storage. Wipe it when required by storage policy.",
      "pub fn into_vec(self) -> Vec<u8> { self.as_bytes().to_vec() }",
    ] : [
      "/// Transfer ownership without copying plaintext or losing drop-time wiping.",
      "pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> { self.bytes }",
    ]),
    "}",
  ];
}

function keyWidths(document) {
  const schema = document.file.find(file => file.name === origin && file.package === "reallyme.crypto.v1");
  if (!schema) throw new TypeError("missing key wrap schema");
  verifyMessage(schema, "CryptoKeyWrapRequest", ["wrapping_key", "key_to_wrap"]);
  verifyMessage(schema, "CryptoKeyUnwrapRequest", ["wrapping_key", "wrapped_key"]);
  verifyMessage(schema, "CryptoKeyWrapResult", ["wrapped_key"]);
  verifyMessage(schema, "CryptoKeyUnwrapResult", ["key"]);
  const algorithms = schema.enumType.find(type => type.name === "KeyWrapAlgorithm");
  const widths = new Set();
  for (const entry of algorithms?.value ?? []) {
    if (entry.number === 0 && entry.name === "KEY_WRAP_ALGORITHM_UNSPECIFIED") continue;
    const width = /^KEY_WRAP_ALGORITHM_AES_(128|192|256)_KW$/u.exec(entry.name)?.[1];
    if (!width || widths.has(width)) throw new TypeError("unsupported key wrap algorithm");
    widths.add(width);
  }
  if (widths.size !== 3) throw new TypeError("missing key wrap algorithm");
  return widths;
}

export function keyWrapViews(document) {
  const widths = keyWidths(document);
  const types = [...header, ...Array.from(widths).flatMap(keyOwner),
    ...outputOwner("AesKwKeyData", false), ...outputOwner("AesKwWrappedKey", true)];
  return new Map([["key_wrap.rs", format(types)], ["operations.rs", keyWrapApi(widths, false)]]);
}

export function keyWrapFacade(document) {
  return new Map([["key_wrap_facade.rs", keyWrapApi(keyWidths(document), true)]]);
}

function keyWrapApi(widths, facade) {
  const api = facade ? [...header] : [...header, '#[cfg(any(feature = "native", feature = "wasm"))]', "use crypto_core::CryptoError;"];
  for (const operation of ["wrap_key", "unwrap_key"]) {
    const output = operation === "wrap_key" ? "AesKwWrappedKey" : "AesKwKeyData";
    for (const width of widths) {
      const names = [operation + "_aes" + width];
      if (width === "256") names.push(operation);
      for (const name of names) {
        const action = operation === "wrap_key" ? "Wrap" : "Unwrap";
        api.push(`/// ${action} RFC 3394 key material with AES-${width}.`,
          ...(facade ? [] : ['#[cfg(any(feature = "native", feature = "wasm"))]']),
          `pub fn ${name}(kek: &Aes${width}KwKek, input: &[u8]) -> Result<${output}, CryptoError> {`,
          facade ? `crate::operations::key_wrap::${operation}(KeyWrapAlgorithm::Aes${width}Kw, kek.as_bytes(), input)`
            : `${operation}::${operation}_aes${width}(kek, input)`,
          "}");
      }
    }
  }
  return format(api);
}

// RFC 3394 uses one input pair per byte field, a caller-owned output
// and a separate written length. Parameter order is part of the C ABI.
export function keyWrapBindings(document, registry = []) {
  const rust = [...header];
  const swift = [];
  const declarations = [];
  for (const bits of keyWidths(document)) {
    for (const action of ["wrap", "unwrap"]) {
      const [input, output] = action === "wrap" ? ["key_data", "wrapped"] : ["wrapped", "key_data"];
      const symbol = "rm_crypto_aes" + bits + "_kw_" + action + "_key";
      const args = [
        ["kek", "const uint8_t*", "*const u8", "UnsafePointer<UInt8>?"],
        ["kek_len", "size_t", "usize", "Int"],
        [input, "const uint8_t*", "*const u8", "UnsafePointer<UInt8>?"],
        [input + "_len", "size_t", "usize", "Int"],
        [output + "_out", "uint8_t*", "*mut u8", "UnsafeMutablePointer<UInt8>?"],
        [output + "_out_len", "size_t", "usize", "Int"],
        [output + "_len_out", "size_t*", "*mut usize", "UnsafeMutablePointer<Int>?"],
      ];
      const parameters = args.map(([name, , type]) => name + ": " + type);
      rust.push("", "/// RFC 3394 AES-" + bits + " key " + action + ".",
        "///", "/// # Safety",
        "/// Inputs must remain initialized, readable and immutable for the call.",
        "/// The caller retains ownership. Output capacity must be exclusively writable.",
        "/// The aligned, writable length pointer must be non-null and disjoint from",
        "/// all buffers. Input and output byte ranges must not overlap.",
        "#[no_mangle]", 'pub unsafe extern "C" fn ' + symbol + "(" + parameters.join(", ") + ") -> CryptoStatus {",
        "ffi_guard(|| {", "let buffers = AesKwRawBuffers {", "kek, kek_len,",
        "input: " + input + ", input_len: " + input + "_len,",
        "output: " + output + "_out, output_len: " + output + "_out_len,",
        "written_len_out: " + output + "_len_out,", "};",
        "// SAFETY: Forward the caller's unchanged pointer/length pairs for this",
        "// call only. The shared implementation checks capacity and aliasing.",
        "unsafe { " + action + "_impl(buffers, AES" + bits + "_KW_KEK_LEN, KeyWrapAlgorithm::Aes" + bits + "Kw) }",
        "})", "}");
      const name = symbol.slice("rm_crypto".length).replace(/_([a-z])/gu, (_, c) => c.toUpperCase());
      const alias = action === "wrap" ? "AesKwWrapKeyFunction" : "AesKwUnwrapKeyFunction";
      swift.push({symbol, name, alias, slots: args.map(([, , , type]) => [type])});
      declarations.push("rm_crypto_status_t " + symbol + "(\n    " +
        args.map(([name, type]) => type + " " + name).join(",\n    ") + "\n);");
    }
  }
  return {rust: format(rust), swift: swiftBufferBindings(swift, registry), declarations};
}

// A suite selects both the KEK width and its ABI entry points. Keeping them
// together prevents a valid key from reaching another suite's native symbol.
export function platformKeyWrap(document, views, lane) {
  const widths = [...keyWidths(document)];
  const operations = ["wrap", "unwrap"].map(action => {
    const fields = views[action].inputs.map(name => name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
    return { action, fields, method: action + "Key" };
  });
  if (lane === "kotlin") {
    const lines = [...header, "", "package me.really.crypto", "",
      "/** RFC 3394 key wrapping with the bundled Bouncy Castle provider. */",
      "public object ReallyMeAesKw {"];
    for (const bits of widths) {
      lines.push(`    public const val AES_${bits}_WRAPPING_KEY_LENGTH: Int = PrimitiveWidths.AES_${bits}_KW_KEK_LENGTH`);
    }
    for (const name of ["INTEGRITY_CHECK_LENGTH", "MIN_KEY_DATA_LENGTH", "MIN_WRAPPED_KEY_LENGTH", "MAX_KEY_DATA_LENGTH"]) {
      lines.push("    public const val " + name.replace("_CHECK", "") + ": Int = PrimitiveWidths.AES_KW_" + name);
    }
    lines.push("", "    internal fun wrappingKeyLength(algorithm: ReallyMeKeyWrapAlgorithm): Int =",
      "        when (algorithm) {",
      ...widths.map(bits => `            ReallyMeKeyWrapAlgorithm.AES_${bits}_KW -> AES_${bits}_WRAPPING_KEY_LENGTH`),
      "        }");
    for (const {method, fields} of operations) {
      const params = ["algorithm: ReallyMeKeyWrapAlgorithm", ...fields.map(name => name + ": ByteArray")];
      const start = "    public fun " + method + "(";
      const signature = start + params.join(", ") + "): ByteArray =";
      const call = "AesKwProvider." + method + "(algorithm, " + fields.join(", ") + ")";
      if (signature.length <= 120) lines.push("", signature, "        " + call);
      else lines.push("", start, ...params.map(param => "        " + param + ","), "    ): ByteArray = " + call);
    }
    return ["PlatformKeyWrap.kt", [...lines, "}", ""].join("\n")];
  }
  const lines = [...header, "", "struct AesKwSuite: Sendable {", "  let keyLength: Int",
    "  let wrapFunction: AesKwWrapKeyFunction", "  let unwrapFunction: AesKwUnwrapKeyFunction", "}", "",
    "/// RFC 3394 using an explicitly loaded Rust provider.",
    "public struct ReallyMeRustCAbiAesKw: Sendable {",
    ...widths.map(bits => "  private let aes" + bits + ": AesKwSuite"),
    "", "  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {"];
  for (const bits of widths) {
    lines.push(`    aes${bits} = AesKwSuite(`, `      keyLength: PrimitiveWidths.aes${bits}KwKekLength,`,
      `      wrapFunction: try library.loadAes${bits}KwWrapKey(),`,
      `      unwrapFunction: try library.loadAes${bits}KwUnwrapKey()`, "    )");
  }
  lines.push("  }", "", "  private func suite(_ algorithm: ReallyMeKeyWrapAlgorithm) -> AesKwSuite {",
    "    switch algorithm {", ...widths.map(bits => `    case .aes${bits}Kw: return aes${bits}`), "    }", "  }");
  for (const facade of [false, true]) {
    if (facade) lines.push("}", "", "extension ReallyMeCrypto {");
    for (const {method, fields} of operations) {
      const params = fields.map(field => field + ": [UInt8]");
      if (facade) params.push("rustCAbiLibrary: ReallyMeRustCAbiLibrary");
      const args = fields.map(field => field + ": " + field).join(", ");
      lines.push("", "  public " + (facade ? "static " : "") + "func " + method + "(",
        "    _ algorithm: ReallyMeKeyWrapAlgorithm,", "    " + params.join(",\n    "),
        "  ) throws(ReallyMeCryptoError) -> [UInt8] {",
        ...(facade ? ["    try ReallyMeRustCAbiAesKw(library: rustCAbiLibrary)",
          "      ." + method + "(algorithm, " + args + ")"] :
          ["    try suite(algorithm)." + method + "(" + args + ")"]), "  }");
    }
  }
  return ["PlatformKeyWrap.swift", [...lines, "}", ""].join("\n")];
}

export function typescriptKeyWrap(document, views) {
  const widths = [...keyWidths(document)];
  const lines = [...header, "",
    'import type { SymmetricOperations } from "./operations.js";',
    'import type { ReallyMeKeyWrapAlgorithm } from "./algorithms.js";',
    'import { ' + widths.map(bits => "AES_" + bits + "_KW_KEK_LENGTH").join(", ") + ' } from "./primitiveWidths.js";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import { requireTrustedReallyMeWasmProvider, type ReallyMeWasmProvider } from "../wasmProvider.js";',
    'import { aesKwOperations } from "../aesKw.js";', "",
    "function suite(",
    "  algorithm: ReallyMeKeyWrapAlgorithm,",
    '  failure: "invalid-input" | "unsupported-algorithm" = "invalid-input",',
    ") {", "  switch (algorithm) {"];
  for (const bits of widths) {
    lines.push(`    case "AES-${bits}-KW":`,
      `      return { length: AES_${bits}_KW_KEK_LENGTH, wrap: "aes${bits}KwWrapKey", unwrap: "aes${bits}KwUnwrapKey" } as const;`);
  }
  lines.push('    default: throw new ReallyMeCryptoError(failure);', "  }", "}", "",
    "export type AesKwSuite = ReturnType<typeof suite>;", "",
    "export const ReallyMeAesKw = Object.freeze({");
  const bound = [
    "export function bindKeyWrap(resolve: () => ReallyMeWasmProvider):",
    '  Pick<SymmetricOperations, "wrapKey" | "unwrapKey"> {',
    "  return {",
  ];
  for (const action of ["wrap", "unwrap"]) {
    const fields = views[action].inputs.map(name => name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
    // Admission precedes provider resolution on the facade. The explicit
    // provider overload authenticates its caller-supplied provider first.
    bound.push("    " + action + "Key(algorithm, " + fields.join(", ") + ") {",
      '      const selected = suite(algorithm, "unsupported-algorithm");',
      "      const provider = requireTrustedReallyMeWasmProvider(resolve());",
      "      return aesKwOperations." + action + "(selected, " + fields.join(", ") + ", provider);",
      "    },");
    for (const injected of [false, true]) {
      lines.push("  " + action + (injected ? "KeyWithProvider" : "Key") + "(",
        "    algorithm: ReallyMeKeyWrapAlgorithm,", ...(injected ? ["    provider: ReallyMeWasmProvider,"] : []),
        ...fields.map(field => "    " + field + ": Uint8Array,"),
        "  ): Uint8Array {", ...(injected ? ["    requireTrustedReallyMeWasmProvider(provider);"] : []),
        "    return aesKwOperations." + action + "(suite(algorithm), " + fields.join(", ") + (injected ? ", provider" : "") + ");",
        "  },");
    }
  }
  return [...lines, "});", "", ...bound, "  };", "}", ""].join("\n");
}
