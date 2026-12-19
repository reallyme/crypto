// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { label, values } from "./generate_algorithm_views.mjs";
import { swiftCase } from "./generate_native_adapters.mjs";
import { kotlinMethod } from "./generate_value_adapters.mjs";
import { sdkOperations } from "./generate_sdk_operations.mjs";
import { format, header, origin, verifyMessage } from "./generate_rust_views.mjs";

const inputs = new Map([
  ["shared_secret", "JwaSharedSecret"],
  ["algorithm_id", "JwaAlgorithmId"],
  ["party_u_info", "JwaPartyInfo"],
  ["party_v_info", "JwaPartyInfo"],
]);

export function concatViews(document) {
  const schema = document.file.find(file => file.name === origin && file.package === "reallyme.crypto.v1");
  const request = schema?.messageType.find(item => item.name === "CryptoJwaConcatKdfSha256DeriveRequest");
  const width = request?.field.at(-1);
  if (width?.name !== "output_length" || width.type !== "TYPE_UINT32" || width.number !== inputs.size + 2 ||
      width.label !== "LABEL_OPTIONAL" || width.proto3Optional || width.oneofIndex !== undefined) {
    throw new TypeError("invalid Concat KDF width");
  }
  // The const generic carries the final length field. Admission must still
  // compare it to the supplied width before constructing any protected owner.
  verifyMessage({ messageType: [{...request, field: request.field.slice(0, -1)}] }, request.name, [...inputs.keys()]);
  verifyMessage(schema, "CryptoJwaConcatKdfSha256DeriveResult", ["derived_key"]);
  const types = [...header];
  const fields = [];
  const borrowed = [];
  const emitted = new Set();
  for (const {name} of request.field.slice(1, -1)) {
    const type = inputs.get(name);
    fields.push(name + ": " + type + ",");
    borrowed.push(name + ": &self." + name + ",");
    if (emitted.has(type)) continue;
    emitted.add(type);
    // Only the AlgorithmID metadata has independent, redacted clones.
    const metadata = name === "algorithm_id";
    types.push("/// Validated " + (type === "JwaPartyInfo" ? "party information" : name.replaceAll("_", " ")) + " cleared on drop.",
      "#[derive(" + (metadata ? "Clone, PartialEq, Eq, " : "") + "Zeroize, ZeroizeOnDrop)]",
      "pub struct " + type + " { bytes: " + (metadata ? "Vec<u8>" : "Zeroizing<Vec<u8>>") + " }",
      "impl " + type + " {", "/// Validate bounds before copying into protected storage.",
      "pub fn from_slice(input: &[u8]) -> Result<Self, CryptoError> { Self::checked(input) } }");
  }
  types.push("/// Derived key cleared on drop.", "#[derive(Zeroize, ZeroizeOnDrop)]",
    "pub struct JwaConcatKdfOutput<const N: usize> { bytes: [u8; N] }",
    "impl<const N: usize> JwaConcatKdfOutput<N> {", "/// Borrow the key.",
    "pub fn as_bytes(&self) -> &[u8; N] { &self.bytes }", "/// Move the key to a clearing array.",
    "pub fn into_zeroizing(self) -> Zeroizing<[u8; N]> { Zeroizing::new(self.bytes) } }",
    "/// Derive a fixed-width key using the JWA ECDH-ES Concat KDF SHA-256 profile.",
    "pub fn derive_jwa_concat_kdf_sha256<const N: usize>(request: &JwaConcatKdfRequest<'_>)",
    "-> Result<JwaConcatKdfOutput<N>, CryptoError> { derive_checked(request) }");
  const owned = [...header, "/// Protected inputs with a validated output width.", "#[derive(Zeroize, ZeroizeOnDrop)]",
    "pub struct ConcatKdfInputs<const N: usize> {", ...fields, "}",
    "impl<const N: usize> ConcatKdfInputs<N> {", "/// Preserve the original AlgorithmID and party bytes.",
    "pub fn as_request(&self) -> JwaConcatKdfRequest<'_> { JwaConcatKdfRequest {", ...borrowed, "} }",
    "/// Derive directly into a protected output.",
    "pub fn derive(&self) -> Result<JwaConcatKdfOutput<N>, CryptoError> { crate::derive_jwa_concat_kdf_sha256(&self.as_request()) }",
    "/// Return the generated clearing result.",
    "pub fn derive_result(&self) -> Result<CryptoJwaConcatKdfSha256DeriveResult, CryptoError> { self.protected_result() } }"];
  return new Map([["owners.rs", format(types)], ["inputs.rs", format(owned)]]);
}

function kdfInputs(operation, bounds, prefix, lane) {
  const params = operation.params.slice(1);
  const names = params.map(([name]) => name);
  const swift = lane === "swift";
  const kotlin = lane === "kotlin";
  const types = swift ? ["[UInt8]", "Int"] : kotlin ? ["ByteArray", "Int"] : ["Uint8Array", "number"];
  const declarations = [], checks = [], byteRanges = new Map(), imports = new Set();
  function limit(key) {
    const symbol = prefix + key;
    imports.add(symbol);
    return swift ? "PrimitiveWidths." + swiftCase(symbol) : kotlin ? "PrimitiveWidths." + symbol : symbol;
  }
  for (const [name, type] of params) {
    const length = name === "outputLength";
    if (type !== (length ? "length" : "bytes") || !bounds.has(name)) throw new TypeError("invalid KDF input " + name);
    declarations.push(name + ": " + types[length ? 1 : 0]);
    const [min, max] = bounds.get(name);
    if (!swift && !kotlin && !length) {
      byteRanges.set(name, [name, min ? limit(min) : "0", limit(max)].join(", "));
      continue;
    }
    const value = length ? name : name + (swift ? ".count" : ".size");
    if (min) checks.push(value + " < " + limit(min));
    checks.push(value + " > " + limit(max));
  }
  const args = names.join(", ");
  return {names, swift, kotlin, declarations, checks, byteRanges, imports, limit, args};
}

// Connect the wire slots to the same width registry across all SDKs. Party
// info can be empty, whereas the algorithm ID and shared secret cannot.
export function concatSdk(document, lane) {
  const operation = [...sdkOperations(document)].find(item => item.key === "jwa_concat_kdf_sha256_derive");
  const selector = operation.key.replace(/_derive$/u, "").toUpperCase();
  if (!values(document, "KdfAlgorithm").has(selector) || operation.result !== "bytes" ||
      operation.params[0][1] !== "ReallyMeKdfAlgorithm") throw new TypeError("invalid Concat KDF projection");
  const bounds = new Map([
    ["sharedSecret", ["MIN_SHARED_SECRET_LENGTH", "MAX_SHARED_SECRET_LENGTH"]],
    ["algorithmId", ["MIN_ALGORITHM_ID_LENGTH", "MAX_INFO_LENGTH"]],
    ["partyUInfo", [null, "MAX_INFO_LENGTH"]], ["partyVInfo", [null, "MAX_INFO_LENGTH"]],
    ["outputLength", ["MIN_OUTPUT_LENGTH", "MAX_OUTPUT_LENGTH"]],
  ]);
  const sizes = ["SHA256_DIGEST_LENGTH", "MAX_SHARED_SECRET_LENGTH", "MAX_INFO_LENGTH", "MIN_OUTPUT_LENGTH", "MAX_OUTPUT_LENGTH"];
  const {names, swift, kotlin, declarations, checks, byteRanges, imports, limit, args} =
    kdfInputs(operation, bounds, "JWA_CONCAT_KDF_", lane);
  const doc = "JWA ECDH-ES Concat KDF over decoded AlgorithmID, PartyUInfo and PartyVInfo.";
  if (swift) {
    const call = names.map(name => name + ": " + name).join(",\n      ");
    const inputs = declarations.join(",\n    ");
    return ["JwaConcatKdfApi.swift", [...header, "", "/// " + doc, "public enum ReallyMeJwaConcatKdf {",
      ...sizes.map(key => "  public static let " + swiftCase(key) + " = " + limit(key)), "",
      "  public static func deriveSha256(", "    " + inputs, "  ) throws(ReallyMeCryptoError) -> [UInt8] {",
      "    try JwaConcatProvider.deriveSha256(", "      " + call, "    )", "  }", "",
      "  static func validate(", "    " + inputs, "  ) throws(ReallyMeCryptoError) {",
      "    if " + checks.join("\n      || "), "    {", "      throw ReallyMeCryptoError.invalidInput", "    }",
      "  }", "}", "",
      "extension ReallyMeCrypto {", "  public static func " + operation.name + "(",
      "    _ algorithm: ReallyMeKdfAlgorithm,", "    " + inputs, "  ) throws(ReallyMeCryptoError) -> [UInt8] {",
      "    guard algorithm == ." + swiftCase(selector) + " else { throw ReallyMeCryptoError.unsupportedAlgorithm }",
      "    return try ReallyMeJwaConcatKdf.deriveSha256(", "      " + call, "    )", "  }", "}", ""].join("\n")];
  }
  if (kotlin) {
    return ["JwaConcatKdfApi.kt", [...header, "", "package me.really.crypto", "", "/** " + doc + " */",
      "public object ReallyMeJwaConcatKdf {", ...sizes.map(key => "    public const val " + key + ": Int = " + limit(key)), "",
      ...kotlinMethod("deriveSha256", declarations, "ByteArray", ["JwaConcatProvider.deriveSha256(" + args + ")"]), "",
      "    internal fun validate(", ...declarations.map(line => "        " + line + ","), "    ) {",
      "        if (" + checks.join(" ||\n            "), "        ) {",
      "            throw ReallyMeCryptoException.InvalidInput()", "        }",
      "    }", "}", ""].join("\n")];
  }
  const bytes = [...byteRanges.keys()];
  const ownedArgs = names.map(name => byteRanges.has(name) ? name + "Copy" : name);
  return ["jwaConcatKdf.ts", [...header, "",
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import { deriveSha256 } from "../jwaConcatKdf.js";',
    'import { bestEffortClear, ensureByteArrayInRange } from "../validateBytes.js";',
    'import type { SymmetricOperations } from "./operations.js";',
    "import {", ...[...imports].map(key => "  " + key + ","), '} from "./primitiveWidths.js";', "",
    "/** " + doc + " */", "export const ReallyMeJwaConcatKdf = {", "  deriveSha256(",
    ...declarations.map(line => "    " + line + ","), "  ): Uint8Array {",
    "    if (", "      !Number.isInteger(outputLength) ||", "      " + checks.join(" ||\n      "),
    "    ) {", '      throw new ReallyMeCryptoError("invalid-input");', "    }",
    "    // All hash blocks must use the same bytes and length prefixes. Bound each",
    "    // copy before allocation and clear prior inputs if a later field fails.",
    ...bytes.map(name => "    let " + name + "Copy: Uint8Array | undefined;"),
    "    try {",
    ...bytes.flatMap(name => [
      "      " + name + "Copy = new Uint8Array(ensureByteArrayInRange(" + byteRanges.get(name) + "));",
      "      " + name + "Copy.set(" + name + ");",
    ]),
    "      return deriveSha256(" + ownedArgs.join(", ") + ");",
    "    } catch (error: unknown) {",
    "      if (error instanceof ReallyMeCryptoError) throw error;",
    '      throw new ReallyMeCryptoError("invalid-input");',
    "    } finally {",
    ...bytes.map(name => "      if (" + name + "Copy !== undefined) bestEffortClear(" + name + "Copy);"),
    "    }", "  },", "} as const;", "",
    "export const " + operation.name + ': SymmetricOperations["' + operation.name + '"] = (',
    "  algorithm, " + args + ",", ") => {",
    '  if (algorithm !== "' + label(selector) + '") throw new ReallyMeCryptoError("unsupported-algorithm");',
    "  return ReallyMeJwaConcatKdf.deriveSha256(" + args + ");", "};", ""].join("\n")];
}

// The JNI and WASM adapters share an operation but have different output
// ownership. Generate the argument order here and keep cleanup in the bridges.
export function kmacSdk(document, lane) {
  const operation = [...sdkOperations(document)].find(item => item.key === "kmac256_derive");
  if (!values(document, "KdfAlgorithm").has("KMAC_256") || operation.result !== "bytes" ||
      operation.outputs[1].name !== "derived_key" || operation.params[0][1] !== "ReallyMeKdfAlgorithm") {
    throw new TypeError("invalid KMAC256 projection");
  }
  const bounds = new Map([
    ["key", ["MIN_KEY_LENGTH", "MAX_KEY_LENGTH"]],
    ["context", [null, "MAX_CONTEXT_LENGTH"]],
    ["customization", [null, "MAX_CUSTOMIZATION_LENGTH"]],
    ["outputLength", ["MIN_OUTPUT_LENGTH", "MAX_OUTPUT_LENGTH"]],
  ]);
  const {declarations, args, checks, byteRanges, imports, names, limit} = kdfInputs(operation, bounds, "KMAC256_", lane);
  const method = operation.name;
  const lines = [...header, ""];
  if (lane === "kotlin") {
    lines.push("package me.really.crypto", "", "/** KMAC256 key derivation through the Rust native provider. */",
      "public object ReallyMeKmac {");
    for (const key of [...bounds.values()].flat().filter(Boolean)) {
      lines.push("    public const val " + key + ": Int = " + limit(key));
    }
    lines.push("", ...kotlinMethod(method, declarations, "ByteArray"),
      "        if (" + checks.join(" ||\n            "), "        ) {",
      "            throw ReallyMeCryptoException.InvalidInput()", "        }",
      "        return deriveKmacOutput(outputLength) {", "            " + method + "Native(" + args + ")", "        }", "    }", "",
      "    @JvmStatic", "    private external fun " + method + "Native(",
      ...declarations.map(field => "        " + field + ","), "    ): ByteArray?", "}", "");
    return ["KmacApi.kt", lines.join("\n")];
  }
  if (lane === "swift") {
    const inputs = declarations.join(",\n    ");
    const call = names.map(name => name + ": " + name).join(",\n      ");
    lines.push("/// KMAC256 key derivation through an explicit Rust provider.", "public struct ReallyMeRustCAbiKmac: Sendable {",
      "  private let deriveFunction: Kmac256DeriveFunction", "",
      "  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {",
      "    deriveFunction = try library.loadKmac256Derive()", "  }", "",
      "  public func " + method + "(", "    " + inputs, "  ) throws(ReallyMeCryptoError) -> [UInt8] {",
      "    if " + checks.join("\n      || "), "    {", "      throw ReallyMeCryptoError.invalidInput", "    }",
      "    return try deriveKmacOutput(", "      deriveFunction,", "      " + call, "    )", "  }", "}", "",
      "extension ReallyMeCrypto {", "  public static func " + method + "(", "    _ algorithm: ReallyMeKdfAlgorithm,",
      "    " + inputs + ",", "    rustCAbiLibrary: ReallyMeRustCAbiLibrary", "  ) throws(ReallyMeCryptoError) -> [UInt8] {",
      "    guard algorithm == .kmac256 else { throw ReallyMeCryptoError.unsupportedAlgorithm }",
      "    return try ReallyMeRustCAbiKmac(library: rustCAbiLibrary)." + method + "(",
      "      " + call, "    )", "  }", "}", "");
    return ["KmacApi.swift", lines.join("\n")];
  }
  const bytes = names.slice(0, -1);
  const params = declarations.map(field => "  " + field + ",");
  lines.push('import { ReallyMeCryptoError } from "../errors.js";',
    'import { ensureByteArrayInRange, readIndependentProviderBytes } from "../validateBytes.js";',
    'import { requireReallyMeWasmProvider, requireTrustedReallyMeWasmProvider, type ReallyMeWasmProvider } from "../wasmProvider.js";',
    'import type { SymmetricOperations } from "./operations.js";',
    "import {", ...[...imports].map(key => "  " + key + ","), '} from "./primitiveWidths.js";', "",
    "function validate(", ...params, "): void {", ...bytes.map(name => "  ensureByteArrayInRange(" + byteRanges.get(name) + ");"),
    "  if (", "    !Number.isInteger(outputLength) ||", "    " + checks.join(" ||\n    "),
    "  ) {", '    throw new ReallyMeCryptoError("invalid-input");', "  }", "}", "",
    "function deriveKmacOutput(", "  provider: ReallyMeWasmProvider,", ...params, "): Uint8Array {",
    "  const value = provider.kmac256Derive(" + args + ");", "  const inputs = [" + bytes.join(", ") + "];",
    "  return readIndependentProviderBytes(value, outputLength, inputs);", "}", "",
    "export const ReallyMeKmac = {", "  " + method + "(", ...params.map(field => "  " + field),
    "  ): Uint8Array {", "    validate(" + args + ");",
    "    return deriveKmacOutput(requireReallyMeWasmProvider(), " + args + ");", "  },", "",
    "  " + method + "WithProvider(", "    provider: ReallyMeWasmProvider,", ...params.map(field => "  " + field),
    "  ): Uint8Array {", "    requireTrustedReallyMeWasmProvider(provider);", "    validate(" + args + ");",
    "    return deriveKmacOutput(provider, " + args + ");", "  },", "} as const;", "",
    "export function bindKmac(resolve: () => ReallyMeWasmProvider): SymmetricOperations[\"" + method + "\"] {",
    "  return (algorithm, " + args + ") => {",
    '    if (algorithm !== "KMAC256") throw new ReallyMeCryptoError("unsupported-algorithm");',
    "    return ReallyMeKmac." + method + "WithProvider(resolve(), " + args + ");", "  };", "}", "");
  return ["kmac.ts", lines.join("\n")];
}
