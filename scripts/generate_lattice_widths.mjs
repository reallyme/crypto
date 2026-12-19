// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { bufferProjections, slhOperations } from "./generate_buffer_bindings.mjs";
import { format, header } from "./generate_rust_views.mjs";
import { swiftCase, swiftProto } from "./generate_native_adapters.mjs";
import { label, nativeName, slhParameterSets, slhWidthName, values } from "./generate_algorithm_views.mjs";
import { byteReader, renderWidths } from "./generate_sdk_widths.mjs";

// Several public SDK constants describe a whole family. Refuse to infer
// them from the first suite if another parameter set requires a different size.
export function latticeWidths(document, metadata, lane) {
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const widths = new Map();
  function add(symbol, entry) {
    const bytes = Number(entry?.value);
    if (!Number.isSafeInteger(bytes) || bytes <= 0 || bytes > 0x7fff_ffff ||
        entry.type !== "usize" || entry.unit !== "UNIT_BYTES") throw new TypeError("invalid lattice byte width");
    if (widths.has(symbol) && widths.get(symbol) !== bytes) throw new TypeError("inconsistent lattice byte width");
    widths.set(symbol, bytes);
  }
  for (const [family, type, output, shared] of [
    ["ML_DSA", "SignatureAlgorithm", "SIGNATURE", ["SECRET_SEED"]],
    ["ML_KEM", "KemAlgorithm", "CIPHERTEXT", ["SECRET_KEY", "SHARED_SECRET", "ENCAPS_RANDOMNESS"]],
  ]) {
    const suites = [...values(document, type).keys()].filter(id => id.startsWith(family + "_"));
    if (!suites.length) throw new TypeError("missing lattice family");
    for (const id of suites) {
      const fields = modules.find(module => module.name === id.toLowerCase())?.constants;
      for (const field of ["PUBLIC_KEY", output, ...shared]) {
        const owner = shared.includes(field) ? family : id;
        add(owner + "_" + field + "_LENGTH", fields?.find(item => item.name === id + "_" + field + "_LEN"));
      }
    }
  }
  const entries = [...widths].filter(([name]) => lane === "kotlin" || !name.includes("ENCAPS_RANDOMNESS"));
  return renderWidths("Lattice", entries.map(([name, bytes]) =>
    [lane === "typescript" ? name.replace("SECRET_SEED", "SECRET_KEY") : name, bytes]), lane);
}

export function slhWidths(document, metadata, lane) {
  const signatures = [...values(document, "SignatureAlgorithm").keys()];
  const read = byteReader(parseContractConstantsDescriptor(metadata).modules, "SLH_DSA");
  const fields = ["KEYGEN_SEED", "PUBLIC_KEY", "SECRET_KEY", "SIGNATURE"];
  const sizes = new Map();
  for (const [set, keys] of slhParameterSets(signatures)) {
    const [seed, publicKey, secretKey, signature] = fields.map(field => read(slhWidthName(set, field)));
    if (publicKey !== 2 * seed || secretKey !== 4 * seed || signature % seed !== 0) {
      throw new TypeError("inconsistent FIPS 205 widths");
    }
    sizes.set(set, {keys, seed, publicKey, secretKey, signature});
  }
  const fixed = fields.map(field => [field + "_LENGTH", read(slhWidthName("128S", field))]);
  const lines = [...header, ""];
  if (lane === "typescript") {
    lines.push('import { ReallyMeCryptoError } from "../errors.js";',
      'import type { ReallyMeSignatureAlgorithm } from "./algorithms.js";', "",
      ...fixed.map(([key, size]) => "export const SLH_DSA_SHA2_128S_" + key + " = " + size + ";"), "",
      "export type Sizes = Readonly<{ seed: number; publicKey: number; secretKey: number; signature: number }>;", "",
      "export function sizes(algorithm: ReallyMeSignatureAlgorithm): Sizes {", "  switch (algorithm) {");
    for (const {keys, seed, publicKey, secretKey, signature} of sizes.values()) {
      lines.push(...keys.map(key => '    case "' + label(key) + '":'),
        `      return { seed: ${seed}, publicKey: ${publicKey}, secretKey: ${secretKey}, signature: ${signature} };`);
    }
    lines.push('    default: throw new ReallyMeCryptoError("unsupported-algorithm");', "  }", "}", "");
    return ["slhDsaParameters.ts", lines.join("\n")];
  }
  if (lane === "kotlin") {
    lines.push("package me.really.crypto", "",
      "/** Byte lengths for one SLH-DSA suite. Each of the three key-generation seeds has length [seed]. */",
      "public class SlhDsaParameters private constructor(",
      "    public val seed: Int,", "    public val publicKey: Int,",
      "    public val secretKey: Int,", "    public val signature: Int,", ") {",
      "    public companion object {",
      "        internal fun sizes(algorithm: ReallyMeSignatureAlgorithm): SlhDsaParameters =",
      "            when (algorithm) {");
    for (const {keys, seed, publicKey, secretKey, signature} of sizes.values()) {
      lines.push(...keys.map(key => "                ReallyMeSignatureAlgorithm." + key + ","),
        `                -> SlhDsaParameters(${seed}, ${publicKey}, ${secretKey}, ${signature})`);
    }
    lines.push("                else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()", "            }", "    }", "}", "");
    return ["SlhDsaParameters.kt", lines.join("\n")];
  }
  if (lane !== "swift") throw new TypeError("unknown FIPS 205 target");
  lines.push("import ReallyMeCryptoProto", "", "struct SlhDsaParameters {",
    "  let suite: ReallyMeProtoSignatureAlgorithm", "  let seed: Int", "  let publicKey: Int",
    "  let secretKey: Int", "  let signature: Int", "",
    "  init(_ algorithm: ReallyMeSignatureAlgorithm) throws(ReallyMeCryptoError) {",
    "    suite = algorithm.protobufSignatureAlgorithm", "", "    switch suite {");
  for (const {keys, seed, publicKey, secretKey, signature} of sizes.values()) {
    lines.push("    case " + keys.map(id => "." + swiftProto(id)).join(", ") + ":",
      `      (seed, publicKey, secretKey, signature) = (${seed}, ${publicKey}, ${secretKey}, ${signature})`);
  }
  lines.push("    default:", "      throw ReallyMeCryptoError.unsupportedAlgorithm", "    }", "  }", "}", "",
    "extension ReallyMeSignatureAlgorithm {", "  package var protobufSignatureAlgorithm: ReallyMeProtoSignatureAlgorithm {",
    "    switch self {");
  for (const id of signatures) lines.push("    case ." + swiftCase(id) + ":", "      ." + swiftProto(id));
  lines.push("    }", "  }", "}", "");
  return ["SlhDsaParameters.swift", lines.join("\n")];
}

function xWingSelector(document) {
  const key = "X_WING_768";
  for (const type of ["KemAlgorithm", "KeyAlgorithm"]) {
    const ids = [...values(document, type).keys()].filter(id => id.startsWith("X_WING_"));
    if (ids.length !== 1 || ids[0] !== key) throw new TypeError("review X-Wing provider bindings");
  }
  return key;
}

// Bind the leaf and facade to the C adapter's contract. Only conformance
// requests may supply explicit encapsulation randomness.
export function xWingBindings(document) {
  const { kem, kemConformanceInputs } = bufferProjections(document);
  const key = xWingSelector(document);
  const suite = label(key);
  const id = key.toLowerCase();
  const selector = "Algorithm::" + nativeName(key);
  const facade = [...header];
  const providers = new Map();
  function emit(module, name, method, shape, description, callback, conformance = false) {
    const inputs = conformance ? kemConformanceInputs : shape.inputs;
    const params = inputs.map(field => field + ": &[u8]").join(", ");
    const outputs = shape.outputs.map(field => {
      if (field === "public_key" || field === "ciphertext") return "Vec<u8>";
      if (field === "secret_key" || field === "shared_secret") return "Zeroizing<Vec<u8>>";
      throw new TypeError("unclassified X-Wing output");
    });
    const tuple = outputs.length > 1;
    const result = tuple ? "(" + outputs.join(", ") + ")" : outputs[0];
    const declaration = ["/// " + description,
      ...(conformance ? ['#[cfg(feature = "test-vectors")]'] : []),
      "pub fn " + name + "(" + params + ") -> Result<" + result + ", CryptoError> {"];
    const path = module + ".rs";
    if (!providers.has(path)) providers.set(path, [...header]);
    const args = module === "generate" ? inputs : ["XWingSuite::MlKem768", ...inputs];
    const implementation = method === "generate_key_pair" ? "generate_keypair" :
      method === "derive_key_pair" ? "generate_keypair_derand" : method;
    providers.get(path).push(...declaration, implementation + "(" + [...args, callback].join(", ") + ")", "}");
    const project = tuple ? ".map(|value| (" + shape.outputs.map(field => "value." + field).join(", ") + "))" : "";
    facade.push(...declaration, "crate::operations::kem::" + method + "(" + [selector, ...inputs].join(", ") + ")" + project, "}");
  }
  const generate = "generate_" + id + "_keypair";
  emit("generate", generate, "generate_key_pair", kem.generate_keypair,
    "Generate a fresh " + suite + " keypair.", "ml_kem_768_public_key");
  emit("generate", generate + "_derand", "derive_key_pair", kem.generate_keypair_from_seed,
    "Reconstruct the same " + suite + " keypair from a secret seed with 256 bits of entropy.", "ml_kem_768_public_key");
  emit("encapsulate", id + "_encapsulate", "encapsulate", kem.encapsulate,
    "Encapsulate to an " + suite + " public key with fresh randomness.", "ml_kem_encapsulate_derand");
  emit("encapsulate", id + "_encapsulate_derand", "encapsulate_derand", kem.encapsulate,
    "Conformance only. Reusing randomness with the same public key repeats the shared secret.", "ml_kem_encapsulate_derand", true);
  emit("decapsulate", id + "_decapsulate", "decapsulate", kem.decapsulate,
    "Decapsulate an " + suite + " ciphertext into a clearing owner.", "ml_kem_768_decapsulate");
  return {facade: format(facade), providers: new Map([...providers].map(([path, lines]) => [path, format(lines)]))};
}

export function latticeFacades(document) {
  const views = bufferProjections(document);
  const files = new Map();
  for (const [family, type, prefix] of [["signature", "SignatureAlgorithm", "ML_DSA_"], ["kem", "KemAlgorithm", "ML_KEM_"]]) {
    const signing = family === "signature";
    const operations = views[family];
    const suites = [...values(document, type).keys()].filter(key => key.startsWith(prefix));
    if (suites.length !== 3) throw new TypeError("unreviewed lattice suite");
    for (const key of suites) {
      const id = key.toLowerCase();
      const algorithm = "Algorithm::" + nativeName(key);
      const owner = "crate::operations::" + family + "::";
      const gated = '#[cfg(any(feature = "native", feature = "wasm"))]';
      const seed = key + (signing ? "_SECRET_SEED_LEN" : "_SECRET_KEY_LEN");
      const widths = [key + "_PUBLIC_KEY_LEN", seed];
      if (signing) widths.push(key + "_SIGNATURE_LEN");
      const lines = [...header, "", "use crypto_core::{Algorithm, CryptoError};", "use zeroize::Zeroizing;", "",
        gated, "pub use crypto_" + id + "::{" + (signing ? "decode_public_key, encode_public_key, " : "") + widths.join(", ") + "};"];
      const pair = "Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>";
      const project = (shape, name) => ".map(|" + name + "| (" + shape.outputs.map(field => name + "." + field).join(", ") + "))";
      const generate = "generate_" + id + "_keypair";
      const suite = label(key);
      lines.push("", "/// Generate an " + suite + " keypair through the " + (signing ? "signature" : "KEM") + " operation owner.",
        "pub fn " + generate + "() -> " + pair + " {",
        owner + "generate_key_pair(" + algorithm + ")" + project(operations.generate_keypair, "key_pair"), "}",
        "", "/// Reconstruct an " + suite + " keypair from a " + (signing ? "32-byte FIPS 204" : "64-byte FIPS 203") + " seed.",
        gated, "pub fn " + generate + "_from_seed(seed: &[u8; " + seed + "]) -> " + pair + " {",
        owner + "derive_key_pair(" + algorithm + ", seed)" + project(operations.generate_keypair_from_seed, "key_pair"), "}");
      function operation(name, method, inputs, result, description, projection = "", testOnly = false) {
        const args = inputs.map(field => field + ": &[u8]");
        lines.push("", "/// " + description, ...(testOnly ? ['#[cfg(feature = "test-vectors")]'] : []),
          "pub fn " + name + "(" + args.join(", ") + ") -> Result<" + result + ", CryptoError> {",
          owner + method + "(" + [algorithm, ...inputs].join(", ") + ")" + projection, "}");
      }
      if (signing) {
        const args = operations.sign.inputs.toReversed().map(name => name === "secret_key" ? "secret_seed" : name);
        operation("sign_" + id, "sign", args, "Vec<u8>", "Sign `message` with an " + suite + " seed.");
        operation("verify_" + id, "verify", operations.verify.inputs.toReversed(), "()", "Verify an " + suite + " detached signature.");
      } else {
        const { encapsulate, decapsulate } = operations;
        const output = project(encapsulate, "encapsulation");
        operation(id + "_encapsulate", "encapsulate", encapsulate.inputs, "(Vec<u8>, Zeroizing<Vec<u8>>)",
          "Encapsulate to an " + suite + " public key.", output);
        operation(id + "_encapsulate_derand", "encapsulate_derand", views.kemConformanceInputs,
          "(Vec<u8>, Zeroizing<Vec<u8>>)", "Deterministically encapsulate to an " + suite + " public key for conformance.", output, true);
        operation(id + "_decapsulate", "decapsulate", decapsulate.inputs, "Zeroizing<Vec<u8>>", "Decapsulate an " + suite + " ciphertext.");
      }
      files.set(id + ".rs", format(lines));
    }
  }
  return files;
}

// The leaf crates expose fixed arrays for seeds and borrowed slices for
// untrusted inputs. Keep their slot counts, widths and output owners tied to
// the same contracts as dispatch without introducing a runtime dependency.
export function latticeProviders(document, pkg) {
  const files = new Map();
  const views = bufferProjections(document);
  for (const [family, type, prefix] of [["signature", "SignatureAlgorithm", "ML_DSA_"], ["kem", "KemAlgorithm", "ML_KEM_"]]) {
    const signing = family === "signature";
    for (const key of values(document, type).keys()) {
      if (!key.startsWith(prefix)) continue;
      const id = key.toLowerCase();
      const dir = id.replaceAll("_", "-");
      if (pkg && dir !== pkg) continue;
      const root = "crates/" + dir + "/src/gen/";
      const operations = views[family];
      const seed = key + (signing ? "_SECRET_SEED_LEN" : "_SECRET_KEY_LEN");
      const lines = [...header, "use crypto_core::CryptoError;", "use zeroize::Zeroizing;",
        "type SeedBytes = [u8; " + seed + "];",
        "type KeyPairResult = Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>;"];
      const generate = "keypair::generate_" + id + "_keypair";
      const inputs = shape => shape.inputs.map(() => "&[u8]").join(", ");
      lines.push("const _: fn() -> KeyPairResult = " + generate + ";",
        "const _: fn(&SeedBytes) -> KeyPairResult = " + generate + "_from_seed;");
      lines.push("const _: fn(&[u8]) -> Result<&[u8], CryptoError> = encoding::assert_public_key;");
      for (const action of ["encode", "decode"]) {
        lines.push("const _: fn(" + inputs(views.formatKey) + ") -> Result<Vec<u8>, CryptoError> = encoding::" + action + "_public_key;");
      }
      if (signing) {
        lines.push("type SignatureResult = Result<Vec<u8>, CryptoError>;",
          "type VerificationResult = Result<(), CryptoError>;",
          "const _: fn(" + inputs(operations.sign) + ") -> SignatureResult = sign::sign_" + id + ";",
          "const _: fn(" + inputs(operations.verify) + ") -> VerificationResult = verify::verify_" + id + ";");
      } else {
        lines.push("type EncapsulationResult = Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>;",
          "type SharedSecretResult = Result<Zeroizing<Vec<u8>>, CryptoError>;",
          "const _: fn(" + inputs(operations.encapsulate) + ") -> EncapsulationResult = encapsulate::" + id + "_encapsulate;",
          '#[cfg(any(kani, feature = "test-vectors"))]',
          "const _: fn(" + inputs({inputs: views.kemConformanceInputs}) + ") -> EncapsulationResult = encapsulate::" + id + "_encapsulate_derand;",
          "const _: fn(" + inputs(operations.decapsulate) + ") -> SharedSecretResult = encapsulate::" + id + "_decapsulate;");
      }
      const widths = {public_key: "PUBLIC_KEY", secret_key: signing ? "SECRET_SEED" : "SECRET_KEY",
        signature: "SIGNATURE", ciphertext: "CIPHERTEXT", shared_secret: "SHARED_SECRET"};
      const outputs = new Set([...operations.generate_keypair.outputs,
        ...(signing ? operations.sign : operations.encapsulate).outputs]);
      for (const field of outputs) {
        const width = "crypto_core::contract_constants::" + id + "::" + key + "_" + widths[field] + "_LEN";
        const secret = field === "secret_key" || field === "shared_secret";
        const owner = secret ? "Zeroizing<Vec<u8>>" : "Vec<u8>";
        lines.push("fn export_" + field + "(bytes: &[u8]) -> Result<" + owner + ", CryptoError> {",
          "if bytes.len() != " + width + " {return Err(CryptoError::BACKEND_INVALID_STATE);}",
          "let mut output = " + (secret ? "Zeroizing::new(Vec::new())" : "Vec::new()") + ";",
          "output.try_reserve_exact(bytes.len()).map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
          "output.extend_from_slice(bytes); Ok(output) }");
      }
      files.set(root + "provider.rs", format(lines));
    }
  }
  return files;
}

// Bind lengths and entry points in one pass. A selector must never load the
// function for one parameter set and validate its output against another.
export function latticeSuites(document, lane) {
  const buffers = bufferProjections(document);
  const lines = [...header, ""];
  const swift = lane === "swift";
  const kotlin = lane === "kotlin";
  const widthImports = ["  ML_DSA_SECRET_KEY_LENGTH,", "  ML_KEM_SECRET_KEY_LENGTH,", "  ML_KEM_SHARED_SECRET_LENGTH,"];
  const hybridWidths = ["  X_WING_SECRET_KEY_LENGTH,", "  X_WING_SHARED_SECRET_LENGTH,"];
  if (kotlin) lines.push("package me.really.crypto", "");
  if (lane === "typescript") lines.push(
    'import { sizes } from "./slhDsaParameters.js";',
    'import { signatureAlgorithmToProto } from "./protoAlgorithms.js";',
    'import type { ReallyMeSignatureAlgorithm, ReallyMeKemAlgorithm } from "./algorithms.js";',
    'import type { ReallyMeWasmProvider } from "../wasmProvider.js";',
    'import { requireTrustedReallyMeWasmProvider } from "../wasmProvider.js";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    "");
  for (const [family, type, prefix, result] of [
    ["signature", "SignatureAlgorithm", "ML_DSA", "SIGNATURE"],
    ["kem", "KemAlgorithm", "ML_KEM", "CIPHERTEXT"],
    ...(lane === "typescript" ? [["kem", "KemAlgorithm", "X_WING", "CIPHERTEXT"]] : []),
  ]) {
    const ids = prefix === "X_WING" ? [xWingSelector(document)] :
      [...values(document, type).keys()].filter(id => id.startsWith(prefix + "_"));
    const name = nativeName(prefix);
    const output = result.toLowerCase() + "Length";
    const algorithm = "ReallyMe" + type;
    const methods = Object.keys(buffers[family]).map(key => {
      const method = {generate_keypair: "GenerateKeyPair", generate_keypair_from_seed: "DeriveKeyPair",
        sign: "Sign", verify: "Verify", encapsulate: "Encapsulate", decapsulate: "Decapsulate"}[key];
      if (!method) throw new TypeError("unreviewed lattice operation");
      return {method, field: method[0].toLowerCase() + method.slice(1),
        loader: key === "generate_keypair_from_seed" ? "GenerateKeyPairFromSeed" : method};
    });
    if (kotlin) {
      lines.push("internal enum class " + name + "Suite(val publicKeyLength: Int, val " + output + ": Int) {");
      for (const id of ids) lines.push("    " + id + "(", "        LatticeWidths." + id + "_PUBLIC_KEY_LENGTH,",
        "        LatticeWidths." + id + "_" + result + "_LENGTH,", "    ),");
      lines.push("}", "", "internal fun suite(algorithm: " + algorithm + "): " + name + "Suite =",
        "    when (algorithm) {", ...ids.map(id => "        " + algorithm + "." + id + " -> " + name + "Suite." + id),
        "        else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()", "    }", "");
    } else if (swift) {
      const suite = "RustCAbi" + name + "Suite";
      lines.push("struct " + suite + ": Sendable {", "  let publicKeyLength: Int", "  let " + output + ": Int",
        ...methods.map(({field, loader}) => "  let " + field + "Function: " + name + loader + "Function"),
        "}", "", "/// " + label(prefix) + " with compact seed keys and Rust C ABI operations.",
        "public struct ReallyMeRustCAbi" + name + ": Sendable {",
        ...ids.map(id => "  private let " + swiftCase(id) + ": " + suite), "",
        "  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {");
      for (const id of ids) {
        const member = swiftCase(id);
        const load = "try library.load" + member[0].toUpperCase() + member.slice(1);
        lines.push("    " + member + " = " + suite + "(",
          "      publicKeyLength: LatticeWidths." + member + "PublicKeyLength,",
          "      " + output + ": LatticeWidths." + member + output[0].toUpperCase() + output.slice(1) + ",",
          methods.map(({field, loader}) => "      " + field + "Function: " + load + loader + "()").join(",\n"),
          "    )");
      }
      lines.push("  }", "", "  func rustSuite(for algorithm: " + algorithm + ") throws(ReallyMeCryptoError)",
        "    -> " + suite, "  {", "    switch algorithm {",
        ...ids.map(id => "    case ." + swiftCase(id) + ": return " + swiftCase(id)),
        "    default: throw ReallyMeCryptoError.unsupportedAlgorithm", "    }", "  }", "}", "");
    } else {
      const suite = name + "Suite";
      const stem = name[0].toLowerCase() + name.slice(1);
      const idsType = ids.map(id => '"' + swiftCase(id) + '"').join(" | ");
      lines.push("type " + name + "Provider = " + idsType + ";",
        "export type " + suite + " = Readonly<{", "  publicKeyLength: number;", "  " + output + ": number;",
        "  secretKeyLength: number;", ...(family === "kem" ? ["  sharedSecretLength: number;"] : []),
        ...methods.map(({method, field}) => "  " + field + ": ReallyMeWasmProvider[`\${" + name + "Provider}" +
          method.replace("KeyPair", "Keypair") + "`];"), "}>;", "",
        "export function " + stem + "SuiteWithProvider(algorithm: " + algorithm + ", provider: ReallyMeWasmProvider): " + suite + " {",
        "  requireTrustedReallyMeWasmProvider(provider);", "  switch (algorithm) {");
      for (const id of ids) {
        (prefix === "X_WING" ? hybridWidths : widthImports).push("  " + id + "_PUBLIC_KEY_LENGTH,", "  " + id + "_" + result + "_LENGTH,");
        lines.push('    case "' + label(id) + '":', "      return {",
          "        publicKeyLength: " + id + "_PUBLIC_KEY_LENGTH,",
          "        " + output + ": " + id + "_" + result + "_LENGTH,",
          "        secretKeyLength: " + prefix + "_SECRET_KEY_LENGTH,",
          ...(family === "kem" ? ["        sharedSecretLength: " + prefix + "_SHARED_SECRET_LENGTH,"] : []),
          ...methods.map(({method, field}) => "        " + field + ": provider." + swiftCase(id) + method.replace("KeyPair", "Keypair") + ","),
          "      };");
      }
      lines.push("    default:", '      throw new ReallyMeCryptoError("unsupported-algorithm");', "  }", "}", "");
    }
  }
  if (lane === "typescript") {
    // SLH-DSA takes a numeric selector at the WASM boundary. Bind it once
    // with the widths for that same suite before sharing signature admission.
    lines.push("export function slhDsaSuiteWithProvider(algorithm: ReallyMeSignatureAlgorithm, provider: ReallyMeWasmProvider) {",
      "  requireTrustedReallyMeWasmProvider(provider);",
      "  const widths = sizes(algorithm);", "  const id = signatureAlgorithmToProto(algorithm);",
      "  return {", "    publicKeyLength: widths.publicKey,", "    secretKeyLength: widths.secretKey,",
      "    signatureLength: widths.signature,", "    seedLength: widths.seed,");
    for (const {method, inputs} of slhOperations(buffers)) {
      const name = method.replace("_keypair", "KeyPair");
      const wasm = nativeName(method.toUpperCase());
      const args = inputs.map(key => key.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
      const params = args.map(field => field + ": Uint8Array").join(", ");
      lines.push("    " + name + ": (" + params + ") => provider.slhDsa" + wasm + "(" + ["id", ...args].join(", ") + "),");
    }
    lines.push("  };", "}", "", "export type SlhDsaSuite = Readonly<ReturnType<typeof slhDsaSuiteWithProvider>>;", "");
    lines.splice(header.length + 1, 0, "import {", ...hybridWidths, '} from "./primitiveWidths.js";',
      "import {", ...widthImports, '} from "./latticeWidths.js";');
  }
  return [swift ? "LatticeSuites.swift" : kotlin ? "LatticeSuites.kt" : "latticeSuites.ts", lines.join("\n")];
}

// Default and injected providers must pass through the same suite admission
// and output checks, including alias rejection for secret provider buffers.
export function latticeApi(document) {
  const views = bufferProjections(document);
  const derive = [...slhOperations(views)].find(item => item.method === "derive_keypair");
  if (!derive) throw new TypeError("missing SLH-DSA seed projection");
  const lines = [...header, "",
    'import type { ReallyMeKemAlgorithm, ReallyMeSignatureAlgorithm } from "./algorithms.js";',
    'import type { ReallyMeKemEncapsulation, ReallyMeKemKeyPair, ReallyMeSignatureKeyPair } from "./sdk-models.js";',
    'import { mlDsaSuiteWithProvider, mlKemSuiteWithProvider, xWingSuiteWithProvider, slhDsaSuiteWithProvider } from "./latticeSuites.js";',
    'import { requireReallyMeWasmProvider, type ReallyMeWasmProvider } from "../wasmProvider.js";',
    'import { signatureOperations } from "../signatureOperations.js";',
    'import { kemOperations } from "../kemOperations.js";'];
  for (const [family, name, algorithm] of [["signature", "MlDsa", "Signature"], ["signature", "SlhDsa", "Signature"], ["kem", "MlKem", "Kem"], ["kem", "XWing", "Kem"]]) {
    const owner = name[0].toLowerCase() + name.slice(1);
    const operations = family === "signature" ? "signatureOperations" : "kemOperations";
    const slh = name === "SlhDsa";
    const results = new Map([
      ["public_key secret_key", "ReallyMe" + algorithm + "KeyPair"],
      ["ciphertext shared_secret", "ReallyMeKemEncapsulation"],
      ["shared_secret", "Uint8Array"], ["signature", "Uint8Array"], ["", "void"],
    ]);
    lines.push("", "export const ReallyMe" + name + " = Object.freeze({");
    for (const [operation, {inputs, outputs}] of Object.entries(views[family])) {
      const method = operation === "generate_keypair" ? "generateKeyPair" :
        operation === "generate_keypair_from_seed" ? "deriveKeyPair" : operation;
      const parts = slh && method === "deriveKeyPair" ? derive.inputs : inputs;
      const fields = parts.map(key => key.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
      const operationName = slh && method === "deriveKeyPair" ? "deriveSlhKeyPair" : method;
      const result = results.get(outputs.join(" "));
      if (!result) throw new TypeError("unsupported lattice result: " + operation);
      for (const injected of [false, true]) {
        const provider = injected ? "provider" : "requireReallyMeWasmProvider()";
        if (method === "deriveKeyPair") lines.push(slh ?
          "  /** Derive from the three equal-width FIPS 205 seed components. */" :
          "  /** Reconstruct from a high-entropy secret seed. Never use a password. */");
        lines.push("  " + method + (injected ? "WithProvider" : "") + "(",
          ...(injected ? ["    provider: ReallyMeWasmProvider,"] : []),
          "    algorithm: ReallyMe" + algorithm + "Algorithm,",
          ...fields.map(field => "    " + field + ": Uint8Array,"),
          "  ): " + result + " {",
          "    const suite = " + owner + "SuiteWithProvider(algorithm, " + provider + ");",
          "    return " + operations + "." + operationName + "(" + ["suite", ...fields].join(", ") + ");",
          "  },");
      }
    }
    lines.push("});");
  }
  return lines.join("\n") + "\n";
}

// Use the same named inputs as the C ABI. Each RustCrypto parameter type must
// exist at compile time, and each approved SHA2/SHAKE pair must be complete.
export function slhProviders(document, facade = false) {
  const signatures = values(document, "SignatureAlgorithm");
  const suites = [...slhParameterSets([...signatures.keys()]).values()].flat();
  const fixed = "SLH_DSA_SHA2_128S";
  if (!suites.includes(fixed)) throw new TypeError("missing fixed SLH-DSA provider");
  const files = new Map();
  const views = bufferProjections(document);
  const root = [...header];
  for (const {method, inputs, outputs} of slhOperations(views)) {
    const pair = method.endsWith("_keypair");
    const file = (pair ? "generate" : method) + ".rs";
    const lines = files.get(file) ?? [...header];
    const parameters = inputs.map(f => f + ": &[u8]");
    const result = pair ? "(Vec<u8>, Zeroizing<Vec<u8>>)" : outputs.length ? "Vec<u8>" : "()";
    const operation = pair ? method.split("_")[0] : method;
    const doc = {
      generate: "Generate a fresh keypair",
      derive: "Derive a keypair from the exact SK.seed, SK.prf and PK.seed components",
      sign: "Sign deterministically with an empty context",
      verify: "Verify a detached signature with an empty context",
    }[operation];
    const signature = params => "(" + params.join(", ") + ") -> Result<" + result + ", CryptoError> {";
    lines.push("/// " + doc + " for a selected SLH-DSA parameter set.",
      "pub fn " + method + signature(["algorithm: Algorithm", ...parameters]));
    if (operation === "generate") {
      lines.push("generate_with_rng(algorithm, &mut OsSecureRandom)");
    } else {
      const backend = pair ? "derive" : method + "_with_parameter_set";
      lines.push("match algorithm {");
      for (const id of suites) {
        const parameter = nativeName(id.slice("SLH_DSA_".length));
        lines.push("Algorithm::" + nativeName(id) + " => " + backend +
          "::<slh_dsa::" + parameter + ">(" + inputs.join(", ") + "),");
      }
      lines.push("_ => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM), }");
    }
    const name = operation + "_" + fixed.toLowerCase() + (pair ? "_keypair" : "");
    root.push("/// " + doc + " for " + label(fixed) + ".", "pub fn " + name + signature(parameters));
    const args = ["Algorithm::" + nativeName(fixed)];
    if (operation === "derive") {
      root.push("let mut seed = Zeroizing::new([[0u8; " + fixed + "_KEYGEN_SEED_LEN]; SLH_DSA_KEYGEN_SEED_PART_COUNT]);",
        "let parts: [&[u8]; SLH_DSA_KEYGEN_SEED_PART_COUNT] = [" + inputs.join(", ") + "];",
        "for (slot, part) in seed.iter_mut().zip(parts) {",
        "if part.len() != slot.len() { return Err(CryptoError::PRIMITIVE_INVALID_KEY); }",
        "slot.copy_from_slice(part); }");
      args.push("seed.as_flattened()");
    } else args.push(...inputs);
    root.push("crate::operations::signature::" + method.replace("keypair", "key_pair") + "(" + args.join(", ") + ")" +
      (pair ? ".map(|pair| (" + outputs.map(field => "pair." + field).join(", ") + "))" : ""), "}");
    lines.push("}", "/// " + doc + " for " + label(fixed) + ".",
      "pub fn " + name + signature(parameters),
      method + "(" + ["Algorithm::" + nativeName(fixed), ...inputs].join(", ") + ") }");
    files.set(file, lines);
  }
  if (facade) return format(root);
  if (!values(document, "KeyAlgorithm").has(fixed)) throw new TypeError("missing SLH-DSA key format");
  const field = views.formatKey.inputs[0];
  const encoding = [...header];
  for (const action of ["ENCODE", "DECODE"]) {
    encoding.push("/// " + nativeName(action) + " a validated " + label(fixed) + " public key.",
      "pub fn " + action.toLowerCase() + "_" + fixed.toLowerCase() + "_public_key(" +
      field + ": &[u8]) -> Result<Vec<u8>, CryptoError> { checked_public_key(" + field + ") }");
  }
  files.set("encode.rs", encoding);
  return new Map([...files].map(([path, lines]) => [path, format(lines)]));
}
