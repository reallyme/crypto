// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createRequire } from "node:module";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { byteReader, pbkdf2Suites } from "./generate_sdk_widths.mjs";
import { nativeAdapters, swiftCase } from "./generate_native_adapters.mjs";
import { label, values } from "./generate_algorithm_views.mjs";
import { header } from "./generate_rust_views.mjs";

const families = ["Signature", "Hash", "Aead", "Kem", "KeyAgreement", "Mac", "Kdf", "KeyWrap"];

export function display(key) {
  return label(key).replace("SECP256K1", "secp256k1").replace("SCHNORR", "Schnorr")
    .replace("PKCS1V15", "PKCS1v15").replace(/^P(\d+)-ECDH$/u, "P-$1-ECDH")
    .replace("ARGON2ID", "Argon2id").replace("KMAC-256", "KMAC256");
}

// The native registry also contains suites not available to package callers.
// Require both published bridges to select the same reviewed components.
function suites(document, metadata) {
  const options = name => metadata.file.find(file => file.name.endsWith("/" + name + ".proto"))?.options;
  const registry = options("hpke_constants")?.["[reallyme.crypto.contract.v1.hpke_registry]"].suites;
  const modules = options("adapter_constants")?.["[reallyme.crypto.contract.v1.constant_registry]"].modules;
  function bridge(name) {
    return modules.find(m => m.nativeModule === name).constants.filter(field => field.nativeName.startsWith("HPKE_SUITE_")).map(field => {
      const selector = Number(field.unsignedValue);
      if (field.unit !== "UNIT_IDENTIFIER" || field.nativeType !== "NATIVE_TYPE_U32" ||
          !Number.isInteger(selector) || selector <= 0 || selector > 0xffff_ffff) throw new TypeError("invalid HPKE adapter");
      const name = field.nativeName.replace("HPKE_SUITE_", "HPKE_DHKEM_").replace("_SHA", "_HKDF_SHA")
        .replace("CHACHA20_POLY", "CHACHA20POLY");
      return {name, selector};
    });
  }
  const wasm = bridge("wasm_suite");
  const ffi = bridge("ffi_suite");
  if (!wasm.length || wasm.length !== ffi.length ||
      new Set(wasm.map(item => item.selector)).size !== wasm.length ||
      new Set(wasm.map(item => item.name)).size !== wasm.length ||
      wasm.some(({name, selector}, i) => name !== ffi[i].name || selector !== ffi[i].selector)) {
    throw new TypeError("inconsistent SDK HPKE selection");
  }
  return wasm.map(({name, selector}) => {
    const {components} = registry.find(suite => suite.nativeName === name) ?? {};
    const parts = ["Kem", "Kdf", "Aead"].map(kind => {
      const field = kind.toLowerCase();
      const type = "Hpke" + kind + "Id";
      const item = components?.[field];
      const id = [...values(document, type)].find(([, value]) => value === item?.valueName)?.[0];
      if (!id || item.enumType !== ".reallyme.crypto.v1." + type) throw new TypeError("invalid HPKE suite component");
      return {field, id, constant: type + "." + id};
    });
    const [kem, kdf, aead] = parts;
    const expected = "HPKE_" + kem.id + "_" + aead.id.replaceAll("_", "");
    if (expected !== name || !kem.id.endsWith("_" + kdf.id)) throw new TypeError("inconsistent HPKE suite components");
    const id = parts.map(p => p.id).join("_");
    return { id, text: id.replaceAll("_", "-"), parts, selector };
  });
}

function catalog(document, metadata) {
  const result = new Map();
  for (const family of families) {
    const type = family + "Algorithm";
    const entries = [...values(document, type).keys()];
    // Keep the published iteration order even though KMAC was allocated later.
    if (family === "Kdf") {
      const pos = entries.indexOf("KMAC_256");
      if (pos < 0 || !entries.includes("ARGON2ID")) throw new TypeError("missing KDF selector");
      entries.splice(pos, 1);
      entries.splice(entries.indexOf("ARGON2ID") + 1, 0, "KMAC_256");
    }
    result.set(type, entries.map(id => ({id, text: display(id)})));
  }
  result.set("HpkeSuite", suites(document, metadata));
  for (const entries of result.values()) {
    if (!entries.length || new Set(entries.map(entry => entry.text)).size !== entries.length) throw new TypeError("ambiguous SDK selector");
  }
  return result;
}

function enumConversions(type, entries) {
  const out = [];
  const reject = '  throw new ReallyMeCryptoError("unsupported-algorithm");';
  const name = type[0].toLowerCase() + type.slice(1);
  const suite = type === "HpkeSuite";
  const wire = suite ? "HpkeSuiteIdentifier" : type;
  out.push("", "export const " + name + "FromProto = (value: " + wire + "): ReallyMe" + type + " => {");
  if (suite) {
    for (const {text, parts} of entries) {
      out.push("  if (" + parts.map(p => "value." + p.field + " === " + p.constant).join(" && ") + ') {',
        '    return "' + text + '";', "  }");
    }
  } else {
    out.push("  switch (value) {");
    for (const {id, text} of entries) out.push("    case " + type + "." + id + ':', '      return "' + text + '";');
    out.push("  }");
  }
  out.push(reject, "};", "", "export const " + name + "ToProto = (value: ReallyMe" + type + "): " + wire + " => {", "  switch (value) {");
  for (const {id, text, parts} of entries) {
    out.push('    case "' + text + '":');
    if (suite) out.push("      return create(HpkeSuiteIdentifierSchema, {", ...parts.map(p => "        " + p.field + ": " + p.constant + ","), "      });");
    else out.push("      return " + type + "." + id + ";");
  }
  out.push("  }", reject, "};");
  return out;
}

function conversions(groups) {
  const types = families.map(family => family + "Algorithm");
  const out = [...header, "", 'import { create } from "@bufbuild/protobuf";',
    'import { ReallyMeCryptoError } from "../errors.js";', "import type {",
    ...[...groups.keys()].map(type => "  ReallyMe" + type + ","), '} from "./algorithms.js";',
    "import {", ...types.map(type => "  " + type + ","),
    "  HpkeKemId, HpkeKdfId, HpkeAeadId, HpkeSuiteIdentifierSchema, type HpkeSuiteIdentifier,",
    '} from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";'];
  for (const [type, entries] of groups) {
    out.push(...enumConversions(type, entries));
  }
  return out.join("\n") + "\n";
}

function hpkeParameters(metadata, suites, lane = "typescript") {
  const options = metadata.file.find(file => file.name.endsWith("/hpke_constants.proto")).options;
  const modules = options["[reallyme.crypto.contract.v1.constant_registry]"].modules;
  const fields = modules.find(module => module.nativeModule === "hpke").constants;
  const declarations = new Map();
  function width(name) {
    const matches = fields.filter(field => field.nativeName === name + "_LEN");
    const value = Number(matches[0]?.unsignedValue);
    if (matches.length !== 1 || matches[0].unit !== "UNIT_BYTES" || matches[0].nativeType !== "NATIVE_TYPE_USIZE" ||
        !Number.isSafeInteger(value) || value <= 0 || value > 0x7fff_ffff) throw new TypeError("invalid HPKE byte width");
    const symbol = name + "_LENGTH";
    declarations.set(symbol, value);
    return symbol;
  }
  const tag = declarations.get(width("HPKE_AEAD_TAG"));
  const cases = [];
  for (const {id, text, selector, parts} of suites) {
    const curve = /^DHKEM_([A-Z0-9]+)_HKDF_/u.exec(parts[0].id)?.[1];
    if (!curve) throw new TypeError("invalid HPKE key family");
    const prefix = "HPKE_" + curve;
    const publicKey = width(prefix + "_PUBLIC_KEY");
    const privateKey = width(prefix + "_PRIVATE_KEY");
    const sizes = "publicKeyLength: " + declarations.get(publicKey) + ", privateKeyLength: " + declarations.get(privateKey);
    if (lane === "swift") {
      cases.push("    case ." + swiftCase(id) + ":",
        "      return HpkeParameters(ffiId: " + selector + ", " + sizes + ")");
    } else if (lane === "kotlin") {
      cases.push("        ReallyMeHpkeSuite." + id + " ->",
        "            HpkeParameters(" + sizes.replaceAll(": ", " = ") + ")");
    } else {
      cases.push("    case " + JSON.stringify(text) + ":", "      return {", "        id: " + selector + ",",
        "        publicKeyLength: " + publicKey + ",", "        privateKeyLength: " + privateKey + ",", "      };");
    }
  }
  if (lane === "swift") return [...header, "", "struct HpkeParameters: Sendable {",
    "  static let tagLength = " + tag, "  let ffiId: UInt32", "  let publicKeyLength: Int",
    "  let privateKeyLength: Int", "}", "", "extension ReallyMeHpkeSuite {",
    "  var parameters: HpkeParameters {", "    switch self {", ...cases, "    }", "  }", "}", ""].join("\n");
  if (lane === "kotlin") return [...header, "", "package me.really.crypto", "",
    "internal const val HPKE_TAG_LENGTH: Int = " + tag, "",
    "internal class HpkeParameters(val publicKeyLength: Int, val privateKeyLength: Int)", "",
    "internal fun ReallyMeHpkeSuite.parameters(): HpkeParameters =", "    when (this) {",
    ...cases, "    }", ""].join("\n");
  return [...header, "", 'import { ReallyMeCryptoError } from "../errors.js";',
    'import type { ReallyMeHpkeSuite } from "./algorithms.js";', "",
    ...Array.from(declarations, ([symbol, value]) => "export const " + symbol + " = " + value + ";"), "",
    "export type HpkeSuiteConfig = Readonly<{", "  id: number;", "  publicKeyLength: number;",
    "  privateKeyLength: number;", "}>;", "",
    "export const hpkeSuite = (", "  suite: ReallyMeHpkeSuite,",
    '  failure: "invalid-input" | "unsupported-algorithm",', "): HpkeSuiteConfig => {", "  switch (suite) {",
    ...cases, "    default:", "      // Reject unknown JavaScript selectors before wasm-bindgen can truncate them.",
    '      throw new ReallyMeCryptoError(failure);', "  }", "};", ""].join("\n");
}

export function rsaDerEncodings(document) {
  const encodings = values(document, "RsaPublicKeyDerEncoding");
  // The native ABI and WASM accept the DER encoding IDs directly, unlike its hash selectors.
  const entries = document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.enumType ?? []).find(item => item.name === "RsaPublicKeyDerEncoding").value;
  const ids = new Map(entries.map(item => [item.name, item.number]));
  if (encodings.size !== 2 || ids.get(encodings.get("PKCS1")) !== 1 || ids.get(encodings.get("SPKI")) !== 2) {
    throw new TypeError("unexpected RSA encoding");
  }
  return new Map(Array.from(encodings, ([name, member]) => [name, ids.get(member)]));
}

export function algorithmSources(document, metadata, lane) {
  const groups = catalog(document, metadata);
  const parameters = ["swift", "kotlin", "typescript"].includes(lane)
    ? hpkeParameters(metadata, groups.get("HpkeSuite"), lane) : undefined;
  const rsa = () => rsaParameters(document, metadata, groups.get("SignatureAlgorithm"), lane);
  const sw = [...header], kt = [...header, "", "package me.really.crypto"], ts = [...header];
  for (const [type, entries] of groups) {
    const title = "ReallyMe" + type;
    const constant = "REALLYME_" + type.replace(/([a-z])([A-Z])/gu, "$1_$2").toUpperCase() + "S";
    sw.push("", "/// " + type.replace(/([a-z])([A-Z])/gu, "$1 $2") + " identifiers for the package facade.",
      "public enum " + title + ": String, CaseIterable, Sendable {");
    kt.push("", "public enum class " + title + "(public val algorithmName: String) {");
    ts.push("", "export const " + constant + " = [");
    for (const {id, text} of entries) {
      const variant = swiftCase(id);
      const caseLine = "  case " + variant + ' = "' + text + '"';
      sw.push(...(caseLine.length > 100
        ? ["  case " + variant + " =", '    "' + text + '"']
        : [caseLine]));
      const key = id.replace("KMAC_256", "KMAC256");
      if (type === "HpkeSuite") kt.push("    " + key + "(", '        "' + text + '",', "    ),");
      else kt.push("    " + key + '("' + text + '"),');
      ts.push('  "' + text + '",');
    }
    sw.push("}");
    kt.push("}");
    ts.push("] as const;", "", "export type " + title + " = (typeof " + constant + ")[number];");
    if (type === "KdfAlgorithm") {
      for (const [kind, prefix] of [["Pbkdf2", "PBKDF2"], ["Hkdf", "HKDF"], ["JwaConcatKdf", "JWA_CONCAT_KDF"], ["KmacKdf", "KMAC"]]) {
        const subset = entries.filter(e => e.id.startsWith(prefix + "_"));
        if (!subset.length) throw new TypeError("missing SDK KDF family");
        ts.push("", "export type ReallyMe" + kind + "Algorithm = Extract<",
          "  ReallyMeKdfAlgorithm,", "  " + subset.map(e => JSON.stringify(e.text)).join(" | "), ">;");
      }
    }
  }
  const encodings = rsaDerEncodings(document);
  sw.push("", "public enum ReallyMeRsaPublicKeyDerEncoding: UInt32, Sendable {");
  kt.push("", "public enum class ReallyMeRsaPublicKeyDerEncoding {");
  for (const [name, id] of encodings) {
    sw.push("  case " + name.toLowerCase() + " = " + id);
    kt.push("    " + name + ",");
  }
  sw.push("}");
  kt.push("}");
  // Keep key-format identifiers out of the executable provider catalog.
  if (lane === "swift") {
    const keys = [...header, ...multicodecKeys(document, metadata).swift];
    return [rsa(), ["HpkeParameters.swift", parameters], ["Algorithms.swift", sw.join("\n") + "\n"], ["MulticodecKeys.swift", keys.join("\n") + "\n"]];
  }
  if (lane === "kotlin" || lane === "swift-adapters") {
    const result = nativeAdapters(document, groups, publicCodecs(document));
    if (lane === "swift-adapters") return [["ProtoAlgorithmAdapters.swift", result.swift]];
    const keys = [...header, "", "package me.really.crypto", ...multicodecKeys(document, metadata).kotlin];
    return [rsa(), ["HpkeParameters.kt", parameters], ["MulticodecKeys.kt", keys.join("\n") + "\n"], ["Algorithms.kt", kt.join("\n") + "\n"], ["proto/ProtoAlgorithmAdapters.kt", result.kotlin]];
  }
  if (lane === "typescript") return [rsa(), ["pbkdf2.ts", pbkdf2Bindings(document)], ["hpkeParameters.ts", parameters],
    ["algorithms.ts", ts.join("\n") + "\n"], ["protoAlgorithms.ts", conversions(groups)], ["protoIdentifiers.ts", identifiers(document)]];
  return [];
}

// Keep the direct and generic calls on the same provider binding. The digest,
// work-accounting width and exported name all follow the same KDF selector.
function pbkdf2Bindings(document) {
  const methods = [], cases = [], widths = [], digests = [];
  for (const {selector, hash, method} of pbkdf2Suites(document)) {
    const text = display(selector);
    const width = "PBKDF2_" + hash + "_OUTPUT_LENGTH";
    const digest = hash.toLowerCase();
    widths.push(width);
    digests.push(digest);
    methods.push("  " + method + ": bindPbkdf2(" + digest + ", " + width + "),");
    cases.push('    case "' + text + '": return ReallyMePbkdf2.' + method + '(password, salt, iterations, outputLength);');
  }
  return [...header, "", 'import { ' + digests.join(", ") + ' } from "@noble/hashes/sha2.js";',
    'import { ReallyMeCryptoError } from "../errors.js";', 'import { bindPbkdf2 } from "../pbkdf2.js";',
    'import type { SymmetricOperations } from "./operations.js";',
    'import { ' + widths.join(", ") + ' } from "./pbkdf2Limits.js";', "",
    "export const ReallyMePbkdf2 = Object.freeze({", ...methods, "});", "",
    'export const deriveKey: SymmetricOperations["deriveKey"] = (algorithm, password, salt, iterations, outputLength) => {',
    "  switch (algorithm) {", ...cases, '    default: throw new ReallyMeCryptoError("unsupported-algorithm");',
    "  }", "};", ""].join("\n");
}

// Only public multicodecs can enter an SDK public-key identifier. The native
// enum also contains private keys that must fail closed in this adapter.
function identifiers(document) {
  const type = document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.messageType ?? []).find(msg => msg.name === "CryptoAlgorithmIdentifier");
  if (type?.oneofDecl?.length !== 1 || type.oneofDecl[0].name !== "algorithm") throw new TypeError("invalid algorithm selector");
  const branches = ["SignatureAlgorithm", "KeyAgreementAlgorithm", "KemAlgorithm", "HpkeSuite"].map(name => {
    const native = name === "HpkeSuite" ? name + "Identifier" : name;
    const field = type.field.find(item => item.typeName === ".reallyme.crypto.v1." + native);
    if (field?.oneofIndex !== 0 || field.proto3Optional || field.label !== "LABEL_OPTIONAL" ||
        field.type !== (name === "HpkeSuite" ? "TYPE_MESSAGE" : "TYPE_ENUM")) throw new TypeError("invalid identifier branch");
    const method = name[0].toLowerCase() + name.slice(1);
    const key = method.replace(/Algorithm$/u, "");
    if (field.jsonName !== key) throw new TypeError("invalid identifier case");
    return {name, key, method};
  });
  const codecs = publicCodecs(document);
  const lines = [...header, "", 'import { create } from "@bufbuild/protobuf";',
    'import { ReallyMeCryptoError } from "../errors.js";', "import type {",
    ...branches.map(b => "  ReallyMe" + b.name + ","), '} from "./algorithms.js";',
    "import {", ...branches.map(b => "  " + b.method + "FromProto, " + b.method + "ToProto,"),
    '} from "./protoAlgorithms.js";', "import {", "  CryptoAlgorithmIdentifierSchema, MulticodecKeyAlgorithm, type CryptoAlgorithmIdentifier,",
    '} from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";', "", "export type ReallyMeMulticodecKeyAlgorithm =",
    codecs.map(c => '  | "' + c.text + '"').join("\n") + ";"];
  for (const {name, key, method} of branches) {
    lines.push("", "export const " + method + "IdentifierToProto = (", "  value: ReallyMe" + name + ",",
      "): CryptoAlgorithmIdentifier =>", "  create(CryptoAlgorithmIdentifierSchema, {",
      '    algorithm: { case: "' + key + '", value: ' + method + "ToProto(value) },", "  });",
      "", "export const " + method + "FromIdentifier = (", "  value: CryptoAlgorithmIdentifier | undefined,",
      "): ReallyMe" + name + " => {", '  if (value?.algorithm.case !== "' + key + '") {',
      '    throw new ReallyMeCryptoError("invalid-input");', "  }", "  return " + method + "FromProto(value.algorithm.value);", "};");
  }
  lines.push(...enumConversions("MulticodecKeyAlgorithm", codecs));
  return lines.join("\n") + "\n";
}

export function publicCodecs(document) {
  const codecs = [...values(document, "MulticodecKeyAlgorithm").keys()].filter(id => id.endsWith("_PUB"))
    .map(id => ({id, text: id.toLowerCase().replace(/^ml_/u, "ml").replaceAll("_", "-")}));
  if (!codecs.length || new Set(codecs.map(c => c.text)).size !== codecs.length) throw new TypeError("invalid public multicodec selection");
  return codecs;
}

// Crypto's enum numbers identify algorithm choices, not multicodec prefixes.
// Codec owns the unsigned varints. Join by name and retain Codec's public order.
function multicodecKeys(document, metadata) {
  const require = createRequire(new URL("../packages/ts/package.json", import.meta.url));
  const { CodecMulticodecNameSchema } = require("@reallyme/codec/proto");
  const { BinaryWriter } = require("@bufbuild/protobuf/wire");
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const selected = new Map(publicCodecs(document).map(item => [item.id.replace(/^ML_/u, "ML"), item]));
  const seen = new Set(), cases = [], keys = [], members = [];
  for (const {name, number} of CodecMulticodecNameSchema.values) {
    const key = name.replace(/^CODEC_MULTICODEC_NAME_/u, "");
    if (!selected.has(key)) continue;
    const {id, text} = selected.get(key);
    if (!Number.isSafeInteger(number) || number <= 0 || number > 0x7fff_ffff || seen.has(number)) {
      throw new TypeError("invalid public multicodec prefix");
    }
    seen.add(number);
    selected.delete(key);
    const bytes = [...new BinaryWriter().uint32(number).finish()];
    const hex = value => "0x" + value.toString(16).padStart(2, "0");
    const swiftBytes = bytes.map(hex).join(", ");
    const kotlinBytes = bytes.map(value => hex(value) + (value >= 128 ? ".toByte()" : "")).join(", ");
    const family = id.slice(0, -"_PUB".length);
    const displayName = family === "ED448" ? "Ed448" : label(family);
    const size = publicKeySize(modules, family);
    const local = family + "_PUBLIC_KEY";
    const member = swiftCase(local);
    cases.push('  case ' + member + ' = "' + text + '"');
    keys.push({member, algorithmName: JSON.stringify(displayName), prefix: "[" + swiftBytes + "]",
      expectedPublicKeyLength: size ?? "nil"});
    members.push("    " + local + "(", '        "' + text + '",', '        "' + displayName + '",',
      "        byteArrayOf(" + kotlinBytes + "),", "        " + (size ?? "null") + ",", "    ),");
  }
  if (selected.size) throw new TypeError("missing public key in Codec registry");
  // A name or length lookup should not have to build a prefix array.
  const swift = ["", "/// Recognized key identifiers do not imply provider support.",
    "public enum ReallyMeMulticodecKeyAlgorithm: String, CaseIterable, Sendable {", ...cases, "}", "",
    "public enum ReallyMeMulticodec {",
    "  public static let publicKeyAlgorithms = ReallyMeMulticodecKeyAlgorithm.allCases", "",
    "  public static func codecName(for algorithm: ReallyMeMulticodecKeyAlgorithm) -> String {",
    "    algorithm.rawValue", "  }"];
  const kotlin = ["", "public object ReallyMeMulticodec {",
    "    public val publicKeyAlgorithms: List<ReallyMeMulticodecKeyAlgorithm> =",
    "        ReallyMeMulticodecKeyAlgorithm.entries", "",
    "    public fun codecName(algorithm: ReallyMeMulticodecKeyAlgorithm): String = algorithm.codecName"];
  for (const [name, type, jvm] of [["algorithmName", "String", "String"], ["prefix", "[UInt8]", "ByteArray"],
    ["expectedPublicKeyLength", "Int?", "Int?"]]) {
    const signature = "  public static func " + name + "(for algorithm: ReallyMeMulticodecKeyAlgorithm) -> " + type;
    swift.push("", ...(signature.length > 97 ? [signature, "  {"] : [signature + " {"]), "    switch algorithm {",
      ...keys.map(key => "    case ." + key.member + ": " + key[name]), "    }", "  }");
    const declaration = "    public fun " + name + "(algorithm: ReallyMeMulticodecKeyAlgorithm): " + jvm + " =";
    const expression = "algorithm." + name + (name === "prefix" ? "()" : "");
    kotlin.push("", declaration + (declaration.length + 1 + expression.length <= 120 ? " " : "\n        ") + expression);
  }
  kotlin.push("", "    public fun algorithmForCodecName(codecName: String): ReallyMeMulticodecKeyAlgorithm =",
    "        publicKeyAlgorithms.firstOrNull { it.codecName == codecName }",
    "            ?: throw ReallyMeCryptoException.UnsupportedAlgorithm()", "}");
  return {
    swift: [...swift, "}"],
    kotlin: ["", "/** Recognized key identifiers do not imply provider support. */",
      "public enum class ReallyMeMulticodecKeyAlgorithm(", "    public val codecName: String,",
      "    public val algorithmName: String,", "    private val prefixBytes: ByteArray,",
      "    public val expectedPublicKeyLength: Int?,", ") {", ...members, "    ;", "",
      "    public fun prefix(): ByteArray = prefixBytes.copyOf()", "}", ...kotlin],
  };
}

function publicKeySize(modules, family) {
  if (family === "RSA") return undefined;
  const read = byteReader(modules, family);
  if (family === "ED25519") return read("PUBLIC_KEY_LENGTH");
  if (family === "ED448") return read("PUBLIC_KEY_LEN");
  if (/^(?:P[0-9]+|SECP256K1)$/u.test(family)) return read(family + "_PUBLIC_KEY_COMPRESSED_LEN");
  return read(family + "_PUBLIC_KEY_LEN");
}

// Verification profiles bind both PSS hash slots to the selected digest.
// A new profile or mixed MGF1 suite needs an explicit interoperability review.
function rsaParameters(document, metadata, signatures, lane) {
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const bytes = byteReader(modules, "rsa");
  function scalar(module, name, unit, type) {
    const entry = modules.find(item => item.name === module)?.constants.find(field => field.name === name);
    const value = Number(entry?.value);
    if (entry?.unit !== unit || entry.type !== type || !Number.isSafeInteger(value) ||
        value < 1 || value > 0x7fff_ffff) throw new TypeError("invalid RSA parameter " + name);
    return value;
  }
  const der = bytes("RSA_PUBLIC_KEY_DER_MAX_LEN");
  const signature = bytes("RSA_SIGNATURE_MAX_LEN");
  const hashes = values(document, "RsaHashAlgorithm");
  const digestBytes = new Map([["SHA1", 20], ["SHA256", 32], ["SHA384", 48], ["SHA512", 64]]);
  const selectors = new Set();
  const pkcs = [], pss = [];
  for (const [hash, salt] of digestBytes) {
    const selector = scalar("rsa_ffi", "RSA_HASH_" + hash + "_FFI_ID", "UNIT_IDENTIFIER", "u32");
    if (!hashes.has(hash) || selectors.has(selector)) throw new TypeError("invalid RSA digest registry");
    selectors.add(selector);
    const jca = hash.replace("SHA", "SHA-");
    function profile(id) {
      const entry = signatures.find(item => item.id === id);
      if (!entry) throw new TypeError("missing RSA verification profile " + id);
      if (lane === "swift") return "    case ." + swiftCase(id) + ":";
      if (lane === "kotlin") return "        ReallyMeSignatureAlgorithm." + id + " ->";
      return '    case "' + entry.text + '":';
    }
    const first = profile("RSA_PKCS1V15_" + hash);
    const second = profile("RSA_PSS_" + hash + "_MGF1_" + hash);
    if (lane === "kotlin") {
      pkcs.push(first, '            RsaPkcs1v15Suite("' + hash + 'withRSA")');
      pss.push(second, '            RsaPssSuite("' + jca + '", "' + jca + '", ' + salt + ')');
    } else if (lane === "swift") {
      pkcs.push(first, "      return RsaPkcs1v15Suite(hashSuite: " + selector + ")");
      pss.push(second, "      return RsaPssSuite(messageHashSuite: " + selector +
        ", mgf1HashSuite: " + selector + ", saltLength: " + salt + ")");
    } else {
      pkcs.push(first, "      return { hashSuite: " + selector + " };");
      pss.push(second, "      return { messageHashSuite: " + selector +
        ", mgf1HashSuite: " + selector + ", saltLength: " + salt + " };");
    }
  }
  if (hashes.size !== selectors.size || signatures.filter(item => item.id.startsWith("RSA_")).length !== selectors.size * 2) {
    throw new TypeError("unreviewed RSA verification profile");
  }
  const out = [...header, ""];
  if (lane === "kotlin") {
    out.push("package me.really.crypto", "", "internal object RsaLimits {",
      "    const val PUBLIC_KEY_DER_MAX_LENGTH: Int = " + der, "    const val SIGNATURE_MAX_LENGTH: Int = " + signature);
    for (const kind of ["MODULUS", "EXPONENT"]) {
      for (const limit of ["MIN", "MAX"]) {
        const key = limit + "_" + kind + "_BITS";
        out.push("    const val " + key + ": Int = " + scalar("rsa", "RSA_" + key, "UNIT_BITS", "usize"));
      }
    }
    out.push("}", "", "internal data class RsaPkcs1v15Suite(val signatureAlgorithm: String)", "",
      "internal data class RsaPssSuite(val digestAlgorithm: String, val mgf1DigestAlgorithm: String, val saltLength: Int)");
  } else if (lane === "swift") {
    out.push("struct RsaPkcs1v15Suite {", "  let hashSuite: UInt32", "}", "",
      "struct RsaPssSuite {", "  let messageHashSuite: UInt32", "  let mgf1HashSuite: UInt32", "  let saltLength: Int", "}",
      "", "extension ReallyMeRustCAbiRsa {");
  } else {
    out.push('import { ReallyMeCryptoError } from "../errors.js";', 'import type { ReallyMeSignatureAlgorithm } from "./algorithms.js";', "",
      "export const RSA_PUBLIC_KEY_DER_MAX_LENGTH = " + der + ";", "export const RSA_SIGNATURE_MAX_LENGTH = " + signature + ";", "",
      "type RsaSuite = Readonly<{ hashSuite: number } |",
      "  { messageHashSuite: number; mgf1HashSuite: number; saltLength: number }>;", "",
      "export function rsaSuite(algorithm: ReallyMeSignatureAlgorithm): RsaSuite {",
      "  switch (algorithm) {", ...pkcs, ...pss,
      '    default: throw new ReallyMeCryptoError("unsupported-algorithm");', "  }", "}");
    return ["rsaParameters.ts", out.join("\n") + "\n"];
  }
  for (const [method, type, cases] of [["pkcs1v15Suite", "RsaPkcs1v15Suite", pkcs], ["pssSuite", "RsaPssSuite", pss]]) {
    if (lane === "kotlin") out.push("", "internal fun " + method + "(algorithm: ReallyMeSignatureAlgorithm): " + type + "? =",
      "    when (algorithm) {", ...cases, "        else -> null", "    }");
    else if (lane === "swift") out.push("", "  func " + method + "(for algorithm: ReallyMeSignatureAlgorithm) -> " + type + "? {",
      "    switch algorithm {", ...cases, "    default:", "      return nil", "    }", "  }");
  }
  if (lane === "swift") out.push("}");
  return [lane === "swift" ? "RsaParameters.swift" : "RsaParameters.kt", out.join("\n") + "\n"];
}
