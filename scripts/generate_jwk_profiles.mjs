// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readDescriptor } from "./generate_descriptor_reader.mjs";
import { format, header } from "./generate_rust_views.mjs";
import { execFileSync } from "node:child_process";
import { family, label, nativeName, values } from "./generate_algorithm_views.mjs";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";

// SDK options import the real key enum without adding development-only
// metadata to the published protobuf modules.
export function sdkDescriptor() {
  const config = `version: v2
modules:
  - path: contracts/sdk
  - path: crates/proto/proto
`;
  return readDescriptor(execFileSync("buf", [
    "build", "--config", config, "--exclude-source-info", "--as-file-descriptor-set", "-o", "-#format=json",
  ], { cwd: new URL("../", import.meta.url), timeout: 30000, maxBuffer: 16_777_216 }));
}

export function jwkProfiles(document, metadata) {
  const registry = metadata.file.find(file => file.name === "reallyme/crypto/sdk/v1/jwk.proto");
  const entries = registry?.options?.["[reallyme.crypto.sdk.v1.jwk_profile]"];
  if (!entries?.length) throw new TypeError("missing SDK JWK profiles");
  const constants = parseContractConstantsDescriptor(metadata).modules;
  const keys = values(document, "KeyAlgorithm");
  const signatures = family(document, "SignatureAlgorithm", keys.keys());
  const agreements = family(document, "KeyAgreementAlgorithm", keys.keys());
  const kems = family(document, "KemAlgorithm", keys.keys());
  const seen = new Set();
  return entries.map(({key, joseAlgorithm}) => {
    const id = key.replace(/^KEY_ALGORITHM_/u, "");
    if (keys.get(id) !== key || seen.has(id)) throw new TypeError("unknown or duplicate JWK algorithm");
    seen.add(id);
    const kty = /^(ED25519|X25519)$/u.test(id) ? "OKP" :
      /^(P256|SECP256K1)$/u.test(id) ? "EC" : "AKP";
    if (kty === "AKP" ? joseAlgorithm !== undefined : !/^[A-Za-z0-9-]+$/u.test(joseAlgorithm ?? "")) {
      throw new TypeError("invalid JWK algorithm spelling");
    }
    const use = signatures.has(id) ? "sig" : "enc";
    if (use === "enc" && !agreements.has(id) && !kems.has(id)) throw new TypeError("unknown JWK key use");
    const module = id.startsWith("SLH_DSA_") ? "slh_dsa" : id.startsWith("X_WING_") ? "x_wing" : id.toLowerCase();
    const width = id === "ED25519" ? "PUBLIC_KEY_LENGTH" : id + (kty === "EC" ? "_PUBLIC_KEY_COMPRESSED_LEN" : "_PUBLIC_KEY_LEN");
    const field = constants.find(item => item.name === module)?.constants.find(item => item.name === width);
    const length = Number(field?.value);
    if (field?.type !== "usize" || field.unit !== "UNIT_BYTES" || !Number.isSafeInteger(length) || length < 1) {
      throw new TypeError("invalid JWK public key width");
    }
    const name = label(id);
    const swift = nativeName(id).replace(/^./u, letter => letter.toLowerCase());
    const type = use === "sig" ? "SignatureAlgorithm" : agreements.has(id) ? "KeyAgreementAlgorithm" : "KemAlgorithm";
    const member = signatures.get(id) ?? agreements.get(id) ?? kems.get(id);
    return {id, name, swift, type, member, alg: joseAlgorithm ?? name, kty, use, length};
  });
}

export function profileSources(profiles) {
  const swift = ["public enum ReallyMeJwkAlgorithm: String, Sendable {"];
  const kotlin = ["public enum class ReallyMeJwkAlgorithm(public val algorithmName: String) {"];
  const ts = ["export type ReallyMeJwkAlgorithm ="];
  for (const {id, swift: variant, name} of profiles) {
    swift.push('  case ' + variant + ' = "' + name + '"');
    kotlin.push('    ' + id + '("' + name + '"),');
    ts.push('  | "' + name + '"');
  }
  swift.push("", "  package var publicKeyLength: Int { spec.publicKeyLength }", "", "  var spec: ReallyMeJwkSpec {", "    switch self {");
  kotlin.push("}", "", "internal val ReallyMeJwkAlgorithm.spec: ReallyMeJwkSpec",
    "    get() =", "        when (this) {");
  ts[ts.length - 1] += ";";
  ts.push("", "export type JwkSpec = Readonly<{", "  name: ReallyMeJwkAlgorithm;", "  alg: string;",
    "  crv?: ReallyMeJwkAlgorithm;", '  kty: "AKP" | "EC" | "OKP";', "  publicKeyLength: number;", "  encodedMemberLength: number;",
    '  use: "enc" | "sig";', "}>;", "", "export function findJwkSpec(name: string): JwkSpec | undefined {", "  switch (name) {");
  for (const {id, name, swift: variant, alg, kty, use, length} of profiles) {
    // EC coordinates omit the compressed SEC1 prefix. Other families
    // encode the entire key. Base64url uses six bits per character, unpadded.
    const octets = kty === "EC" ? length - 1 : length;
    if (!Number.isSafeInteger(octets) || octets <= 0 || octets > 0x7fff_ffff) throw new TypeError("invalid JWK key width");
    const encoded = Math.ceil(octets * 8 / 6);
    const curve = kty !== "AKP";
    const args = '"' + alg + '", ';
    const tail = '"' + kty + '", "' + use + '", ' + length;
    swift.push("    case ." + variant + ":", "      return ReallyMeJwkSpec(",
      "        alg: " + args + "crv: " + (curve ? "rawValue" : "nil") + ', kty: "' + kty + '", keyUse: "' + use + '",',
      "        publicKeyLength: " + length + ", encodedMemberLength: " + encoded + ")");
    kotlin.push("            ReallyMeJwkAlgorithm." + id + " ->",
      "                ReallyMeJwkSpec(" + args + (curve ? "algorithmName" : "null") + ", " + tail + ", " + encoded + ")");
    ts.push('    case "' + name + '":',
      '      return { name, alg: ' + args + (curve ? "crv: name, " : "") + 'kty: "' + kty + '", publicKeyLength: ' + length + ', encodedMemberLength: ' + encoded + ', use: "' + use + '" };');
  }
  swift.push("    }", "  }", "}", "", "struct ReallyMeJwkSpec {", "  let alg: String", "  let crv: String?",
    "  let kty: String", "  let keyUse: String", "  let publicKeyLength: Int", "  let encodedMemberLength: Int", "}");
  kotlin.push("        }", "", "internal data class ReallyMeJwkSpec(", "    val alg: String,", "    val crv: String?,",
    "    val kty: String,", "    val keyUse: String,", "    val publicKeyLength: Int,", "    val encodedMemberLength: Int,", ")");
  ts.push("    default:", "      return undefined;", "  }", "}");
  return {swift: swift.join("\n"), kotlin: kotlin.join("\n"), ts: ts.join("\n")};
}

// These schema labels are Rust string literals. Reject anything that would
// require escaping rather than applying a different language's escape rules.
function rustLabel(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9-]+$/u.test(value)) {
    throw new TypeError("invalid Rust JWK label");
  }
  return '"' + value + '"';
}

// Rust admits every pure SLH-DSA parameter set on input. The narrower
// SDK profile controls which encoders exist, independently of admission.
export function rustAdmissionProfiles(document, profiles) {
  const pure = [...values(document, "KeyAlgorithm").keys()].filter(id => id.startsWith("SLH_DSA_"));
  if (pure.length !== 12 || pure.some(id => !/^SLH_DSA_(SHA2|SHAKE)_(128|192|256)[SF]$/u.test(id))) {
    throw new TypeError("review SLH-DSA JWK admission");
  }
  const shapes = {EC: "Ec", OKP: "Okp", AKP: "Akp"};
  const identify = ["fn profile(value: KeyAlgorithm) -> Option<(Shape, &'static str, &'static str)> { match value {"];
  const inverse = ["fn selector(shape: Shape, label: &str) -> Option<KeyAlgorithm> { match (shape, label) {"];
  const readers = [];
  for (const [kind, shape] of Object.entries(shapes)) {
    const akp = kind === "AKP";
    const result = akp ? "usize" : "&'static str";
    readers.push("fn " + kind.toLowerCase() + "_profile(label: &str) -> Option<(" + result + ", &'static str)> { match label {");
    for (const {id, name, alg, use, length, kty} of profiles) {
      if (kty !== kind || pure.includes(id)) continue;
      const key = "KeyAlgorithm::KEY_ALGORITHM_" + id;
      const curve = akp ? '""' : rustLabel(name);
      identify.push(key + " => Some((Shape::" + shape + ", " + curve + ", " + rustLabel(alg) + ")),");
      inverse.push("(Shape::" + shape + ", " + rustLabel(akp ? alg : name) + ") => Some(" + key + "),");
      readers.push(rustLabel(akp ? alg : name) + " => Some((" + (akp ? length : rustLabel(alg)) +
        ", " + rustLabel(use) + ")),");
    }
    readers.push("_ => None, }}");
  }
  const slh = ["pub(crate) fn slh_dsa_algorithm(label: &str) -> Option<Algorithm> { match label {"];
  for (const id of pure) {
    slh.push(rustLabel(label(id)) + " => Some(Algorithm::" + nativeName(id) + "),");
  }
  return new Map([
    ["key_profiles.rs", readers],
    ["key_identity.rs", [...identify, "_ => None, }}", ...inverse, "_ => None, }}"]],
    ["slh_identity.rs", [...slh, "_ => None, }}"]],
  ]);
}

// Move owned fields into the generic family without copying correlating
// metadata. The specialization determines the canonical family and curve.
export function rustSpecialization(name, native, members, profiles) {
  const profile = profiles.find(item => nativeName(item.id) + "Jwk" === name);
  if (!profile) throw new TypeError("missing specialized JWK profile " + name);
  const fields = members.map(({key}) => {
    if (key === "kty" || key === "crv") {
      return key + ": " + rustLabel(key === "kty" ? profile.kty : profile.name) + ".to_owned(),";
    }
    return key + ": core::mem::take(&mut source." + key + "),";
  });
  return ["impl From<" + name + "> for " + native + " {",
    "fn from(mut source: " + name + ") -> Self { Self {", ...fields, "}}}"];
}

// Both directions use the same family projection. Optional metadata on input
// becomes explicit when the SDK emits a canonical public document.
export function sdkMemberLookup(lists, swift) {
  const sets = lists.map(([name, members]) => swift
    ? "  private static let " + name + ": Set<String> = [" + members + "]"
    : "    private val " + name + ": Set<String> = setOf(" + members + ")");
  const cases = lists.map(([name]) => swift
    ? '    case "' + name.toUpperCase() + '": return ' + name
    : '            "' + name.toUpperCase() + '" -> ' + name);
  const lookup = swift
    ? ["  static func members(for family: String) throws(ReallyMeCryptoError) -> Set<String> {",
      "    switch family {", ...cases, "    default: throw .unsupportedAlgorithm", "    }", "  }"]
    : ["    fun members(family: String): Set<String> =", "        when (family) {", ...cases,
      "            else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()", "        }"];
  return [...sets, "", ...lookup].join("\n");
}

export function jwkStem(id) {
  return (id.startsWith("ML_") ? id.replaceAll("_", "") : id).toLowerCase();
}

const specialized = new Map([
  ["ED25519", "Ed25519Jwk"], ["X25519", "X25519Jwk"],
  ["ML_DSA_87", "MlDsa87Jwk"], ["ML_KEM_1024", "MlKem1024Jwk"],
]);

export function jwkEncoder(id, kty) {
  const stem = jwkStem(id);
  const native = specialized.get(id) ?? (kty === "EC" ? "EcJwk" : "AkpJwk");
  const module = native === "AkpJwk" ? "pq" : stem;
  return { stem, native, module, specialized: specialized.has(id) };
}

// Both crate roots must expose exactly the encoder pairs admitted by the
// same profile registry, even if a dependency adds unrelated entry points.
export function jwkExports(profiles, facade) {
  const lines = [...header, "// source: reallyme/crypto/sdk/v1/jwk.proto"];
  for (const { id, kty } of profiles) {
    const { stem, module } = jwkEncoder(id, kty);
    const name = stem + "_public_key_to_jwk";
    const owner = facade ? "envelopes_jwk" : module;
    lines.push("pub use " + owner + "::{" + name + ", " + name + "_jcs};");
  }
  return format(lines);
}
