// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { bufferProjections, hashProfiles, slhOperations } from "./generate_buffer_bindings.mjs";
import { label, values } from "./generate_algorithm_views.mjs";
import { display, rsaDerEncodings } from "./generate_sdk_algorithms.mjs";
import { header } from "./generate_rust_views.mjs";
import { responseTransports, sdkOperations, sdkProvider } from "./generate_sdk_operations.mjs";

// Narrow the selector to the family admitted by each KDF operation. The
// generated unions in algorithms.ts are subsets of the protobuf enum.
function parameter(key, type) {
  if (type === "ReallyMeKdfAlgorithm") {
    const selector = {
      hkdf_derive: "ReallyMeHkdfAlgorithm",
      kdf_derive_key: "ReallyMePbkdf2Algorithm",
      jwa_concat_kdf_sha256_derive: "ReallyMeJwaConcatKdfAlgorithm",
      kmac256_derive: "ReallyMeKmacKdfAlgorithm",
    }[key];
    if (!selector) throw new TypeError("missing KDF selector projection");
    return selector;
  }
  if (type === "bytes") return "Uint8Array";
  if (type === "uint32" || type === "length") return "number";
  return type;
}

export function typescriptFacade(document) {
  const encodings = rsaDerEncodings(document);
  const algorithms = new Set();
  const models = new Set();
  const transports = responseTransports(document);
  const exports = new Map(transports.map(([name]) => [name, "symmetric"]));
  const symmetric = transports.map(([method, input]) =>
    "  " + method + ": (" + input + ": Uint8Array) => Uint8Array;");
  const asymmetric = [];
  const providers = new Set(["...bindOperationResponses(resolveWasmProvider)"]);
  const bindings = [];
  for (const {name, key, params, family, result} of sdkOperations(document)) {
    const target = ["Signature", "KeyAgreement", "Kem", "Hpke"].includes(family) ? asymmetric : symmetric;
    if (target === symmetric) providers.add(symmetricBinding(key, name, family));
    const args = params.map(([field, type]) => {
      const selected = parameter(key, type);
      if (field === "algorithm" || field === "suite") algorithms.add(selected);
      return field + ": " + selected;
    });
    const output = result === "bytes" ? "Uint8Array" : result;
    if (key === "kdf_derive_key") {
      // A bound digest consumes the selector. Keep the rest of the provider
      // signature identical to the generic operation, including its result.
      bindings.push("export type Pbkdf2Derive = (" + args.slice(1).join(", ") + ") => " + output + ";", "");
    }
    if (output.startsWith("ReallyMe")) models.add(output);
    const method = key === "rsa_verify" ? "verifyRsa" : name;
    if (exports.has(method)) throw new TypeError("duplicate facade method");
    exports.set(method, target === symmetric ? "symmetric" : "asymmetric");
    target.push("  " + method + ": (" + args.join(", ") + ") => " + output + ";");
  }
  const operations = [...header, "",
    'import type { Argon2idKdfVersion } from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";',
    'import type { ' + [...algorithms].sort().join(", ") + ' } from "./algorithms.js";',
    'import type { ' + [...models].sort().join(", ") + ' } from "./sdk-models.js";', "",
    "export const rsaDerEncodings = Object.freeze({",
    ...Array.from(encodings, ([name, id]) => "  " + name + ": " + id + ","),
    "});",
    "export type ReallyMeRsaPublicKeyDerEncoding = keyof typeof rsaDerEncodings;", "",
    ...bindings,
    "export type SymmetricOperations = Readonly<{", ...symmetric, "}>;", "",
    "export type AsymmetricOperations = Readonly<{", ...asymmetric, "}>;", "",
    "export type ReallyMeCryptoFacade = SymmetricOperations & AsymmetricOperations;", "",
  ].join("\n");
  // Structural typing permits extra implementation members. Project only
  // reviewed operations, including on the default singleton.
  const facade = [...header, "",
    'import type { ReallyMeCryptoFacade } from "./operations.js";',
    'import type { ReallyMeWasmProvider } from "./wasmProviderBindings.js";',
    'import { createReallyMeAsymmetricFacade } from "./cryptoFacadeAsymmetric.js";',
    'import { createReallyMeSymmetricFacade } from "./cryptoFacadeSymmetric.js";',
    'import { configuredProviderResolver } from "../cryptoFacade.js";',
    'import { requireReallyMeWasmProvider, wasmHost } from "../wasmProvider.js";', "",
    "/** Bind an initialized package module without changing the global provider. */",
    "export const createReallyMeWasmProvider: (module: unknown) => ReallyMeWasmProvider = wasmHost.createReallyMeWasmProvider;",
    "/** Install the package provider once. Invalid modules leave the slot available. */",
    "export const installReallyMeWasmProvider: (module: unknown) => void = wasmHost.installReallyMeWasmProvider;", "",
    "export type ReallyMeCryptoProviders = Readonly<{ wasmProvider?: ReallyMeWasmProvider }>;", "",
    "export function createReallyMeCryptoFacade(resolveWasmProvider: () => ReallyMeWasmProvider): ReallyMeCryptoFacade {",
    "  const symmetric = createReallyMeSymmetricFacade(resolveWasmProvider);",
    "  const asymmetric = createReallyMeAsymmetricFacade(resolveWasmProvider);",
    "  return Object.freeze({",
    ...Array.from(exports, ([method, owner]) => "    " + method + ": " + owner + "." + method + ","),
    "  });", "}", "",
    "/** Create an isolated facade. Missing providers fail closed when required. */",
    "export function createReallyMeCrypto(providers: ReallyMeCryptoProviders = {}): ReallyMeCryptoFacade {",
    "  return createReallyMeCryptoFacade(configuredProviderResolver(providers));", "}", "",
    "/** Operations backed by the installed provider when required. */",
    "export const ReallyMeCrypto = createReallyMeCryptoFacade(requireReallyMeWasmProvider);", "",
  ].join("\n");
  return new Map([["operations.ts", operations], ["cryptoFacade.ts", facade],
    ["cryptoFacadeSymmetric.ts", symmetricFacade(providers)],
    ["cryptoFacadeAsymmetric.ts", asymmetricFacade(document)]]);
}

function symmetricBinding(key, name, family) {
  if (family === "Aead" || family === "KeyWrap") return "...bind" + family + "(resolveWasmProvider)";
  if (family === "Mac") return name + ": ReallyMeHmac." + name;
  if (key === "hkdf_derive") return name + ": ReallyMeHkdf." + name;
  if (key === "argon2id_derive") return name + ": bindArgon2id(resolveWasmProvider)";
  if (key === "kmac256_derive") return name + ": bindKmac(resolveWasmProvider)";
  if (["hash", "kdf_derive_key", "jwa_concat_kdf_sha256_derive"].includes(key)) return name;
  throw new TypeError("unreviewed symmetric provider " + key);
}

function symmetricFacade(providers) {
  return [...header, "",
    'import type { SymmetricOperations } from "./operations.js";',
    'import type { ReallyMeWasmProvider } from "./wasmProviderBindings.js";',
    'import { bindAead } from "./aead.js";',
    'import { bindArgon2id } from "./argon2id.js";',
    'import { hash } from "./digest.js";',
    'import { ReallyMeHkdf } from "../hkdf.js";',
    'import { ReallyMeHmac } from "../hmac.js";',
    'import { deriveJwaConcatKdfSha256 } from "./jwaConcatKdf.js";',
    'import { bindKeyWrap } from "./keyWrap.js";',
    'import { bindKmac } from "./kmac.js";',
    'import { bindOperationResponses } from "./operationResponse.js";',
    'import { deriveKey } from "./pbkdf2.js";', "",
    "export const createReallyMeSymmetricFacade = (",
    "  resolveWasmProvider: () => ReallyMeWasmProvider,",
    "): SymmetricOperations => ({",
    ...Array.from(providers, binding => "  " + binding + ","), "});", ""].join("\n");
}

// Use the same reviewed selector pairs as Kotlin. Unsupported requests must
// fail before looking up the installed provider, even for untyped JS callers.
function asymmetricFacade(document) {
  const lines = [...header, "",
    'import type { AsymmetricOperations } from "./operations.js";',
    'import { ReallyMeBip340Schnorr } from "./bip340Schnorr.js";',
    'import { ReallyMeEd25519, ReallyMeSecp256k1, ReallyMeX25519 } from "./identityProviders.js";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import { bindAsymmetricProvider } from "./asymmetricProvider.js";',
    'import { kemApi, postQuantumSignatureApi, ReallyMeMlDsa } from "./latticeApi.js";',
    'import { ReallyMeP256Ecdh, ReallyMeP384Ecdh, ReallyMeP521Ecdh } from "./primeAgreement.js";',
    'import { ReallyMeP256Ecdsa, ReallyMeP384Ecdsa, ReallyMeP521Ecdsa } from "./primeSignature.js";',
    'import type { ReallyMeWasmProvider } from "../wasmProvider.js";',
    "", "export const createReallyMeAsymmetricFacade = (",
    "  resolveWasmProvider: () => ReallyMeWasmProvider,", "): AsymmetricOperations => ({"];
  for (const { name, key, family, params } of sdkOperations(document)) {
    if (!["Signature", "KeyAgreement", "Kem"].includes(family) || key === "rsa_verify") continue;
    const args = params.map(([field]) => field);
    const inputs = args.join(", ");
    const method = name.replace(/(?:Kem|KeyAgreement)KeyPair$/u, "KeyPair");
    if (key === "signature_derive_key_pair") {
      lines.push("  // Import a high-entropy secret only. Use generateKeyPair for fresh keys.");
    }
    lines.push("  " + name + "(" + inputs + ") {");
    if (key === "bip340_schnorr_sign") {
      lines.push("    return ReallyMeBip340Schnorr.sign(" + inputs + ");");
    } else if (family === "Kem") {
      lines.push("    return kemApi(algorithm)." + method + "WithProvider(resolveWasmProvider(), " + inputs + ");");
    } else {
      lines.push("    switch (algorithm) {");
      for (const id of values(document, family + "Algorithm").keys()) {
        const owner = sdkProvider(family, id, name);
        if (!owner || owner === "MlDsa" || owner === "SlhDsa") continue;
        lines.push('      case "' + display(id) + '":',
          "        return ReallyMe" + owner + "." + method + "(" + args.slice(1).join(", ") + ");");
      }
      lines.push("      default:");
      if (family === "KeyAgreement") {
        lines.push('        throw new ReallyMeCryptoError("unsupported-algorithm");');
      } else {
        const derive = key === "signature_derive_key_pair";
        if (derive) lines.push("        // SLH-DSA requires three independent seed components.",
          "        if (postQuantumSignatureApi(algorithm) !== ReallyMeMlDsa) {",
          '          throw new ReallyMeCryptoError("unsupported-algorithm");', "        }");
        const api = derive ? "ReallyMeMlDsa" : "postQuantumSignatureApi(algorithm)";
        lines.push("        return " + api + "." + method + "WithProvider(resolveWasmProvider(), " + inputs + ");");
      }
      lines.push("    }");
    }
    lines.push("  },", "");
  }
  return [...lines, "  ...bindAsymmetricProvider(resolveWasmProvider),", "});", ""].join("\n");
}

// Both entry points use the same provider trust and memory checks. Only the
// selected WASM export distinguishes ProtoJSON input from protobuf bytes.
export function typescriptResponses(document) {
  const transports = responseTransports(document);
  const names = transports.map(([method]) => JSON.stringify(method)).join(" | ");
  const lines = [...header, "",
    'import { ensureByteArray, readIndependentProviderBytesInRange } from "../validateBytes.js";',
    'import { requireReallyMeWasmProvider, requireTrustedReallyMeWasmProvider, type ReallyMeWasmProvider } from "../wasmProvider.js";',
    'import type { SymmetricOperations } from "./operations.js";',
    'import { MAX_CRYPTO_OPERATION_RESPONSE_BYTES } from "./wireLimits.js";', "",
    'type Responses = Pick<SymmetricOperations, ' + names + '>;', "",
    `export function bindOperationResponses(resolve: () => ReallyMeWasmProvider): Responses {
  // Reject invalid views before resolving a provider. Only the schema-selected
  // transports may receive the request and their results must own storage.
  function execute(method: keyof Responses, request: Uint8Array): Uint8Array {
    ensureByteArray(request);
    const provider = requireTrustedReallyMeWasmProvider(resolve());
    return readIndependentProviderBytesInRange(
      provider[method](request),
      1,
      MAX_CRYPTO_OPERATION_RESPONSE_BYTES,
      [request],
    );
  }

  return {`];
  for (const [method, input] of transports) {
    lines.push(`    ${method}: (${input}) => execute("${method}", ${input}),`);
  }
  lines.push("  };", "}", "", "const operations = bindOperationResponses(requireReallyMeWasmProvider);");
  for (const [method, input] of transports) {
    const format = input === "requestJson" ? "permitted non-secret ProtoJSON" : "binary protobuf";
    lines.push("", "/** Execute one " + format + " request and return a binary CryptoOperationResponse. */",
      "export const " + method + " = operations." + method + ";");
  }
  return [...lines, ""].join("\n");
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
    'import { ReallyMeCryptoError } from "../errors.js";',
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
  // Resolve the family before requesting a provider, including for plain JS
  // callers that can supply identifiers outside the generated union.
  for (const [selector, type, families] of [
    ["kemApi", "KemAlgorithm", { ML_KEM: "MlKem", X_WING: "XWing" }],
    ["postQuantumSignatureApi", "SignatureAlgorithm", { ML_DSA: "MlDsa", SLH_DSA: "SlhDsa" }],
  ]) {
    const result = Object.values(families).map(family => "typeof ReallyMe" + family).join(" | ");
    lines.push("", "export function " + selector + "(algorithm: ReallyMe" + type + "): " + result + " {",
      "  switch (algorithm) {");
    for (const id of values(document, type).keys()) {
      const match = Object.entries(families).find(([prefix]) => id.startsWith(prefix + "_"));
      if (!match) {
        if (type === "SignatureAlgorithm") continue; // Classical algorithms use separate native providers.
        throw new TypeError("unreviewed KEM facade provider");
      }
      lines.push('    case "' + label(id) + '": return ReallyMe' + match[1] + ';');
    }
    lines.push('    default: throw new ReallyMeCryptoError("unsupported-algorithm");', "  }", "}");
  }
  return lines.join("\n") + "\n";
}

// Bind all three entry paths to one provider implementation per operation.
// Explicit providers must be authenticated even if their inputs are malformed.
export function asymmetricProvider(document) {
  const operations = new Map(sdkOperations(document).map(op => [op.key, op]));
  const groups = [
    ["Hpke", [["hpke_seal", "sealBase"], ["hpke_open", "openBase"]]],
    ["Rsa", [["rsa_verify", "verify"]]],
  ];
  const lines = [...header, "",
    'import { hpkeOperations } from "../hpke.js";',
    'import { verifyRsa } from "../rsa.js";',
    'import { requireReallyMeWasmProvider, requireTrustedReallyMeWasmProvider, type ReallyMeWasmProvider } from "../wasmProvider.js";',
    'import type { AsymmetricOperations } from "./operations.js";',
    'import { MAX_CRYPTO_PROTO_MESSAGE_BYTES } from "./wireLimits.js";', "",
    "// HPKE info uses the package resource limit, independent of the KEM.",
    "export const HPKE_INFO_MAX_LENGTH = MAX_CRYPTO_PROTO_MESSAGE_BYTES;", ""];
  const methods = [];
  const bound = [];
  for (const [group, names] of groups) {
    if (group === "Rsa") lines.push("/** Verification only, for document interoperability. */");
    lines.push("export const ReallyMe" + group + " = Object.freeze({");
    for (const [key, direct] of names) {
      const op = operations.get(key);
      if (!op || op.family !== (group === "Rsa" ? "Signature" : group)) throw new TypeError("missing " + key);
      const name = group === "Rsa" ? "verifyRsa" : op.name;
      const signature = 'AsymmetricOperations["' + name + '"]';
      const call = (resolve, failure) => (group === "Rsa" ? "verifyRsa(" + resolve :
        "hpkeOperations." + name + "(" + resolve + ", " + JSON.stringify(failure)) + ", ...args)";
      methods.push(JSON.stringify(name));
      bound.push("    " + name + ": (...args) => " + call("resolve", "unsupported-algorithm") + ",");
      lines.push("  " + direct + "(...args: Parameters<" + signature + ">): ReturnType<" + signature + "> {",
        "    return " + call("requireReallyMeWasmProvider", "invalid-input") + ";", "  },",
        "  " + direct + "WithProvider(provider: ReallyMeWasmProvider, ...args: Parameters<" + signature + ">): ReturnType<" + signature + "> {",
        "    requireTrustedReallyMeWasmProvider(provider);",
        "    return " + call("() => provider", "invalid-input") + ";", "  },");
    }
    lines.push("});", "");
  }
  lines.push("export function bindAsymmetricProvider(provider: () => ReallyMeWasmProvider):",
    "  Pick<AsymmetricOperations, " + methods.join(" | ") + "> {",
    "  const resolve = (): ReallyMeWasmProvider => requireTrustedReallyMeWasmProvider(provider());",
    "  return {", ...bound, "  };", "}", "");
  return lines.join("\n");
}

// HMAC and HKDF use the same reviewed SHA-2 providers. A new selector
// requires a matching hash and tag width before it can reach the backend.
export function sha2Providers(document, readWidth) {
  const macs = values(document, "MacAlgorithm");
  const kdfs = new Set([...values(document, "KdfAlgorithm").keys()].filter(key => key.startsWith("HKDF_")));
  const profiles = hashProfiles(document).filter(({family}) => family === "sha2").map(({key}) => {
    const hash = key.replace("SHA2_", "SHA");
    const mac = "HMAC_" + hash, kdf = "HKDF_" + hash;
    if (!macs.delete(mac) || !kdfs.delete(kdf)) throw new TypeError("missing SHA-2 provider selector");
    const width = mac + "_TAG_LENGTH";
    if (readWidth(width) * 8 !== Number(hash.slice(3))) throw new TypeError("inconsistent SHA-2 provider width");
    return {hash: hash.toLowerCase(), width, mac: label(mac), kdf: label(kdf)};
  });
  if (macs.size || kdfs.size) throw new TypeError("unreviewed SHA-2 provider selector");
  const hashes = profiles.map(item => item.hash);
  const lines = [...header, "",
    'import { ' + hashes.join(", ") + ' } from "@noble/hashes/sha2.js";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import type { ReallyMeHkdfAlgorithm, ReallyMeMacAlgorithm } from "./algorithms.js";',
    'import { ' + profiles.map(item => item.width).join(", ") + ' } from "./primitiveWidths.js";',
    "", "type Digest = " + hashes.map(hash => "typeof " + hash).join(" | ") + ";",
    "", "function checked(hash: Digest, width: number): Digest {",
    '  if (hash.outputLen !== width) throw new ReallyMeCryptoError("provider-failure");',
    "  return hash;", "}"];
  for (const [family, type] of [["mac", "Mac"], ["kdf", "Hkdf"]]) {
    lines.push("", "export function select" + type + "Digest(algorithm: ReallyMe" + type + "Algorithm): Digest {",
      "  switch (algorithm) {",
      ...profiles.map(item => '    case "' + item[family] + '": return checked(' + item.hash + ", " + item.width + ");"),
      '    default: throw new ReallyMeCryptoError("unsupported-algorithm");', "  }", "}");
  }
  return [...lines, ""].join("\n");
}

export function capabilityAdapters(item, set, identifier, family, support, names, rust) {
  const lines = ["// Read each supplied field once. Even an SDK error thrown by a caller's getter",
    "// is untrusted and must not determine the reported status.",
    "// Every repeated entry has framing and UTF-8 takes at least one byte per",
    "// UTF-16 code unit. Bound work across the entire set before serialization.",
    "// The binary encoder still checks the exact wire length.",
    "type Budget = { remaining: number };",
    "function capabilityInput<T>(read: (budget: Budget) => T): T {",
    '  try { return read({ remaining: MAX_CRYPTO_PROTO_MESSAGE_BYTES }); } catch { throw new ReallyMeCryptoError("invalid-input"); }', "}", ""];
  for (const encode of [true, false]) {
    const direction = encode ? "ToProto" : "FromProto";
    const [input, output] = encode ? [item, set.kind] : [set.kind, item];
    const collection = type => type === item ? "ReadonlyArray<" + item + ">" : set.kind + "Set";
    lines.push("export function providerCapability" + direction + "(value: " + input + "): " + output + " {",
      "  return capabilityInput(budget => project" + direction + "(value, budget));", "}", "",
      "function project" + direction + "(value: " + input + ", budget: Budget): " + output + " {",
      '  if (budget.remaining < 1) throw new ReallyMeCryptoError("invalid-input");',
      "  budget.remaining -= 1;",
      ...(encode ? [] : ['  if (value.$unknown?.length) throw new ReallyMeCryptoError("invalid-input");']),
      "  const algorithm = requireIdentifier(value." + identifier.key + ");",
      "  const { " + [family, rust, names, support].map(field => field.key).join(", ") + " } = value;",
      "  if (!matchesFamily(algorithm, " + family.key + ") || typeof " + rust.key + ' !== "boolean") {',
      '    throw new ReallyMeCryptoError("invalid-input");', "  }",
      "  return " + (encode ? "create(" + output + "Schema, " : "") + "{",
      "    " + identifier.key + ": algorithm, " + family.key + ", " + rust.key + ",",
      "    " + names.key + ": checkedList(" + names.key + ", name => {",
      '      if (typeof name !== "string" || name.length >= budget.remaining) throw new ReallyMeCryptoError("invalid-input");',
      "      budget.remaining -= name.length + 1;", "      return name;", "    }, budget.remaining),",
      "    " + support.key + ": providerSupportStatus" + direction + "(" + support.key + "),",
      "  }" + (encode ? ");" : ";"), "}", "",
      "export function providerCapabilitySet" + direction + "(value: " + collection(input) + "): " + collection(output) + " {",
      ...(encode ? ["  return capabilityInput(budget => create(" + collection(output) + "Schema, {",
        "    " + set.key + ": checkedList(value, entry => projectToProto(entry, budget), budget.remaining),", "  }));"] :
        ["  return capabilityInput(budget => {",
        '    if (value?.$unknown?.length) throw new ReallyMeCryptoError("invalid-input");',
        "    return checkedList(value?." + set.key + ", entry => projectFromProto(entry, budget), budget.remaining);",
        "  });"]), "}", "");
  }
  return lines;
}
