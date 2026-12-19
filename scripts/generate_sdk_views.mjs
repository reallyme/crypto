// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { swiftSymbolRegistry, transportBindings } from "./generate_transport_bindings.mjs";
import { bundledWasmBindings, wasmDeclarations, wasmProviderBindings } from "./generate_wasm_declarations.mjs";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { managedCleanup, swiftCase } from "./generate_native_adapters.mjs";
import { label } from "./generate_algorithm_views.mjs";
import { sdkOperations } from "./generate_sdk_operations.mjs";
import { byteReader, kotlinStatus, pbkdf2Limits, primitiveWidths, swiftStatus } from "./generate_sdk_widths.mjs";
import { kotlinFacade, kotlinFixedSignatures, kotlinPostQuantum } from "./generate_kotlin_facade.mjs";
import { androidPlatformHandles, swiftPlatformHandles } from "./generate_platform_handles.mjs";
import { swiftAsymmetricProviders, swiftFacade, swiftSecp256k1 } from "./generate_swift_facade.mjs";
import { swiftBip340, typescriptBip340 } from "./generate_bip340_bindings.mjs";
import { kotlinArgon, swiftArgon, typescriptArgon } from "./generate_argon_views.mjs";
import { asymmetricProvider, latticeApi, sha2Providers, typescriptFacade, typescriptResponses } from "./generate_typescript_facade.mjs";
import { kotlinAead, platformGcm, swiftAead, typescriptAead } from "./generate_aead_bindings.mjs";
import { bufferProjections, hashProfiles, nativeBufferBindings } from "./generate_buffer_bindings.mjs";
import { keyWrapBindings, platformKeyWrap, typescriptKeyWrap } from "./generate_key_wrap_views.mjs";
import { identityProviders, primeAgreementBindings, primeSignatureBindings } from "./generate_prime_agreement.mjs";
import { androidKeystore, curveWidths, secureEnclaveHandles, secureEnclavePolicies } from "./generate_curve_widths.mjs";
import { latticeSuites, latticeWidths, slhWidths } from "./generate_lattice_widths.mjs";
import { sdkErrorViews } from "./generate_sdk_errors.mjs";
import { algorithmSources } from "./generate_sdk_algorithms.mjs";
import { sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { concatSdk, kmacSdk } from "./generate_concat_views.mjs";
import { facadeViews } from "./generate_facade_views.mjs";
import { jwkSdkViews } from "./generate_jwk_views.mjs";
import { header } from "./generate_rust_views.mjs";

export const sdkRoots = new Map([
  ["swift-adapters", "packages/swift/Sources/ReallyMeCryptoProtoAdapters/"],
  ["swift", "packages/swift/Sources/ReallyMeCrypto/"],
  ["kotlin", "packages/kotlin/src/main/kotlin/me/really/crypto/"],
  ["android", "packages/kotlin-android/src/main/kotlin/me/really/crypto/"],
  ["typescript", "packages/ts/src/"],
]);

export function sdkViews(document, lane) {
  const root = sdkRoots.get(lane);
  if (!root) throw new TypeError("unknown SDK projection");
  const metadata = sdkDescriptor();
  const banner = header.slice(0, 4).join("\n") + "\n";
  const files = new Map(algorithmSources(document, metadata, lane));
  if (lane !== "swift-adapters") {
    const [catalog, source] = providerCatalog(metadata, lane);
    files.set(catalog, source);
  }
  const options = metadata.file.find(file => file.name === "reallyme/crypto/sdk/v1/selectors.proto").options;
  if (["swift", "kotlin", "typescript"].includes(lane)) {
    const [name, source] = managedCleanup(options, lane);
    files.set(name, source);
  }
  if (lane === "kotlin") {
    files.set("Argon2id.kt", kotlinArgon(document));
    files.set("PostQuantum.kt", kotlinPostQuantum(document));
    files.set("FixedSignatures.kt", kotlinFixedSignatures(document));
  }
  if (lane === "swift") files.set("PlatformHandles.swift", swiftPlatformHandles(document, options));
  if (lane === "swift") files.set("Argon2id.swift", swiftArgon(document));
  if (lane === "swift") files.set("Bip340Schnorr.swift", swiftBip340(bufferProjections(document)));
  if (lane === "swift") files.set("SecureEnclavePostQuantum.swift", enclaveFactories(options));
  if (lane === "android") files.set("AndroidPlatformHandles.kt", androidPlatformHandles(document, options));
  if (lane === "android") files.set("HardwareProfiles.kt", hardwareProfiles(options, metadata));
  if (lane === "android") files.set("AndroidPlatformKeyTypes.kt", androidKeystore(document, metadata));
  for (const [file, source] of sdkErrorViews(document, metadata, lane)) files.set(file, source);
  if (["typescript", "swift", "kotlin"].includes(lane)) {
    for (const [name, source] of [
      latticeWidths(document, metadata, lane),
      latticeSuites(document, lane),
      slhWidths(document, metadata, lane),
      curveWidths(metadata, lane),
      primitiveWidths(metadata, lane),
      concatSdk(document, lane),
      kmacSdk(document, lane),
      digestBindings(document, metadata, lane),
      pbkdf2Limits(metadata, lane, document, lane === "typescript" ? undefined : bufferProjections(document).pbkdf2),
    ]) {
      files.set(name, source);
    }
  }
  if (lane === "kotlin" || lane === "swift") {
    const [wrapFile, wrapSource] = platformKeyWrap(document, bufferProjections(document), lane);
    files.set(wrapFile, wrapSource);
    for (const [name, source] of primeSignatureBindings(document, lane)) files.set(name, source);
    for (const [name, source] of primeAgreementBindings(document, lane)) files.set(name, source);
    files.set(lane === "swift" ? "AesGcm.swift" : "PlatformGcm.kt", platformGcm(document, bufferProjections(document), lane));
  }
  if (lane === "kotlin") {
    files.set("NativeStatus.kt", kotlinStatus(metadata));
    files.set("RustAead.kt", kotlinAead(document, bufferProjections(document)));
    for (const [file, content] of kotlinFacade(document)) files.set(file, content);
  }
  if (lane === "swift") {
    files.set("CryptoFacadeOperations.swift", swiftFacade(document));
    files.set("Secp256k1Operations.swift", swiftSecp256k1(document, bufferProjections(document)));
    files.set("AeadProviders.swift", swiftAead(document, bufferProjections(document)));
    files.set("RustCAbiStatus.swift", swiftStatus(metadata));
    files.set("SecureEnclavePolicies.swift", secureEnclavePolicies(metadata));
    files.set("SecureEnclaveHandles.swift", secureEnclaveHandles(metadata));
    const registry = [];
    const transport = transportBindings(document, registry);
    files.set("LinkedTransport.swift", transport.swift);
    files.set("AsymmetricProviders.swift", swiftAsymmetricProviders(document, transport.providers));
    files.set("LinkedBuffers.swift", nativeBufferBindings(document, "swift", registry));
    files.set("LinkedKeyWrap.swift", keyWrapBindings(document, registry).swift);
    files.set("RustCAbiLinkedTypes.swift", swiftSymbolRegistry(registry));
  }
  if (lane === "typescript") {
    // Verify positional byte arguments against the native provider before
    // exposing them through the structurally typed TypeScript facade.
    for (const [name, source] of primeAgreementBindings(document, lane)) files.set(name, source);
    files.set("aead.ts", typescriptAead(document, bufferProjections(document)));
    files.set("keyWrap.ts", typescriptKeyWrap(document, bufferProjections(document)));
    for (const [name, source] of primeSignatureBindings(document, lane)) files.set(name, source);
    files.set("identityProviders.ts", identityProviders(document));
    files.set("latticeApi.ts", latticeApi(document));
    files.set("argon2id.ts", typescriptArgon(document));
    files.set("bip340Schnorr.ts", typescriptBip340(bufferProjections(document)));
    for (const [name, source] of typescriptFacade(document)) files.set(name, source);
    files.set("sha2Providers.ts", sha2Providers(document, byteReader(parseContractConstantsDescriptor(metadata).modules, "hmac")));
    files.set("asymmetricProvider.ts", asymmetricProvider(document));
    files.set("operationResponse.ts", typescriptResponses(document));
    files.set("bundledWasmFunctions.ts", bundledWasmBindings(document, metadata));
    files.set("wasmModuleTypes.ts", wasmDeclarations(document));
    files.set("wasmProviderBindings.ts", wasmProviderBindings(document, metadata));
  }
  for (const [path, source] of [...facadeViews(document, metadata, banner), ...jwkSdkViews(document, banner, metadata)]) {
    if (!path.startsWith(root)) continue;
    const name = path.slice(root.length);
    if (files.has(name)) throw new TypeError("duplicate SDK projection");
    files.set(name, source);
  }
  if (!files.size) throw new TypeError("missing SDK projection");
  return files;
}

function hardwareHeader() {
  return [...header.slice(0, 4), "// Generated by protoc-gen-crypto-views. Do not edit.",
    "// source: reallyme/crypto/sdk/v1/selectors.proto", ""];
}

function enclaveFactories(options) {
  const operations = options["[reallyme.crypto.sdk.v1.secure_enclave_pq]"];
  if (!operations?.length || new Set(operations).size !== operations.length) {
    throw new TypeError("invalid Secure Enclave registry");
  }
  const lines = [...hardwareHeader(), "import CryptoKit", "import LocalAuthentication",
    "import ReallyMeCryptoProto", "", "extension ReallyMeCrypto {"];
  const cases = [];
  for (const operation of operations) {
    const match = /^PLATFORM_KEY_CAPABILITY_OPERATION_ML_(DSA|KEM)_(\d+)_(SIGNING|DECAPSULATION)$/.exec(operation);
    if (!match || (match[1] === "DSA") !== (match[3] === "SIGNING")) {
      throw new TypeError("invalid Secure Enclave operation");
    }
    const type = "ML" + match[1] + match[2];
    const name = match[1] === "DSA" ? "Dsa" + match[2] + "Signing" : "Kem" + match[2] + "Decapsulation";
    cases.push("    .ml" + name + ",");
    lines.push("  /// Creates a hardware-bound CryptoKit key. No software fallback is permitted.",
      "  @available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)",
      "  public static func generateSecureEnclaveMl" + name + "Key(",
      "    accessControl: ReallyMeSecureEnclaveAccessControl = .privateKeyUsage,",
      "    authenticationContext: LAContext? = nil",
      "  ) throws(ReallyMeCryptoError) -> SecureEnclave." + type + ".PrivateKey {",
      "    try makeEnclaveKey(accessControl) { protection in",
      "      try SecureEnclave." + type + ".PrivateKey(",
      "        accessControl: protection, authenticationContext: authenticationContext)",
      "    }", "  }", "");
  }
  lines.push("  static let enclavePqOperations: [ReallyMeProtoPlatformKeyCapabilityOperation] = [",
    ...cases, "  ]", "}", "");
  return lines.join("\n");
}

function hardwareProfiles(options, metadata) {
  const profiles = options["[reallyme.crypto.sdk.v1.android_hardware_profile]"];
  if (!profiles?.length || new Set(profiles.map(p => p.operation)).size !== profiles.length) {
    throw new TypeError("invalid Android hardware registry");
  }
  const lines = [...hardwareHeader(), "package me.really.crypto", "",
    "import me.really.crypto.v1.PlatformKeyCapabilityOperation", "import java.security.KeyPair",
    "import javax.crypto.SecretKey", "",
    "internal class AndroidHardwareProfile("];
  const message = metadata.file.find(file => file.name === "reallyme/crypto/sdk/v1/selectors.proto")
    .messageType.find(type => type.name === "AndroidHardwareProfile");
  for (const field of message.field) {
    const type = field.typeName === ".reallyme.crypto.v1.PlatformKeyCapabilityOperation"
      ? "PlatformKeyCapabilityOperation" : field.type === "TYPE_UINT32" ? "Int" : null;
    if (!type) throw new TypeError("unsupported hardware profile field");
    lines.push("    val " + field.jsonName + ": " + type + (field.proto3Optional ? "?" : "") + ",");
  }
  lines.push(")", "", "internal val hardwareProfiles =", "    listOf(");
  for (const { operation, minimumApi, teeVersion, strongBoxVersion } of profiles) {
    if (!(minimumApi >= 31 && teeVersion > 0) || strongBoxVersion === 0) {
      throw new TypeError("invalid hardware feature requirement");
    }
    lines.push("        AndroidHardwareProfile(", "            operation =" + (56 + operation.length > 120 ? "\n                " : " ") + "PlatformKeyCapabilityOperation." + operation + ",",
      "            minimumApi = " + minimumApi + ",", "            teeVersion = " + teeVersion + ",",
      "            strongBoxVersion = " + (strongBoxVersion ?? "null") + ",", "        ),");
  }
  lines.push("    ).associateBy { it.operation }", "",
    "/** Non-exportable AndroidKeyStore keys. Use a unique application tag per key.",
    " * The application must serialize creation and deletion across its processes. */",
    "public object ReallyMeAndroidHardwareKeys {");
  for (const { operation } of profiles) {
    const suffix = operation.replace(/^PLATFORM_KEY_CAPABILITY_OPERATION_/, "");
    const name = suffix.toLowerCase().split("_").map(part => part[0].toUpperCase() + part.slice(1)).join("");
    const symmetric = /^(AES_|HMAC_)/.test(suffix);
    const result = symmetric ? "SecretKey" : "KeyPair";
    for (const action of ["generate", "load", "delete"]) {
      const generate = action === "generate";
      const method = action === "delete" ? "deleteHardwareKey" : action + "Hardware" + result;
      const start = "    public fun " + action + name + "(";
      const tag = "applicationTag: ByteArray";
      const policy = generate ? "policy: ReallyMeAndroidPlatformKeyPolicy" : "level: ReallyMeAndroidPlatformKeySecurityLevel";
      const end = "): " + (action === "delete" ? "Unit" : result) + " =";
      const signature = start + tag + ", " + policy + end;
      if (signature.length <= 120) lines.push(signature);
      else lines.push(start, "        " + tag + ",", "        " + policy + ",", "    " + end);
      lines.push("        " + method + "(", "            PlatformKeyCapabilityOperation." + operation + ",",
        "            applicationTag,", generate ? "            policy," : "            level,", "        )", "");
    }
  }
  lines.pop();
  return [...lines, "}", ""].join("\n");
}

// Rust, C and all three SDKs select the same hash profiles. Derive provider
// names only after checking the selector against its registered byte width.
export function digestBindings(document, metadata, lane) {
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const profiles = hashProfiles(document).map(({key, id, family, module}) => {
    const length = byteReader(modules, module)(key + "_DIGEST_LENGTH");
    if (length * 8 !== Number(key.split("_")[1])) throw new TypeError("inconsistent digest width " + key);
    return {key, id, family, method: id.replace("sha2_", "sha"), length};
  });
  const operation = [...sdkOperations(document)].find(item => item.key === "hash");
  if (operation.params.length !== 2 || operation.params[0][1] !== "ReallyMeHashAlgorithm" ||
      operation.params[1][0] !== "bytes" || operation.params[1][1] !== "bytes" ||
      operation.outputs[1]?.name !== "digest" || operation.result !== "bytes") {
    throw new TypeError("incompatible digest operation");
  }
  const out = [...header, ""];
  if (lane === "swift") {
    out.push("import CryptoKit", "import Digest", "import Foundation", "",
      "/// SHA-2 and SHA-3 digests of the supplied bytes.", "public enum ReallyMeDigest {");
    for (const {method, family, key} of profiles) {
      const invoke = family === "sha2" ? "Array(" + method.toUpperCase() + ".hash(data: bytes))"
        : "MessageDigest(." + key + ").digest(bytes)";
      out.push("  public static func " + method + "(_ bytes: [UInt8]) -> [UInt8] {", "    " + invoke, "  }", "");
    }
    out.pop();
    out.push("}", "", "extension ReallyMeCrypto {",
      "  public static func hash(_ algorithm: ReallyMeHashAlgorithm, _ bytes: [UInt8])",
      "    throws(ReallyMeCryptoError) -> [UInt8]", "  {", "    switch algorithm {",
      ...profiles.map(({id, method}) => "    case ." + id + ": return ReallyMeDigest." + method + "(bytes)"),
      "    }", "  }", "}", "");
    return ["DigestApi.swift", out.join("\n")];
  }
  if (lane === "kotlin") {
    out.push("package me.really.crypto", "", "/** SHA-2 and SHA-3 digests of the supplied bytes. */",
      "public object ReallyMeDigest {");
    for (const {method, family, length} of profiles) {
      out.push("    public fun " + method + "(bytes: ByteArray): ByteArray = DigestProvider." +
        family + "(bytes, " + length + ")", "");
    }
    out.push("    internal fun hash(algorithm: ReallyMeHashAlgorithm, bytes: ByteArray): ByteArray =",
      "        when (algorithm) {", ...profiles.map(({key, method}) =>
        "            ReallyMeHashAlgorithm." + key + " -> " + method + "(bytes)"), "        }", "}", "");
    return ["DigestApi.kt", out.join("\n")];
  }
  for (const family of ["sha2", "sha3"]) {
    const functions = profiles.filter(row => row.family === family).map(row => row.method);
    out.push("import { " + functions.join(", ") + ' } from "@noble/hashes/' + family + '.js";');
  }
  out.push('import { ReallyMeCryptoError } from "../errors.js";',
    'import { ensureByteArray, readIndependentProviderBytes } from "../validateBytes.js";',
    'import type { SymmetricOperations } from "./operations.js";', "",
    "/** SHA-2 and SHA-3 digests of the supplied bytes. */", "export const ReallyMeDigest = {");
  for (const {method, length} of profiles) {
    out.push("  " + method + "(bytes: Uint8Array): Uint8Array {", "    ensureByteArray(bytes);",
      "    return readIndependentProviderBytes(" + method + "(bytes), " + length + ", [bytes]);", "  },");
  }
  out.push("} as const;", "", 'export const hash: SymmetricOperations["hash"] = (algorithm, bytes) => {',
    "  switch (algorithm) {", ...profiles.map(({key, method}) =>
      '    case "' + label(key) + '": return ReallyMeDigest.' + method + "(bytes);"),
    '    default: throw new ReallyMeCryptoError("unsupported-algorithm");', "  }", "};", "");
  return ["digest.ts", out.join("\n")];
}

// The manifest independently checks these display labels against real routes.
// Keep provider names safe for literal emission in all four target languages.
// A live library and a failed load are mutually exclusive. Only the host
// resolves the library. The catalog determines which provider can report faults.
function swiftProviderContext(file, values, key) {
  const owners = values.filter(entry => entry.options?.[key]?.swiftDiagnostics?.length);
  const owner = owners[0];
  const prefix = "SWIFT_PROVIDER_DIAGNOSTIC_";
  const diagnostics = file.enumType.find(type => type.name === "SwiftProviderDiagnostic")?.value;
  if (owners.length !== 1 || owner.name !== "SDK_PROVIDER_RUST_C_ABI" || !owner.options[key].swift ||
      diagnostics?.[0]?.name !== prefix + "UNSPECIFIED" || diagnostics[0].number !== 0) {
    throw new TypeError("invalid Swift diagnostic owner");
  }
  const cases = new Set(diagnostics.slice(1).map(entry => entry.name));
  const names = owner.options[key].swiftDiagnostics.map(name => {
    if (!name.startsWith(prefix) || !cases.delete(name)) throw new TypeError("invalid Swift diagnostic");
    return swiftCase(name.slice(prefix.length));
  });
  if (cases.size || new Set(names).size !== names.length) throw new TypeError("incomplete Swift diagnostics");
  const property = swiftCase(owner.name.slice("SDK_PROVIDER_".length));
  const type = "ReallyMe" + property[0].toUpperCase() + property.slice(1);
  return [
    "public enum " + type + "ProviderDiagnostic: Equatable, Sendable {",
    ...names.map(name => "  case " + name), "}", "",
    "/// An explicitly unconfigured provider, a loaded library, or a load failure.",
    "public struct ReallyMeCryptoProviders: Sendable {",
    "  public let " + property + "Library: " + type + "Library?",
    "  public let " + property + "Diagnostic: " + type + "ProviderDiagnostic?", "",
    "  public init(" + property + "Library: " + type + "Library? = nil) {",
    "    self." + property + "Library = " + property + "Library",
    "    self." + property + "Diagnostic = nil", "  }", "",
    "  public init(" + property + "Diagnostic: " + type + "ProviderDiagnostic) {",
    "    self." + property + "Library = nil",
    "    self." + property + "Diagnostic = " + property + "Diagnostic", "  }", "",
    "  public static var `default`: ReallyMeCryptoProviders { resolveBundledProvider() }", "}", "",
    "/// Routes operations through the providers selected for this instance.",
    "public struct ReallyMeCrypto: Sendable {",
    "  public let providers: ReallyMeCryptoProviders", "",
    "  public init(providers: ReallyMeCryptoProviders = .default) {",
    "    self.providers = providers", "  }", "}", "",
  ];
}

// Library discovery, handle lifetime and ABI verification belong to the host.
// Generate both throwing and status bindings from the same source selection.
function nativeLoaders(values, key, lane) {
  const hosts = values.filter(entry => entry.options?.[key]?.nativeSources?.length);
  const host = hosts[0]?.options[key];
  const sources = host?.nativeSources;
  if (hosts.length !== 1 || hosts[0].name !== "SDK_PROVIDER_RUST_C_ABI" ||
      !host.swift || !host.kotlin || sources.length !== 2 ||
      !sources.includes("NATIVE_LIBRARY_SOURCE_BUNDLED") ||
      !sources.includes("NATIVE_LIBRARY_SOURCE_ABSOLUTE_PATH")) {
    throw new TypeError("invalid native library sources");
  }
  const swift = lane === "swift";
  const lines = swift ? [
    "/// Owns a bundled or explicitly loaded Rust C ABI provider for the lifetime of its bindings.",
    "public final class ReallyMeRustCAbiLibrary: Sendable {",
    "  let source: RustCAbiSource", "",
    "  private init(source: consuming RustCAbiSource) {",
    "    self.source = source", "  }", "",
  ] : [
    "/** Loads the Rust provider explicitly. A successful ABI probe is required before use. */",
    "public object ReallyMeRustNativeProvider {",
    "    @JvmStatic",
    "    private external fun probeNative(): Int", "",
    "    internal fun probeAbi(): Int = probeNative()", "",
    "    internal fun requireLoaded() = RustNativeLoader.requireLoaded()", "",
  ];
  for (const source of sources) {
    const bundled = source === "NATIVE_LIBRARY_SOURCE_BUNDLED";
    if (swift) {
      if (bundled) lines.push(
        "  public static var isBundledProviderAvailable: Bool { RustCAbiSource.linkedProviderAvailable }", "",
        "  public static func bundledProvider() throws(ReallyMeCryptoError) -> ReallyMeRustCAbiLibrary {",
        "    try ReallyMeRustCAbiLibrary(source: RustCAbiSource.linkedProvider())", "  }", "");
      else lines.push(
        "  /// Load only a trusted absolute path. The library executes in this process.",
        "  public convenience init(path: String) throws(ReallyMeCryptoError) {",
        "    try self.init(source: RustCAbiSource(absolutePath: path))", "  }", "",
        "  static func isAbsolutePath(_ path: String) -> Bool {",
        '    path.utf8.starts(with: "/".utf8) && !path.utf8.contains(0)', "  }", "");
      continue;
    }
    const name = bundled ? "loadBundledLibrary" : "loadLibrary";
    if (!bundled) lines.push("    internal fun isAbsolutePath(path: String): Boolean =",
      "        '\\u0000' !in path && java.io.File(path).isAbsolute", "");
    const parameter = bundled ? "" : "path: String";
    const arg = bundled ? "" : "path";
    lines.push(bundled ? "    /** Load from Android packaging or the verified desktop resource. */" :
      "    /** Load only a trusted absolute path. The library executes in this process. */",
      "    @JvmStatic", "    public fun " + name + "(" + parameter + ") {",
      "        val status = " + name + "Status(" + arg + ")",
      "        if (status != ReallyMeNativeStatus.OK) throw status.toFacadeError()", "    }", "",
      "    @JvmStatic", "    public fun " + name + "Status(" + parameter + "): ReallyMeNativeStatus {");
    lines.push("        return RustNativeLoader." + name + "Status(" + arg + ")", "    }", "");
  }
  return [...lines.slice(0, -1), "}", ""];
}

export function providerCatalog(metadata, lane) {
  const path = "reallyme/crypto/sdk/v1/providers.proto";
  const file = metadata.file.find(item => item.name === path);
  const values = file?.enumType?.find(item => item.name === "SdkProvider")?.value;
  const installs = file?.options?.["[reallyme.crypto.sdk.v1.install_once]"];
  if (installs?.length !== 2 || !installs.includes("INSTALLED_PROVIDER_SWIFT_CODEC") ||
      !installs.includes("INSTALLED_PROVIDER_TYPESCRIPT_WASM")) {
    throw new TypeError("invalid process provider contract");
  }
  const key = "[reallyme.crypto.sdk.v1.registration]";
  if (values?.[0]?.name !== "SDK_PROVIDER_UNSPECIFIED" || values[0].number !== 0 || values[0].options?.[key]) {
    throw new TypeError("invalid provider sentinel");
  }
  const labels = new Set(), numbers = new Set(), names = new Set();
  const entries = [];
  for (const {name, number, options} of values.slice(1)) {
    const item = options?.[key];
    if (!/^SDK_PROVIDER_[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/u.test(name) ||
        !Number.isInteger(number) || number <= 0 || numbers.has(number) ||
        typeof item?.label !== "string" || !/^[@A-Za-z0-9][A-Za-z0-9 /-]*$/u.test(item.label) ||
        labels.has(item.label) || (item.android && item.kotlin) ||
        ![item.swift, item.kotlin, item.android, item.typescript].includes(true)) {
      throw new TypeError("invalid SDK provider registration");
    }
    numbers.add(number);
    labels.add(item.label);
    if (item[lane] !== true) continue;
    const id = name.slice("SDK_PROVIDER_".length);
    const member = lane === "swift" ? swiftCase(id) : id;
    if (names.has(member)) throw new TypeError("duplicate SDK provider name");
    names.add(member);
    entries.push([member, item.label]);
  }
  if (!entries.length) throw new TypeError("empty SDK provider catalog");
  const lines = [...header.slice(0, -1), "// source: " + path, ""];
  if (lane === "typescript") {
    lines.push("/** Providers compiled into the TypeScript package. */",
      "export const REALLYME_CRYPTO_PROVIDERS = Object.freeze([",
      ...entries.map(([, value]) => '  "' + value + '",'), "] as const);", "",
      "export type ReallyMeCryptoProvider = (typeof REALLYME_CRYPTO_PROVIDERS)[number];",
      "export const compiledProviders: readonly ReallyMeCryptoProvider[] = REALLYME_CRYPTO_PROVIDERS;", "");
    return ["providerCatalog.ts", lines.join("\n")];
  }
  if (lane === "swift") {
    lines.push("import ReallyMeCodec", "",
      "/// One process-wide Codec provider for JWK and multikey operations.",
      "public enum ReallyMeCryptoCodecProvider {",
      "  private static let storage = ReallyMeCryptoCodecProviderStorage()", "",
      "  /// Install at startup. A second installation fails without replacing the provider.",
      "  public static func install(_ codec: ReallyMeCodec) throws(ReallyMeCryptoError) {",
      "    guard storage.installIfAbsent(codec) else { throw ReallyMeCryptoError.providerFailure }",
      "  }", "",
      "  static func requireCodec() throws(ReallyMeCryptoError) -> ReallyMeCodec {",
      "    try storage.requireCodec()", "  }", "}", "",
      "/// Providers compiled into the Swift package.",
      "public enum ReallyMeCryptoProvider: String, CaseIterable, Sendable {",
      ...entries.map(([member, value]) => '  case ' + member + ' = "' + value + '"'), "}", "",
      "public enum ReallyMeCryptoProviderCatalog {",
      "  public static let compiledProviders: [ReallyMeCryptoProvider] = ReallyMeCryptoProvider.allCases", "}", "");
    lines.push(...swiftProviderContext(file, values, key), ...nativeLoaders(values, key, lane));
    return ["ProviderCatalog.swift", lines.join("\n")];
  }
  const android = lane === "android";
  const type = android ? "ReallyMeAndroidCryptoProvider" : "ReallyMeCryptoProvider";
  const property = android ? "compiledHardwareProviders" : "compiledProviders";
  lines.push("package me.really.crypto", "",
    "public enum class " + type + "(public val providerName: String) {",
    ...entries.map(([member, value]) => '    ' + member + '("' + value + '"),'), "}", "",
    "public object " + type + "Catalog {",
    "    public val " + property + ": List<" + type + "> = " + type + ".entries", "}", "");
  if (!android) lines.push(...nativeLoaders(values, key, lane));
  return [android ? "AndroidProviderCatalog.kt" : "ProviderCatalog.kt", lines.join("\n")];
}
