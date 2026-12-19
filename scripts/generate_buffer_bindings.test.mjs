// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { kotlinArgon, swiftArgon, typescriptArgon } from "./generate_argon_views.mjs";
import { latticeApi, typescriptFacade, typescriptResponses } from "./generate_typescript_facade.mjs";
import { wasmDeclarations } from "./generate_wasm_declarations.mjs";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { abiWidths, byteReader, kotlinStatus, pbkdf2Limits } from "./generate_sdk_widths.mjs";
import { hpkeSupport, platformKeyPolicy, rsaOwners, shakeBindings } from "./generate_policy_enums.mjs";
import { jsonAdmission } from "./generate_json_admission.mjs";
import { jwkSdkViews, jwkViews } from "./generate_jwk_views.mjs";
import { ecdsaVerification } from "./generate_curve_widths.mjs";
import { x448Bindings } from "./generate_x448_bindings.mjs";
import { hmacProviders } from "./generate_algorithm_views.mjs";
import { latticeSuites, slhProviders } from "./generate_lattice_widths.mjs";
import { hpkeProofs } from "./generate_hpke_proofs.mjs";
import { swiftAead } from "./generate_aead_bindings.mjs";
import { swiftFacade } from "./generate_swift_facade.mjs";
import { sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { concatSdk, kmacSdk } from "./generate_concat_views.mjs";
import { kdfOperations } from "./generate_kdf_operations.mjs";
import { hkdfMaterial } from "./generate_hkdf_views.mjs";
import { p256Containers, primeAgreementBindings, primeSignatureBindings } from "./generate_prime_agreement.mjs";
import { digestBindings, providerCatalog, sdkViews } from "./generate_sdk_views.mjs";
import { keyWrapBindings } from "./generate_key_wrap_views.mjs";
import { nativeSignatures, responseSignatures, swiftBufferBindings, swiftSymbolRegistry } from "./generate_transport_bindings.mjs";
import { kotlinFixedSignatures } from "./generate_kotlin_facade.mjs";
import { incrementalBindings } from "./generate_hash_operations.mjs";
import { boundedInputs, operationProofs } from "./generate_dispatch_proofs.mjs";
import { bufferProjections, nativeBufferBindings } from "./generate_buffer_bindings.mjs";

const cwd = new URL("../", import.meta.url);
const document = sdkDescriptor();

test("AES-KW bindings retain the C header's exact names, widths and parameter order", () => {
  const bindings = keyWrapBindings(document);
  const abi = readFileSync(new URL("crates/ffi/abi/reallyme_crypto_ffi.h", cwd), "utf8");
  assert.equal(bindings.declarations.length, 6);
  for (const signature of bindings.declarations) assert.ok(abi.includes(signature), signature);
  assert.equal(readFileSync(new URL("crates/ffi/src/gen/key_wrap.rs", cwd), "utf8"), bindings.rust);
});

test("C buffer sizes and iteration limits match the registered Rust fields", () => {
  const header = readFileSync(new URL("crates/ffi/abi/reallyme_crypto_ffi.h", cwd), "utf8");
  const macros = [...header.matchAll(/^#define RM_CRYPTO_(\w+)\s+(.+)$/gmu)];
  const fields = [...abiWidths(document).values()].flat();
  assert.equal(fields.length, 54);
  for (const {symbol, value} of fields) {
    assert.deepEqual(macros.filter(match => match[1] === symbol).map(match => match[2]), [String(value)], symbol);
  }
});

test("native buffer ABI preserves C argument order and gates all conformance exports", () => {
  const abi = readFileSync(new URL("crates/ffi/abi/reallyme_crypto_ffi.h", cwd), "utf8");
  const bindings = nativeBufferBindings(document, "ffi");
  const linked = nativeBufferBindings(document, "swift");
  const symbols = new Set();
  const pattern = /pub unsafe extern "C" fn (\w+)\(([^)]*)\)/gu;
  const types = new Map([["*const u8", "const uint8_t*"], ["*mut u8", "uint8_t*"], ["usize", "size_t"], ["i32", "int32_t"], ["u32", "uint32_t"], ["*mut usize", "size_t*"], ["*mut i32", "int32_t*"]]);
  for (const [file, source] of bindings) {
    assert.equal(readFileSync(new URL("crates/ffi/src/gen/" + file, cwd), "utf8"), source);
    for (const match of source.matchAll(pattern)) {
      const [, symbol, parameters] = match;
      assert.ok(!symbols.has(symbol));
      symbols.add(symbol);
      const args = parameters.trim().split(",").filter(Boolean).map(parameter => {
        const [name, type] = parameter.trim().split(": ");
        return types.get(type) + " " + name;
      });
      if (symbol.endsWith("_encapsulate_derand")) {
        assert.ok(!abi.includes(symbol) && !linked.includes(symbol));
        assert.match(source.slice(0, match.index), /#\[no_mangle\]\n#\[cfg\(feature = "test-vectors"\)\]\n$/u);
      } else {
        const signature = "rm_crypto_status_t " + symbol + "(\n    " + args.join(",\n    ") + "\n);";
        assert.ok(abi.includes(signature), signature);
      }
    }
  }
  assert.equal(symbols.size, 135);
  for (const [module, owner, count] of [["post_quantum", "Protocols", 6], ["key_agreement", "KeyAgreement", 3]]) {
    const source = bindings.get("kotlin_" + module + ".rs");
    const kotlin = readFileSync(new URL("packages/kotlin/src/main/kotlin/me/really/crypto/Rust" + owner + ".kt", cwd), "utf8");
    const entries = [...source.matchAll(/fn Java_me_really_crypto_ReallyMeRust(\w+)_(\w+)Native<[^>]*>\(([^)]*)\) -> jbyteArray/gu)];
    assert.equal(entries.length, count);
    for (const [, className, operation, args] of entries) {
      assert.equal(className, owner);
      const fields = [...args.matchAll(/(\w+): JByteArray<'local>/gu)].map(match => {
        const name = owner === "Protocols" && match[1] === "secret_key" ? "secret" : match[1];
        return name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()) + ":ByteArray" + (operation.endsWith("KeyPair") ? "?" : "");
      });
      const signature = ["algorithm:Int", ...fields].join(",");
      assert.ok(kotlin.replace(/\s+/gu, "").replaceAll(",)", ")").includes(
        "@JvmStaticprivateexternalfun" + operation + "Native(" + signature + "):ByteArray?"), operation);
    }
  }
  const kotlin = sdkViews(document, "kotlin").get("RustAead.kt");
  const native = bindings.get("kotlin_aead.rs");
  const methods = [...kotlin.matchAll(/private external fun (\w+)\(/gu)].map(m => m[1]);
  const symbolsJni = [...native.matchAll(/fn Java_me_really_crypto_ReallyMeRustAead_(\w+)</gu)].map(m => m[1]);
  assert.equal(new Set(methods).size, 6);
  assert.deepEqual(symbolsJni, methods);
  assert.equal(linked.match(/@_silgen_name/gu)?.length, 61);
});

test("JNI protocol methods preserve selector and buffer order across JVM and Rust", () => {
  const bindings = nativeBufferBindings(document, "ffi");
  const aliases = {
    recipient_public_key: "publicKey", recipient_secret_key: "secret", encapsulated_key: "encapsulated",
    randomness: "seed", encapsulation_randomness: "seed", output_len: "outputLength",
  };
  const owners = new Map([
    ["ProtocolConformance", "ProtocolConformance"], ["RustProtocols", "RustProtocols"],
    ["Argon2id", "gen/Argon2id"], ["Kmac", "gen/KmacApi"], ["CryptoOperationResponseNative", "OperationResponse"],
  ]);
  const pattern = /fn Java_me_really_crypto_ReallyMe(\w+)_(\w+)Native<[^>]*>\(([^)]*)\) -> jbyteArray/gu;
  let inspected = 0;
  for (const module of ["hpke", "post_quantum", "argon2id", "kmac", "proto"]) {
    const source = bindings.get("kotlin_" + module + ".rs");
    for (const match of source.matchAll(pattern)) {
      const [, owner, operation, params] = match;
      if (module === "post_quantum" && owner === "RustProtocols") continue;
      const testOnly = owner === "ProtocolConformance";
      const lane = testOnly ? "test" : "main";
      const path = "packages/kotlin/src/" + lane + "/kotlin/me/really/crypto/" + owners.get(owner) + ".kt";
      const kotlin = readFileSync(new URL(path, cwd), "utf8").replace(/\s+/gu, "").replaceAll(",)", ")");
      const fields = params.split(",").map(field => field.trim()).filter(Boolean);
      assert.match(fields.shift(), /^(?:mut )?env: EnvUnowned<'local>$/u);
      assert.match(fields.shift(), /^_?class: JClass<'local>$/u);
      const inputs = fields.map(field => {
        const [name, type] = field.split(": ");
        assert.ok(type === "jint" || type === "JByteArray<'local>");
        const property = operation === "processOperationResponseJson" ? "requestJson" :
          aliases[name] ?? name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase());
        return property + (type === "jint" ? ":Int" : ":ByteArray");
      });
      const visibility = module === "proto" ? "" : "private";
      assert.ok(kotlin.includes("@JvmStatic" + visibility + "externalfun" + operation + "Native(" + inputs.join(",") + "):ByteArray?"), operation);
      if (testOnly) assert.match(source.slice(0, match.index), /#\[cfg\(feature = "test-vectors"\)\]\n#\[no_mangle\]\npub extern "system" $/u);
      inspected++;
    }
  }
  assert.equal(inspected, 8);
});

test("Swift linked and dynamic providers share each symbol and calling convention", () => {
  const files = sdkViews(document, "swift");
  const registry = files.get("RustCAbiLinkedTypes.swift");
  const names = new Set();
  for (const file of ["LinkedTransport.swift", "LinkedKeyWrap.swift", "LinkedBuffers.swift"]) {
    const source = files.get(file);
    assert.equal(readFileSync(new URL("packages/swift/Sources/ReallyMeCrypto/gen/" + file, cwd), "utf8"), source);
    const loaders = [...source.matchAll(/try loadFunction\(\s*"(\w+)",\s*as:\s*(\w+)\.self\)/gu)];
    for (const [, symbol, type] of loaders) {
      assert.ok(!names.has(symbol));
      names.add(symbol);
      const declaration = source.split('@_silgen_name("' + symbol + '")')[1];
      const [, linked, argumentsList] = /^\s+func (\w+)\(([^)]*)\) -> Int32/u.exec(declaration);
      const key = linked.slice("rmCrypto".length, -"Linked".length);
      const variant = key[0].toLowerCase() + key.slice(1);
      assert.ok(registry.includes('case ' + variant + ' = "' + symbol + '"'));
      assert.match(registry, new RegExp("case \\." + variant + ":\\s+return " + type + "\\.self", "u"));
      assert.match(registry, new RegExp("case \\." + variant + ":\\s+return " + linked + "\\s+as " + type, "u"));
      assert.ok(type.endsWith("Address"));
      assert.match(source, new RegExp("typealias " + type.slice(0, -"Address".length) + " = RustCAbiBinding<\\s*" + type + "\\s*>", "u"));
      const params = source.split("typealias " + type + " =\n  @convention(c) (")[1].split(") -> Int32")[0];
      assert.equal(argumentsList.replaceAll("_: ", ""), params);
    }
  }
  assert.equal(names.size, 74);
  assert.equal(readFileSync(new URL("packages/swift/Sources/ReallyMeCrypto/gen/RustCAbiLinkedTypes.swift", cwd), "utf8"), registry);
});

test("Swift ABI generation rejects duplicate symbols, clashing names and conflicting pointer types", () => {
  const first = {symbol: "fixture_one", name: "First", alias: "Shared", slots: [["UnsafePointer<UInt8>?"]]};
  const second = {symbol: "fixture_two", name: "Second", alias: "Shared", slots: [["UnsafeMutablePointer<UInt8>?"]]};
  assert.throws(() => swiftBufferBindings([first, first], []), /duplicate/);
  assert.throws(() => swiftBufferBindings([first, second], []), /inconsistent/);
  assert.throws(() => swiftSymbolRegistry([first, {...second, name: first.name}]), /ambiguous/);
  assert.throws(() => swiftSymbolRegistry([first, {...second, symbol: first.symbol}]), /ambiguous/);
});

test("SHAKE retains presence, algorithm identity and caller-owned output across both native lanes", () => {
  const {leaf, standalone, operations, dispatch} = shakeBindings(document);
  for (const [file, code] of [
    ["sha3/src/gen/shake.rs", leaf], ["sha3/src/gen/shake256_proto.rs", standalone],
    ["crypto/src/gen/shake_operations.rs", operations], ["crypto/src/gen/shake_dispatch.rs", dispatch],
  ]) {
    assert.equal(code, readFileSync(new URL("crates/" + file, cwd), "utf8"));
  }
  for (const change of [
    (request) => { request[2].proto3Optional = false; },
    (request) => { request[2].type = "TYPE_UINT64"; },
    (_, result) => { result[0].typeName = ".reallyme.crypto.v1.HashAlgorithm"; },
    (_, __, ___, standalone) => { standalone[1].type = "TYPE_UINT32"; },
    (_, result) => { result[1].type = "TYPE_STRING"; },
    (_, __, selectors) => { selectors[1].number = selectors[2].number; },
    (_, __, selectors) => { selectors[2].name = "SHAKE_ALGORITHM_UNKNOWN"; },
  ]) {
    const copy = structuredClone(document);
    const schema = copy.file.find(file => file.name === "reallyme/crypto/v1/crypto.proto");
    const fields = name => schema.messageType.find(message => message.name === name).field;
    change(fields("CryptoShakeExpandRequest"), fields("CryptoShakeExpandResult"),
      schema.enumType.find(item => item.name === "ShakeAlgorithm").value, fields("CryptoShake256ExpandRequest"));
    assert.throws(() => shakeBindings(copy), TypeError);
  }
});

test("SDKs reject drift in the RSA encoding IDs accepted by the native ABI and WASM", () => {
  const changed = structuredClone(document);
  const encoding = changed.file.flatMap(file => file.enumType ?? []).find(e => e.name === "RsaPublicKeyDerEncoding");
  encoding.value.find(item => item.name.endsWith("_PKCS1")).number = 12;
  for (const lane of ["swift", "kotlin", "typescript"]) {
    assert.throws(() => sdkViews(changed, lane), /unexpected RSA encoding/u);
  }
});

test("JNI status codes cannot alias success, a C failure or a different JNI error", () => {
  const status = structuredClone(document);
  const file = status.file.find(item => item.name.endsWith("/adapter_constants.proto"));
  const registry = file.options["[reallyme.crypto.contract.v1.constant_registry]"];
  const version = registry.modules.find(module => module.nativeModule === "kotlin_transport").constants[0];
  const original = version.signedValue;
  assert.match(kotlinStatus(status), /KOTLIN_RESULT_ABI_VERSION: Int = 1\b/u);
  version.signedValue = "0";
  assert.throws(() => kotlinStatus(status), /invalid Kotlin result ABI version/u);
  version.signedValue = original;
  const jni = registry.modules.find(module => module.nativeModule === "kotlin_native_status").constants;
  const failure = jni.find(field => field.nativeName === "KOTLIN_NATIVE_INVALID_INPUT");
  for (const value of ["0", "-1", "2"]) {
    failure.signedValue = value;
    assert.throws(() => kotlinStatus(status), TypeError);
  }
});

test("SDK key tables reject unknown public codecs and exclude private keys", () => {
  const changed = structuredClone(document);
  const keys = changed.file.flatMap(file => file.enumType ?? []).find(e => e.name === "MulticodecKeyAlgorithm");
  keys.value.push({ name: "MULTICODEC_KEY_ALGORITHM_UNKNOWN_PUB", number: 999 });
  for (const lane of ["swift", "kotlin"]) {
    assert.throws(() => sdkViews(changed, lane), /missing public key in Codec registry/u);
    const source = sdkViews(document, lane).get(lane === "swift" ? "MulticodecKeys.swift" : "MulticodecKeys.kt");
    assert.doesNotMatch(source, /-priv"/u);
    assert.equal(source.match(/-pub"/gu)?.length, 14);
  }
});

test("ProtoJSON admission is explicit, unique and contains no request payloads", () => {
  const path = "[reallyme.crypto.sdk.v1.proto_json_request]";
  const changed = structuredClone(document);
  const selectors = changed.file.find(file => file.name.endsWith("/selectors.proto"));
  const approved = selectors.options[path];
  for (const invalid of [[], [...approved, approved[0]], [{ hash: { input: "AA==" } }],
    [{ hash: {}, aeadSeal: {} }], [{ unregistered: {} }]]) {
    selectors.options[path] = invalid;
    assert.throws(() => jsonAdmission(document, changed), TypeError);
  }
  selectors.options[path] = approved.filter(entry => !Object.hasOwn(entry, "hash"));
  assert.match(jsonAdmission(document, changed), /b"hash" => Some\(JsonOperationPolicy::SecretBearing\)/u);
});

test("prime ECDH rejects missing selectors and swapped peer and secret fields", () => {
  const missing = structuredClone(document);
  const selectors = missing.file.flatMap(file => file.enumType ?? []).find(e => e.name === "KeyAgreementAlgorithm");
  selectors.value = selectors.value.filter(entry => entry.name !== "KEY_AGREEMENT_ALGORITHM_P384_ECDH");
  const swapped = structuredClone(document);
  const request = swapped.file.flatMap(file => file.messageType ?? [])
    .find(message => message.name === "CryptoKeyAgreementDeriveSharedSecretRequest");
  [request.field[1].name, request.field[2].name] = [request.field[2].name, request.field[1].name];
  for (const lane of ["swift", "kotlin", "typescript"]) {
    assert.throws(() => primeAgreementBindings(missing, lane), /missing prime key agreement selector/u);
    assert.throws(() => primeAgreementBindings(swapped, lane), /invalid native request/u);
  }
});

test("HKDF input owners reject changes to protected fields and public selectors", () => {
  for (const [name, member, property, value] of [
    ["DomainKey32Request", "purpose", "typeName", ".reallyme.crypto.v1.HashAlgorithm"],
    ["DomainKey32Request", "domain_tag", "typeName", ".reallyme.crypto.v1.CryptoHkdfSuiteIdentifier"],
    ["ExpandSha384Request", "output_length", "type", "TYPE_UINT64"],
    ["ExtractSha384Result", "pseudorandom_key", "type", "TYPE_STRING"],
  ]) {
    const changed = structuredClone(document);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoHkdf" + name);
    message.field.find(field => field.name === member)[property] = value;
    assert.throws(() => hkdfMaterial(changed), /incompatible HKDF material/u);
  }
});

test("RSA bindings reject reordered bytes, lost PSS parameters and changed key fields", () => {
  for (const [name, mutate] of [
    ["PssVerifyRequest", fields => { [fields[3].number, fields[4].number] = [5, 4]; }],
    ["VerifyRequest", fields => { [fields[1].number, fields[2].number] = [3, 2]; }],
    ["PssParamsDerRequest", fields => { fields[0].type = "TYPE_STRING"; }],
    ["PssVerifyRequest", fields => fields.splice(2, 1)],
    ["PublicRepresentativesResult", fields => { [fields[0].number, fields[1].number] = [2, 1]; }],
    ["SigningKeyImportResult", fields => { fields[1].name = "exponent"; }],
    ["Pkcs1v15Sha256SignRequest", fields => { fields[1].type = "TYPE_STRING"; }],
  ]) {
    const changed = structuredClone(document);
    mutate(changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoRsa" + name).field);
    assert.throws(() => rsaOwners(changed), /(?:unexpected dispatch field|changed dispatch message)/u);
  }
});

test("SDKs require a declared operation family for every provider selector", () => {
  const changed = structuredClone(document);
  const family = changed.file.flatMap(file => file.enumType ?? []).find(e => e.name === "CryptoAlgorithmFamily");
  family.value = family.value.filter(entry => entry.name !== "CRYPTO_ALGORITHM_FAMILY_KEY_WRAP");
  for (const lane of ["swift-adapters", "kotlin", "typescript"]) {
    assert.throws(() => sdkViews(changed, lane), /missing or repeated provider family key_wrap/u);
  }
});

test("SDK PBKDF2 rejects swapped password and salt slots and unreviewed PRFs", () => {
  const changed = structuredClone(document);
  const request = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoKdfDeriveKeyRequest");
  const [, password, salt] = request.field;
  [password.number, salt.number] = [salt.number, password.number];

  const added = structuredClone(document);
  const algorithm = added.file.flatMap(file => file.enumType ?? []).find(e => e.name === "KdfAlgorithm");
  algorithm.value.push({ name: "KDF_ALGORITHM_PBKDF2_HMAC_OTHER", number: 319 });
  for (const lane of ["swift", "kotlin", "typescript"]) {
    assert.throws(() => sdkViews(changed, lane), /invalid native derivation shape/u);
    assert.throws(() => sdkViews(added, lane), /unreviewed PBKDF2 provider/u);
  }
});

test("prime ECDSA bindings require the reviewed digest, both formats and exact argument order", () => {
  const missing = structuredClone(document);
  const algorithms = missing.file.flatMap(file => file.enumType ?? []).find(e => e.name === "SignatureAlgorithm");
  algorithms.value.find(entry => entry.name.endsWith("_P521_SHA512")).name = "SIGNATURE_ALGORITHM_ECDSA_P521_SHA384";
  const encoding = structuredClone(document);
  const formats = encoding.file.flatMap(file => file.enumType ?? []).find(e => e.name === "EcdsaEncoding");
  formats.value = formats.value.filter(entry => entry.name !== "ECDSA_ENCODING_FIXED_WIDTH");
  assert.throws(() => bufferProjections(encoding), /incompatible native curve encoding/u);
  const swapped = structuredClone(document);
  const request = swapped.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoSignatureSignRequest");
  [request.field[1].name, request.field[2].name] = [request.field[2].name, request.field[1].name];
  for (const lane of ["swift", "kotlin", "typescript"]) {
    assert.throws(() => primeSignatureBindings(missing, lane), /incomplete native curve suite/u);
    assert.throws(() => primeSignatureBindings(encoding, lane), /unreviewed P-256 normalization encoding/u);
    assert.throws(() => primeSignatureBindings(swapped, lane), /invalid native request/u);
  }
});
test("RSA verification allows only reviewed hash pairs in every SDK", () => {
  const changed = structuredClone(document);
  const algorithms = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "SignatureAlgorithm");
  const pss = algorithms.value.find(entry => entry.name.endsWith("RSA_PSS_SHA256_MGF1_SHA256"));
  pss.name = pss.name.replace("MGF1_SHA256", "MGF1_SHA384");
  for (const lane of ["swift", "kotlin", "typescript"]) {
    assert.throws(() => sdkViews(changed, lane), /missing RSA verification profile/u);
  }
});

test("SDK verification statuses need an explicit decision about error presence", () => {
  const changed = structuredClone(document);
  const statuses = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "CryptoVerificationStatus");
  statuses.value.push({name: "CRYPTO_VERIFICATION_STATUS_PENDING", number: 4});
  for (const lane of ["swift-adapters", "kotlin", "typescript"]) {
    assert.throws(() => sdkViews(changed, lane), /review verification status error presence/u);
  }
});

test("KDF dispatch preserves salt presence, input order, output shape and the policy on every route", () => {
  const source = kdfOperations(document).get("kdf_operations.rs");
  const routes = source.split("pub fn ").slice(1);
  assert.equal(routes.length, 10);
  for (const route of routes) {
    assert.equal(route.match(/bind_operation_policy\(SecretMaterialOperation::KeyDerivation\)/gu)?.length, 1);
  }
  for (const [name, field, mutation] of [
    ["HkdfExtractSha384Request", "salt", {proto3Optional: false, oneofIndex: undefined}],
    ["KdfDeriveKeyRequest", "password", {name: "salt"}],
    ["Kmac256DeriveRequest", "context", {number: 4}],
    ["Argon2idDeriveRequest", "kdf_version", {typeName: ".reallyme.crypto.v1.HkdfDomainKeyPurpose"}],
    ["JwaConcatKdfSha256DeriveResult", "derived_key", {type: "TYPE_STRING"}],
  ]) {
    const changed = structuredClone(document);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "Crypto" + name);
    Object.assign(message.field.find(entry => entry.name === field), mutation);
    assert.throws(() => kdfOperations(changed), /incompatible native message/u);
  }
});

test("new platform operations cannot inherit a public result or implicit handle policy", () => {
  const operations = document.file.flatMap(file => file.enumType ?? []).find(type => type.name === "PlatformKeyOperation");
  const variants = operations.value.slice(1).map(item => ({suffix: item.name.slice("PLATFORM_KEY_OPERATION_".length)}));
  for (const change of [
    rows => rows.pop(),
    rows => { rows[0] = rows[1]; },
    rows => { delete rows[0].requiresExistingKey; },
    rows => { delete rows[0].producesSecretMaterial; },
  ]) {
    const metadata = structuredClone(document);
    const selectors = metadata.file.find(file => file.name.endsWith("/selectors.proto"));
    change(selectors.options["[reallyme.crypto.sdk.v1.platform_key_contract]"]);
    assert.throws(() => platformKeyPolicy(variants, metadata), /platform key policy/u);
  }
});

test("Concat KDF rejects party reversal and missing algorithm registration in every SDK", () => {
  const reversed = structuredClone(document);
  const request = reversed.file.flatMap(file => file.messageType ?? [])
    .find(type => type.name === "CryptoJwaConcatKdfSha256DeriveRequest");
  const u = request.field.find(field => field.name === "party_u_info");
  const v = request.field.find(field => field.name === "party_v_info");
  [u.number, v.number] = [v.number, u.number];
  const missing = structuredClone(document);
  const algorithms = missing.file.flatMap(file => file.enumType ?? []).find(type => type.name === "KdfAlgorithm");
  algorithms.value = algorithms.value.filter(item => item.name !== "KDF_ALGORITHM_JWA_CONCAT_KDF_SHA256");
  for (const lane of ["typescript", "swift", "kotlin"]) {
    assert.throws(() => concatSdk(reversed, lane), /unexpected SDK argument order/u);
    assert.throws(() => concatSdk(missing, lane), /invalid Concat KDF projection/u);
  }
});

test("SDK hash profiles reject byte lengths inconsistent with the named digest", () => {
  const metadata = structuredClone(document);
  const registry = metadata.file.find(file => file.name.endsWith("/algorithm_constants.proto"))
    .options["[reallyme.crypto.contract.v1.constant_registry]"];
  const size = registry.modules.flatMap(module => module.constants)
    .find(field => field.nativeName === "SHA3_224_DIGEST_LENGTH");
  size.unsignedValue = "32";
  for (const lane of ["swift", "kotlin", "typescript"]) {
    assert.throws(() => digestBindings(document, metadata, lane), /inconsistent digest width SHA3_224/u);
  }
});

test("KMAC keeps context and customization distinct and returns only the derived key", () => {
  for (const changed of ["context", "result"]) {
    const copy = structuredClone(document);
    const messages = copy.file.flatMap(file => file.messageType ?? []);
    if (changed === "context") {
      const request = messages.find(item => item.name === "CryptoKmac256DeriveRequest");
      const context = request.field.find(field => field.name === "context");
      const customization = request.field.find(field => field.name === "customization");
      [context.number, customization.number] = [customization.number, context.number];
    } else {
      const result = messages.find(item => item.name === "CryptoKmac256DeriveResult");
      result.field.find(field => field.name === "derived_key").name = "context";
    }
    for (const lane of ["swift", "kotlin", "typescript"]) {
      assert.throws(() => kmacSdk(copy, lane), /unexpected SDK argument order|invalid KMAC256 projection|invalid SDK result ownership/u);
    }
  }
});

test("signature proofs reject message swaps, lost PSS parameters and prehash drift", () => {
  const views = bufferProjections(document);
  for (const [name, mutate] of [
    ["RsaVerifyRequest", fields => { [fields[1].number, fields[2].number] = [3, 2]; }],
    ["RsaPssVerifyRequest", fields => fields.splice(2, 1)],
    ["EcdsaDigestVerifyRequest", fields => { fields[2].name = "message"; }],
    ["Ed448OrdinaryVerifyRequest", fields => { [fields[1].number, fields[2].number] = [3, 2]; }],
  ]) {
    const changed = structuredClone(document);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === "Crypto" + name);
    mutate(message.field);
    assert.throws(() => operationProofs(views, changed), /(?:unexpected dispatch field|changed dispatch message)/u);
  }
});

test("provider set adapters require a repeated capability message", () => {
  const changed = structuredClone(document);
  const set = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoProviderCapabilitySet");
  set.field[0].label = "LABEL_OPTIONAL";
  assert.throws(() => sdkViews(changed, "typescript"), /review changed SDK contract CryptoProviderCapabilitySet/u);
});

test("fixed Kotlin signature projections reject missing selectors and BIP-340 input swaps", () => {
  const missing = structuredClone(document);
  const algorithms = missing.file.flatMap(file => file.enumType ?? []).find(type => type.name === "SignatureAlgorithm");
  algorithms.value = algorithms.value.filter(entry => !entry.name.endsWith("_ED25519"));
  assert.throws(() => kotlinFixedSignatures(missing), /missing fixed signature selector ED25519/u);
  const swapped = structuredClone(document);
  const request = swapped.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoBip340SchnorrSignRequest");
  [request.field[0].number, request.field[2].number] = [3, 1];
  assert.throws(() => kotlinFixedSignatures(swapped), /incompatible native BIP-340 operation/u);
});

test("raw X25519 projections require their own selector and never import a compressed point", () => {
  const missing = structuredClone(document);
  const selectors = missing.file.flatMap(file => file.enumType ?? []).find(e => e.name === "KeyAgreementAlgorithm");
  selectors.value = selectors.value.filter(entry => entry.name !== "KEY_AGREEMENT_ALGORITHM_X25519");
  for (const lane of ["swift", "kotlin"]) {
    assert.throws(() => primeAgreementBindings(missing, lane), /missing .*selector/u);
  }
  const swift = primeAgreementBindings(document, "swift").get("X25519.swift");
  assert.match(swift, /PrimeAgreement\.x25519SharedSecret/u);
  assert.match(swift, /Curve25519\.KeyAgreement\.PublicKey\(rawRepresentation: publicKey\)/u);
  assert.doesNotMatch(swift, /compressedRepresentation/u);
});

test("Rust and SDK JWK readers reject missing admission limits", () => {
  for (const field of ["maxKeys", "maxMembers", "maxCanonicalJcsBytes", "maxJsonInputBytes", "maxIgnoredJsonDepth"]) {
    const changed = structuredClone(document);
    const registry = changed.file.find(file => file.name.endsWith("/jwk.proto"));
    delete registry.options["[reallyme.crypto.sdk.v1.jwk_limits]"][field];
    assert.throws(() => jwkViews(document, "", changed), /invalid SDK JWK limits/u);
    assert.throws(() => jwkSdkViews(document, "", changed), /invalid SDK JWK limits/u);
  }
});

test("JWK extension readers honor a tighter schema depth without raising the stack budget", () => {
  const metadata = structuredClone(document);
  const registry = metadata.file.find(file => file.name.endsWith("/jwk.proto"));
  const limits = registry.options["[reallyme.crypto.sdk.v1.jwk_limits]"];
  for (const depth of [0, -1, 1.5, 33, "32"]) {
    limits.maxIgnoredJsonDepth = depth;
    assert.throws(() => jwkViews(document, "", metadata), /invalid SDK JWK limits/u);
  }
  limits.maxIgnoredJsonDepth = 8;
  assert.match(jwkViews(document, "", metadata).get("read_jwk.rs"), /Self \{ remaining: 8 \}/u);
});

test("JWK admission and encoding advance together with the profile and reject ambiguous SLH families", () => {
  const metadata = structuredClone(document);
  const registry = metadata.file.find(file => file.name.endsWith("/jwk.proto"));
  const entries = registry.options["[reallyme.crypto.sdk.v1.jwk_profile]"];
  entries.find(item => item.key === "KEY_ALGORITHM_ED25519").joseAlgorithm = "TestAlg";
  const generated = jwkViews(document, "", metadata);
  for (const filename of ["ed25519_encoders.rs", "key_profiles.rs", "key_identity.rs"]) {
    assert.match(generated.get(filename), /"TestAlg"/u);
    assert.doesNotMatch(generated.get(filename), /"EdDSA"/u);
  }
  const missing = structuredClone(document);
  const keys = missing.file.flatMap(file => file.enumType ?? []).find(type => type.name === "KeyAlgorithm");
  keys.value = keys.value.filter(entry => entry.name !== "KEY_ALGORITHM_SLH_DSA_SHAKE_256F");
  assert.throws(() => jwkViews(missing, "", metadata), /review SLH-DSA JWK admission/u);
});

test("Swift AEAD keeps direct AES-192 linkage separate from normal CryptoKit dispatch", () => {
  const views = bufferProjections(document);
  const source = swiftAead(document, views);
  for (const [method, action] of [["seal", "Encrypt"], ["open", "Decrypt"]]) {
    assert.ok(source.includes("try library.loadAes192Gcm" + action + "()"));
    assert.equal(source.split("return try ReallyMeAesGcm." + method + "Aes192Gcm(").length - 1, 2);
  }
  const changed = structuredClone(document);
  const aead = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "AeadAlgorithm");
  aead.value.push({ name: "AEAD_ALGORITHM_UNKNOWN_TEST_SUITE", number: 99999 });
  assert.throws(() => swiftAead(changed, views), /unreviewed native AEAD/u);
  assert.throws(() => swiftFacade(changed), /unreviewed Swift AEAD provider/u);
});

test("generated Swift KEM routing requires a reviewed suite for each new selector", () => {
  const changed = structuredClone(document);
  const kem = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "KemAlgorithm");
  kem.value.push({ name: "KEM_ALGORITHM_UNKNOWN_TEST_SUITE", number: 99999 });
  assert.throws(() => swiftFacade(changed), /unreviewed Swift KEM provider/u);
});

test("HPKE capability bindings reject swapped identifiers and support in the component oneof", () => {
  // Native support variants use source locations for their Rust names.
  const descriptor = JSON.parse(execFileSync("buf", ["build", "--as-file-descriptor-set", "-o", "-#format=json"],
    {cwd, maxBuffer: 16_777_216}));
  assert.doesNotThrow(() => hpkeSupport(descriptor));
  for (const mutate of [
    fields => { fields[0].typeName = fields[1].typeName; },
    fields => { fields[3].oneofIndex = 0; },
    fields => { fields[1].number = 7; },
  ]) {
    const changed = structuredClone(descriptor);
    const record = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoHpkeComponentCapability");
    mutate(record.field);
    assert.throws(() => hpkeSupport(changed), /changed HPKE capability component/u);
  }
});

test("HPKE borrowed calls reject field swaps and serialized context additions", () => {
  for (const name of ["P256BaseSeal", "P256BaseOpen", "SenderSeal", "ReceiverOpen", "PskSenderSetup", "PskReceiverSetup"]) {
    const changed = structuredClone(document);
    const fields = changed.file.flatMap(file => file.messageType ?? [])
      .find(type => type.name === "CryptoHpke" + name + "Request").field;
    [fields[0].number, fields[1].number] = [2, 1];
    assert.throws(() => hpkeProofs(changed, "hpke"), /changed dispatch message/u);
    [fields[0].number, fields[1].number] = [1, 2];
    fields.push({...fields[0], name: "context", number: fields.length + 1});
    assert.throws(() => hpkeProofs(changed, "hpke"), /changed dispatch message/u);
  }
});

test("SLH providers reject missing parameter pairs, changed argument order and absent key formats", () => {
  const missing = structuredClone(document);
  const types = missing.file.flatMap(file => file.enumType ?? []);
  const suites = types.find(type => type.name === "SignatureAlgorithm");
  suites.value = suites.value.filter(item => item.name !== "SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256F");
  assert.throws(() => slhProviders(missing), /incomplete SHA2/u);
  const swapped = structuredClone(document);
  const fields = swapped.file.flatMap(file => file.messageType ?? [])
    .find(type => type.name === "CryptoSignatureSignRequest").field;
  [fields[1].number, fields[2].number] = [3, 2];
  assert.throws(() => latticeApi(swapped), /invalid native request signature_sign/u);
  assert.throws(() => latticeSuites(swapped, "typescript"), /invalid native request signature_sign/u);
  assert.throws(() => slhProviders(swapped), /invalid native request signature_sign/u);
  const changed = structuredClone(document);
  const formats = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "PublicKeyFormatOperation");
  formats.value = formats.value.filter(item => item.name !== "PUBLIC_KEY_FORMAT_OPERATION_ENCODE");
  assert.throws(() => slhProviders(changed), /incompatible native public key format/u);
  const noKey = structuredClone(document);
  const keys = noKey.file.flatMap(file => file.enumType ?? []).find(type => type.name === "KeyAlgorithm");
  keys.value = keys.value.filter(item => item.name !== "KEY_ALGORITHM_SLH_DSA_SHA2_128S");
  assert.throws(() => slhProviders(noKey), /missing SLH-DSA key format/u);
});

test("HMAC requires a reviewed digest for each MAC selector and storage width", () => {
  const changed = structuredClone(document);
  const mac = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "MacAlgorithm");
  const views = bufferProjections(changed);
  const readWidth = byteReader(parseContractConstantsDescriptor(document).modules, "hmac");
  for (const key of ["HMAC_SHA256_TAG_LENGTH", "HMAC_SHA384_TAG_LENGTH", "HMAC_SHA512_TAG_LENGTH"]) {
    const inconsistent = name => readWidth(name) + Number(name === key);
    assert.throws(() => hmacProviders(changed, views, inconsistent), /inconsistent HMAC tag width/u);
  }
  mac.value.push({name: "MAC_ALGORITHM_HMAC_UNKNOWN", number: 99999});
  assert.throws(() => hmacProviders(changed, views, readWidth), /review HMAC provider/u);
  mac.value = mac.value.filter(item => item.name !== "MAC_ALGORITHM_HMAC_SHA384");
  assert.throws(() => hmacProviders(changed, views, readWidth), /review HMAC provider/u);
});
test("X448 native owners reject new generation modifiers and private scalar fields in agreement", () => {
  for (const name of ["NativeKeyGenerateRequest", "NativePublicKeyRequest", "X448AgreementRequest", "X448KeyDescriptor"]) {
    const changed = structuredClone(document);
    const record = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "Crypto" + name);
    const fields = record.field ??= [];
    fields.push({name: "scalar", number: fields.length + 1, type: "TYPE_BYTES", label: "LABEL_OPTIONAL"});
    assert.throws(() => x448Bindings(changed, document), /changed dispatch message/u);
  }
});

test("explicit ECDSA verification preserves the oneof, encoding and digest boundary", () => {
  for (const [name, mutate] of [
    ["Input", fields => fields.splice(1)],
    ["Input", fields => { fields[1].oneofIndex = 1; }],
    ["MessageInput", fields => { fields[1].name = "digest"; }],
    ["PrehashInput", fields => { fields[1].name = "message"; }],
    ["VerifyRequest", fields => { [fields[1].number, fields[2].number] = [3, 2]; }],
    ["SignOptions", fields => { fields[0].typeName = ".reallyme.crypto.v1.HashAlgorithm"; }],
  ]) {
    const changed = structuredClone(document);
    const type = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoEcdsa" + name);
    mutate(type.field);
    assert.throws(() => ecdsaVerification(changed), /changed dispatch message|invalid ECDSA input/u);
  }
});

test("PBKDF2 bound providers reject swapped password and salt despite identical byte types", () => {
  const changed = structuredClone(document);
  const request = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoKdfDeriveKeyRequest");
  const password = request.field.find(field => field.name === "password");
  const salt = request.field.find(field => field.name === "salt");
  [password.number, salt.number] = [salt.number, password.number];
  assert.throws(() => typescriptFacade(changed), /unexpected SDK argument order kdf_derive_key/u);
});

test("PBKDF2 work limits cannot diverge from the digest or input contracts", () => {
  for (const [name, value] of [["PBKDF2_SHA256_OUTPUT_LENGTH", "31"], ["PBKDF2_MAX_SALT_LENGTH", "4095"],
    ["PBKDF2_RECOMMENDED_MIN_ITERATIONS_SHA256", "99999"],
    ["PBKDF2_RECOMMENDED_MIN_ITERATIONS_SHA512", "10000001"],
    ["PBKDF2_MAX_HMAC_EVALUATIONS", "9999999"]]) {
    const changed = structuredClone(document);
    const file = changed.file.find(item => item.name.endsWith("/primitive_constants.proto"));
    const registry = file.options["[reallyme.crypto.contract.v1.constant_registry]"];
    const module = registry.modules.find(item => item.nativeModule === "pbkdf2");
    module.constants.find(item => item.nativeName === name).unsignedValue = value;
    for (const lane of ["typescript", "swift", "kotlin"]) {
      assert.throws(() => pbkdf2Limits(changed, lane), /PBKDF2/u);
    }
  }
});

test("response transports reject mismatched result and error tags before generation", () => {
  for (const mutation of [{name: "error"}, {number: 2}, {oneofIndex: 1}, {proto3Optional: true}]) {
    const changed = structuredClone(document);
    const response = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoOperationResponse");
    Object.assign(response.field.find(field => field.name === "result"), mutation);
    for (const render of [responseSignatures, wasmDeclarations, typescriptFacade, typescriptResponses]) {
      assert.throws(() => render(changed), /unexpected operation response/u);
    }
  }
});

test("P256 container providers reject new formats, duplicate IDs and changed document fields", () => {
  for (const mutate of [
    (entries) => entries.push({name: "P256_KEY_CONTAINER_FORMAT_NEW_PEM", number: 240}),
    (entries) => { entries[2].number = entries[1].number; },
    (entries) => entries.pop(),
    (_, types) => { types.find(type => type.name === "CryptoP256PrivateKeyContainerImportRequest").field[1].type = "TYPE_STRING"; },
  ]) {
    const changed = structuredClone(document);
    const entries = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "P256KeyContainerFormat").value;
    mutate(entries, changed.file.flatMap(file => file.messageType ?? []));
    for (const target of ["p256", "crypto"]) assert.throws(() => p256Containers(changed, target), /P256/u);
  }
});

test("native contracts preserve validated element ownership and reject ambiguous inputs", () => {
  const signatures = nativeSignatures(document, document);
  for (const [name, source] of signatures) {
    assert.equal(readFileSync(new URL("crates/crypto/src/gen/" + name, cwd), "utf8"), source);
  }
  const group = signatures.get("prime_group_contract.rs").replaceAll(/\s/gu, "");
  assert.ok(group.includes("fn(&GroupScalar,&CryptoPrimeGroupMultiplyRequest)->Result<GroupElement,CryptoError>"));
  for (const mutate of [
    (_, method) => { method.serverStreaming = true; },
    (_, method) => { method.inputType = ".reallyme.crypto.v1.CryptoPrimeGroupElement"; },
    (types) => {
      const fields = types.find(type => type.name === "CryptoLegacyAes256SivOpenRequest").field;
      [fields[1].number, fields[2].number] = [fields[2].number, fields[1].number];
    },
  ]) {
    const changed = structuredClone(document);
    const service = changed.file.flatMap(file => file.service ?? []).find(item => item.name === "PrimeGroupService");
    mutate(changed.file.flatMap(file => file.messageType ?? []), service.method.find(item => item.name === "Multiply"));
    assert.throws(() => nativeSignatures(changed, changed), /native provider boundary|changed dispatch message/u);
  }
});

test("Argon2id SDK bindings reject unknown profiles and swapped secret and salt fields", () => {
  assert.equal(typescriptArgon(document), readFileSync(new URL("packages/ts/src/gen/argon2id.ts", cwd), "utf8"));
  const altered = structuredClone(document);
  const versions = altered.file.flatMap(file => file.enumType ?? []).find(type => type.name === "Argon2idKdfVersion");
  versions.value.push({name: "ARGON2ID_KDF_VERSION_V3", number: 3});
  for (const render of [kotlinArgon, swiftArgon, typescriptArgon]) assert.throws(() => render(altered), /review Argon2 profile versions/u);
  const swapped = structuredClone(document);
  const request = swapped.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoArgon2idDeriveRequest");
  const secret = request.field.find(field => field.name === "secret");
  const salt = request.field.find(field => field.name === "salt");
  [secret.name, salt.name] = [salt.name, secret.name];
  for (const render of [kotlinArgon, swiftArgon, typescriptArgon]) assert.throws(() => render(swapped), /incompatible native message/u);
});

test("provider catalog rejects missing, ambiguous and unsafe registrations", () => {
  const key = "[reallyme.crypto.sdk.v1.registration]";
  for (const change of [
    values => { delete values[1].options[key]; },
    values => { values[1].options[key].label = values[2].options[key].label; },
    values => { values[1].options[key].label = 'bad"label'; },
    values => { values[1].options[key].swift = false; },
    values => { values[1].options[key].android = values[1].options[key].kotlin = true; },
    values => { values[1].number = values[2].number; },
  ]) {
    const fixture = structuredClone(document);
    const file = fixture.file.find(item => item.name.endsWith("/providers.proto"));
    change(file.enumType.find(type => type.name === "SdkProvider").value);
    assert.throws(() => providerCatalog(fixture, "swift"), /invalid SDK provider registration/u);
  }
});

test("variable-width derived keys require guarded byte fields and transfer ownership", () => {
  for (const [target, result] of [["pbkdf2", "CryptoKdfDeriveKeyResult"], ["kmac", "CryptoKmac256DeriveResult"]]) {
    const source = boundedInputs(document, target);
    assert.match(source, /Output \{\s+bytes: Zeroizing<Vec<u8>>/u);
    assert.match(source, /core::mem::take/u);
    const changed = structuredClone(document);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === result);
    message.field.find(field => field.name === "derived_key").type = "TYPE_STRING";
    assert.throws(() => boundedInputs(changed, target), /changed dispatch message/u);
  }
});

test("incremental hash owners reject selector, input, counter and lifecycle drift", () => {
  assert.deepEqual([...incrementalBindings(document).keys()].sort(), ["crypto", "sha2-256", "sha3-256"]);
  for (const [name, mutate] of [
    ["IncrementalHashStartRequest", fields => { fields[0].typeName = ".reallyme.crypto.v1.KdfAlgorithm"; }],
    ["IncrementalHashUpdateRequest", fields => { fields[0].type = "TYPE_STRING"; }],
    ["IncrementalHashUpdateResult", fields => { fields[0].type = "TYPE_UINT32"; }],
    ["IncrementalHashFinalizeRequest", fields => { fields.push({name: "state", number: 1, type: "TYPE_BYTES", label: "LABEL_OPTIONAL"}); }],
    ["HashResult", fields => { fields[1].number = 3; }],
  ]) {
    const changed = structuredClone(document);
    const record = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "Crypto" + name);
    mutate(record.field ??= []);
    assert.throws(() => incrementalBindings(changed), /incompatible native message/u);
  }
});

test("native key descriptors reject missing owner bindings and capability drift", () => {
  for (const [name, method] of [["Ed448Service", "Sign"], ["EcdsaService", "Agree"], ["PrimeGroupService", "Multiply"]]) {
    const changed = structuredClone(document);
    const service = changed.file.flatMap(file => file.service ?? []).find(item => item.name === name);
    delete service.method.find(rpc => rpc.name === method).options;
    assert.throws(() => nativeSignatures(changed, changed), /invalid native provider boundary/u);
  }
  const changed = structuredClone(document);
  const record = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoNativeKeyCapabilities");
  record.field.find(field => field.name === "exposes_private_bytes").name = "exports_secret";
  assert.throws(() => nativeSignatures(changed, changed), /incompatible native message/u);
});

test("fixed-profile HPKE rejects new recipient modifiers, private outputs and changed bounds", () => {
  for (const [name, field] of [["RecipientGenerateRequest", "rng_state"], ["RecipientImportRequest", "format"],
    ["PublicKey", "private_key"], ["Capabilities", "export_policy"]]) {
    const changed = structuredClone(document);
    const record = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoHpkeP256Base" + name);
    const fields = record.field ??= [];
    fields.push({name: field, number: fields.length + 1, label: "LABEL_OPTIONAL", type: "TYPE_BYTES"});
    assert.throws(() => hpkeProofs(changed, "hpke"), /changed dispatch message/u);
  }
});

test("X-Wing requires matching key and KEM selectors", () => {
  const changed = structuredClone(document);
  const keys = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "KeyAlgorithm");
  keys.value = keys.value.filter(item => !item.name.endsWith("_X_WING_768"));
  assert.throws(() => latticeSuites(changed, "typescript"), /review X-Wing provider bindings/u);
  assert.throws(() => latticeSuites(changed, "swift"), /review X-Wing provider bindings/u);
});
