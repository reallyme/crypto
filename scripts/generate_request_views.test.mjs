// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { hkdfMaterial } from "./generate_hkdf_views.mjs";
import { keyEncodingBindings, primeFacades, sec1Bindings, sec1Provider, secureEnclavePolicies } from "./generate_curve_widths.mjs";
import { pbkdf2Limits, primitiveWidths, swiftStatus } from "./generate_sdk_widths.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";

import { keyPairOperations } from "./generate_dispatch_proofs.mjs";
import { aeadViews } from "./generate_aead_views.mjs";
import { fixtureDescriptor, vectorViews } from "./generate_vector_views.mjs";
import { typescriptFacade } from "./generate_typescript_facade.mjs";
import { sdkRoots, sdkViews } from "./generate_sdk_views.mjs";
import { nativeBufferBindings } from "./generate_buffer_bindings.mjs";
import { keyWrapViews } from "./generate_key_wrap_views.mjs";
import { wasmDeclarations, wasmExports, wasmProviderBindings } from "./generate_wasm_declarations.mjs";
import { algorithmSources } from "./generate_sdk_algorithms.mjs";
import { jwkProfiles, sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { jwkSdkViews, jwkTransforms, jwkViews } from "./generate_jwk_views.mjs";
import { facadeViews } from "./generate_facade_views.mjs";
import { jsonAdmission } from "./generate_json_admission.mjs";
import { wireLimits } from "./generate_wire_limits.mjs";
import { androidKeystore, curveWidths, secureEnclaveHandles } from "./generate_curve_widths.mjs";
import { latticeFacades, latticeWidths, slhWidths } from "./generate_lattice_widths.mjs";
import { policyEnums, primitiveSelectors } from "./generate_policy_enums.mjs";
import { openRecordBindings, requestViews } from "./generate_request_views.mjs";

const cwd = new URL("../", import.meta.url);
const header = readFileSync(import.meta.filename, "utf8").split("\n").slice(0, 4).join("\n") + "\n";
const document = JSON.parse(execFileSync("buf", ["build", "--as-file-descriptor-set", "-o", "-#format=json"], {cwd, maxBuffer: 16_777_216}));

const metadata = sdkDescriptor();

test("ProtoJSON rejects aliases and type swaps and keeps new operations binary-only", () => {
  const changed = structuredClone(document);
  const file = changed.file.find(item => item.name === "reallyme/crypto/v1/crypto.proto");
  const fields = file.messageType.find(item => item.name === "CryptoOperationRequest").field;
  const hash = fields.find(field => field.name === "hash");
  const extra = {...hash, name: "new_operation", jsonName: "newOperation", number: 9999,
    typeName: ".reallyme.crypto.v1.CryptoNewOperationRequest"};
  fields.push(extra);
  assert.match(jsonAdmission(changed), /b"newOperation" => Some\(JsonOperationPolicy::SecretBearing\)/u);
  extra.jsonName = hash.jsonName;
  assert.throws(() => jsonAdmission(changed), /invalid operation selector/u);
  fields.pop();
  hash.typeName = fields.find(field => field.name === "aead_open").typeName;
  assert.throws(() => jsonAdmission(changed), /invalid operation selector/u);
});

test("SDK key wrap rejects inconsistent bounds and missing byte widths", () => {
  const changed = structuredClone(metadata);
  const file = changed.file.find(item => item.name.endsWith("/algorithm_constants.proto"));
  const modules = file.options["[reallyme.crypto.contract.v1.constant_registry]"].modules;
  const fields = modules.find(module => module.nativeModule === "aes_kw").constants;
  const limit = fields.find(item => item.nativeName === "AES_KW_MAX_WRAPPED_KEY_LENGTH");
  limit.unsignedValue = "4103";
  assert.throws(() => primitiveWidths(changed, "swift"), /inconsistent key wrap bounds/u);
  fields.splice(fields.indexOf(limit), 1);
  assert.throws(() => primitiveWidths(changed, "kotlin"), {code: "constants-range"});
});

test("curve widths distinguish canonical DER from native output capacity", () => {
  assert.match(curveWidths(metadata, "typescript")[1], /P521_ECDSA_DER_SIGNATURE_MAX_LENGTH = 139;/u);
  assert.match(curveWidths(metadata, "swift")[1], /p521EcdsaDerSignatureMaxLength = 144/u);
  assert.match(curveWidths(metadata, "kotlin")[1], /P521_ECDSA_DER_SIGNATURE_MAX_LENGTH: Int = 144/u);
  const changed = structuredClone(metadata);
  const file = changed.file.find(item => item.name.endsWith("/algorithm_constants.proto"));
  const modules = file.options["[reallyme.crypto.contract.v1.constant_registry]"].modules;
  const fields = modules.find(module => module.nativeModule === "p521").constants;
  fields.find(item => item.nativeName === "P521_SIGNATURE_DER_MAX_LEN").unsignedValue = "138";
  for (const lane of ["typescript", "swift", "kotlin"]) {
    assert.throws(() => curveWidths(changed, lane), /inconsistent SEC1 or signature widths/u);
  }
});

test("the SDKs cannot share a key size across incompatible parameter sets", () => {
  const changed = structuredClone(metadata);
  const file = changed.file.find(item => item.name.endsWith("/algorithm_constants.proto"));
  const modules = file.options["[reallyme.crypto.contract.v1.constant_registry]"].modules;
  const kem = modules.find(module => module.nativeModule === "ml_kem_768");
  const field = kem.constants.find(item => item.nativeName === "ML_KEM_768_SECRET_KEY_LEN");
  field.unsignedValue = "63";
  for (const lane of ["typescript", "swift", "kotlin"]) {
    assert.throws(() => latticeWidths(document, changed, lane), /inconsistent lattice byte width/u);
  }
});

test("all SLH-DSA adapters reject inconsistent FIPS 205 key widths", () => {
  const changed = structuredClone(metadata);
  const file = changed.file.find(item => item.name.endsWith("/algorithm_constants.proto"));
  const modules = file.options["[reallyme.crypto.contract.v1.constant_registry]"].modules;
  const slh = modules.find(module => module.nativeModule === "slh_dsa");
  slh.constants.find(item => item.nativeName === "SLH_DSA_192_PUBLIC_KEY_LEN").unsignedValue = "49";
  for (const lane of ["typescript", "swift", "kotlin"]) {
    assert.throws(() => slhWidths(document, changed, lane), /inconsistent FIPS 205 widths/u);
  }
});

test("policy projections preserve sparse wire IDs and reject ambiguity", () => {
  const changed = structuredClone(document);
  const policy = changed.file.find(f => f.name === "reallyme/crypto/v1/policy.proto");
  const values = policy.enumType.find(type => type.name === "SecretMaterialOperation").value;
  const seal = values.find(entry => entry.name === "SECRET_MATERIAL_OPERATION_AEAD_SEAL");
  seal.number = 107;
  const enums = policyEnums(changed, metadata).get("secret_material/enums.rs");
  assert.match(enums, /AeadSeal = 107,/u);
  assert.match(enums, /AeadOpen = 110,/u);
  for (const number of [0, -1, 110]) {
    seal.number = number;
    assert.throws(() => policyEnums(changed, metadata), /invalid policy discriminant/u);
  }
});

test("curve and group identifiers cannot silently acquire a second selector", () => {
  for (const name of ["CryptoEcdsaCurveIdentifier", "CryptoPrimeGroupIdentifier"]) {
    const changed = structuredClone(document);
    const schema = changed.file.find(f => f.name === "reallyme/crypto/v1/crypto.proto");
    const fields = schema.messageType.find(type => type.name === name).field;
    fields.push({...fields[0], number: 2, name: "other"});
    assert.throws(() => policyEnums(changed, metadata), /invalid identity message/u);
  }
});

test("all borrowed operations, JWK owners and SDK views match the compiled descriptor", () => {
  const generated = new Map([
    ...requestViews(document),
    ["crates/proto/src/generated/json_admission.rs", jsonAdmission(document)],
    ...Array.from(wasmExports(document), ([path, source]) => ["crates/wasm/src/gen/" + path, source]),
    ...Array.from(jwkViews(document, header, metadata), ([path, source]) => ["crates/jwk/src/gen/" + path, source]),
  ]);
  for (const [lane, root] of sdkRoots) {
    for (const [name, source] of sdkViews(document, lane)) generated.set(root + "gen/" + name, source);
  }
  const decryptors = new Set();
  for (const pkg of ["aes256-gcm", "aes256-gcm-siv", "chacha20-poly1305"]) {
    const facade = generated.get("crates/crypto/src/gen/" + pkg.replaceAll("-", "_") + "_facade.rs");
    const provider = aeadViews(document, pkg).get("operations.rs");
    const signatures = source => [...source.matchAll(/pub fn (decrypt\w*)\([^)]*\) -> Result<([^,]+),/gu)]
      .map(([, name, output]) => {
        assert.equal(output, "zeroize::Zeroizing<Vec<u8>>");
        assert.ok(!name.endsWith("_zeroizing"));
        return name;
      });
    const names = signatures(facade);
    assert.deepEqual(names, signatures(provider));
    for (const name of names) decryptors.add(pkg + "/" + name);
  }
  assert.equal(decryptors.size, 6);
  for (const [path, value] of generated) {
    assert.equal(readFileSync(new URL(path, cwd), "utf8"), value, path);
  }
});

test("incompatible changes cannot weaken a borrowed request or a JWK field", () => {
  const messages = document.file.filter(file => file.package === "reallyme.crypto.v1").flatMap(file => file.messageType ?? []);
  const find = (name) => messages.find(m => m.name === name);
  const fields = find("PublicJwkJsonFields").field;
  const key = fields.find(field => field.name === "public_key");
  const original = key.jsonName;
  try {
    key.jsonName = 'pub"';
    assert.throws(() => jwkViews(document, header, metadata), TypeError);
    assert.throws(() => jwkSdkViews(document, header), TypeError);
  } finally {
    key.jsonName = original;
  }
  const nonce = find("CryptoAeadOpenRequest").field.find(field => field.name === "nonce");
  const type = nonce.type;
  try {
    nonce.type = "TYPE_STRING";
    assert.throws(() => requestViews(document), TypeError);
  } finally {
    nonce.type = type;
  }
});

test("facade rejects secret and metadata shape changes before emitting SDK records", () => {
  for (const [record, key, patch] of [
    ["CryptoAlgorithmIdentifier", "signature", {oneofIndex: 1}],
    ["HpkeSuiteIdentifier", "kdf", {typeName: ".reallyme.crypto.v1.HpkeKemId"}],
    ["CryptoKeyPair", "secret_key", {type: "TYPE_STRING"}],
    ["CryptoKemEncapsulation", "shared_secret", {proto3Optional: true}],
    ["CryptoHpkeSealedMessage", "ciphertext", {label: "LABEL_REPEATED"}],
    ["PublicJwks", "keys", {label: "LABEL_OPTIONAL"}],
  ]) {
    const changed = structuredClone(document);
    const messages = changed.file.flatMap(file => file.messageType ?? []);
    const field = messages.find(message => message.name === record).field.find(value => value.name === key);
    Object.assign(field, patch);
    assert.throws(() => facadeViews(changed, metadata, header), TypeError);
  }
  const incompatible = structuredClone(metadata);
  incompatible.file.find(f => f.name.endsWith("/multikey.proto")).messageType[0].field[1].proto3Optional = false;
  assert.throws(() => facadeViews(document, incompatible, header), TypeError);
});

test("dispatch rejects inconsistent AEAD and MAC parameters and missing RSA salt presence", () => {
  for (const [record, key] of [
    ["CryptoAeadOpenRequest", "aad"], ["CryptoMacVerifyRequest", "key"], ["CryptoRsaPssParams", "salt_length"],
  ]) {
    const changed = structuredClone(document);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === record);
    const field = message.field.find(item => item.name === key);
    if (record === "CryptoRsaPssParams") field.proto3Optional = false;
    else field.type = "TYPE_STRING";
    assert.throws(() => requestViews(changed), TypeError);
  }
});

test("JWK admission follows descriptor JSON names and rejects an incompatible key collection", () => {
  const modified = structuredClone(document);
  const messages = modified.file.flatMap(file => file.messageType ?? []);
  const member = messages.find(message => message.name === "PublicJwkJsonFields")
    .field.find(field => field.name === "usage");
  member.jsonName = "purpose";
  const source = jwkViews(modified, header, metadata).get("jwk.rs");
  assert.match(source, /"purpose" => Some\(\(&mut fields\.usage, true\)\)/u);
  assert.match(source, /"EC" => Some\(&\[[^\]]*"purpose"/u);
  assert.doesNotMatch(source, /"use" => Some/u);
  messages.find(message => message.name === "PublicJwksJsonFields").field[0].label = "LABEL_OPTIONAL";
  assert.throws(() => jwkViews(modified, header, metadata), TypeError);
});

test("key wrap bindings match Buf output and reject incompatible key owners", () => {
  for (const [name, output] of keyWrapViews(document)) {
    assert.equal(readFileSync(new URL("crates/aes-kw/src/gen/" + name, cwd), "utf8"), output);
  }
  const changed = structuredClone(document);
  const schema = changed.file.find(file => file.name === "reallyme/crypto/v1/crypto.proto");
  const selector = schema.enumType.find(type => type.name === "KeyWrapAlgorithm");
  selector.value.push({ name: "KEY_WRAP_ALGORITHM_AES_512_KW", number: 130 });
  assert.throws(() => keyWrapViews(changed), TypeError);
  selector.value.pop();
  schema.messageType.find(type => type.name === "CryptoKeyUnwrapResult").field[1].type = "TYPE_STRING";
  assert.throws(() => keyWrapViews(changed), TypeError);
});

test("AEAD owners and public functions follow the selected algorithms and both message directions", () => {
  for (const pkg of ["aes256-gcm", "aes256-gcm-siv", "chacha20-poly1305"]) {
    for (const [name, value] of aeadViews(document, pkg)) {
      const path = "crates/" + pkg + "/src/gen/" + name;
      assert.equal(readFileSync(new URL(path, cwd), "utf8"), value, path);
    }
  }
  for (const name of ["CryptoAeadSealRequest", "CryptoAeadSealResult", "CryptoAeadOpenRequest", "CryptoAeadOpenResult"]) {
    const changed = structuredClone(document);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === name);
    message.field.at(-1).type = "TYPE_STRING";
    assert.throws(() => aeadViews(changed, "aes256-gcm"), TypeError);
  }
  const changed = structuredClone(document);
  const algorithms = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "AeadAlgorithm");
  algorithms.value.pop();
  assert.throws(() => aeadViews(changed, "chacha20-poly1305"), TypeError);
});

test("Argon2 declarations reject lost budget presence, changed versions and altered secret storage", () => {
  for (const [name, field] of [["CryptoArgon2BudgetFitRequest", "lanes_limit"], ["CryptoArgon2FixedDeriveRequest", "secret"]]) {
    const changed = structuredClone(document);
    const record = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === name);
    const member = record.field.find(item => item.name === field);
    if (field === "secret") member.type = "TYPE_STRING";
    else member.proto3Optional = false;
    assert.throws(() => requestViews(changed), TypeError);
  }
  const changed = structuredClone(document);
  changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === "Argon2idKdfVersion").value[1].number = 3;
  assert.throws(() => requestViews(changed), TypeError);
});

test("test-only vector projections retain exact field names and negative cases", () => {
  const fixtures = fixtureDescriptor();
  const path = "crates/conformance/src/bin/gen_vectors/gen/models.rs";
  assert.equal(readFileSync(new URL(path, cwd), "utf8"), vectorViews(document, fixtures));
  const records = fixtures.file.find(file => file.package === "reallyme.crypto.vectors.v1").messageType;
  const p256 = records.find(record => record.name === "P256Vector");
  p256.field.at(-1).name = "unreviewed_case";
  p256.field.at(-1).jsonName = "unreviewed_case";
  assert.throws(() => vectorViews(document, fixtures), TypeError);
});

test("native key identifiers cannot silently lose their operation family", () => {
  const changed = structuredClone(document);
  const enums = changed.file.flatMap(file => file.enumType ?? []);
  const signatures = enums.find(type => type.name === "SignatureAlgorithm");
  signatures.value = signatures.value.filter(entry => entry.name !== "SIGNATURE_ALGORITHM_ED25519");
  assert.throws(() => requestViews(changed, "crypto/core"), /unclassified key/u);
});

test("dispatch rejects swapped equal-width inputs and unguarded result substitutions", () => {
  for (const [name, left, right] of [
    ["CryptoSignatureSignRequest", "message", "secret_key"],
    ["CryptoSignatureVerifyRequest", "message", "signature"],
    ["CryptoKemEncapsulation", "ciphertext", "shared_secret"],
    ["CryptoKeyPair", "public_key", "secret_key"],
  ]) {
    const changed = structuredClone(document);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === name);
    const a = message.field.find(field => field.name === left);
    const b = message.field.find(field => field.name === right);
    [a.number, b.number] = [b.number, a.number];
    assert.throws(() => sdkViews(changed, "kotlin"), TypeError);
    assert.throws(() => requestViews(changed, "crypto/dispatch"), /changed dispatch message/u);
    if (name === "CryptoKemEncapsulation") {
      assert.throws(() => keyPairOperations(changed), /changed dispatch message/u);
      assert.throws(() => requestViews(changed, "ml-kem-512"), TypeError);
    }
    if (name === "CryptoSignatureSignRequest") {
      assert.throws(() => requestViews(changed, "ml-dsa-44"), TypeError);
    }
    if (name === "CryptoKeyPair") {
      assert.throws(() => keyPairOperations(changed), /changed dispatch message/u);
      assert.throws(() => requestViews(changed, "crypto"), /invalid native result key_agreement_derive_key_pair/u);
    }
    if (name.startsWith("CryptoSignature")) {
      assert.throws(() => requestViews(changed, "crypto/signer"), /changed dispatch message/u);
    }
  }
});

test("SDK adapters reject missing bounds and a selector moved out of the algorithm oneof", () => {
  const changed = structuredClone(metadata);
  const registry = changed.file.find(file => file.name.endsWith("/jwk.proto"));
  const limits = registry.options["[reallyme.crypto.sdk.v1.jwk_limits]"];
  delete limits.maxKeys;
  assert.throws(() => jwkSdkViews(document, header, changed), /invalid SDK JWK limits/u);
  const altered = structuredClone(document);
  const file = altered.file.find(item => item.name === "reallyme/crypto/v1/crypto.proto");
  const selector = file.messageType.find(message => message.name === "CryptoAlgorithmIdentifier");
  delete selector.field.find(field => field.name === "signature").oneofIndex;
  assert.throws(() => jwkSdkViews(altered, header, metadata), /invalid JWK algorithm selector/u);
});

test("error envelope projections reject overlap and inconsistent decode limits", () => {
  const changed = structuredClone(metadata);
  const registry = changed.file.find(file => file.name.endsWith("/primitive_constants.proto"));
  const modules = registry.options["[reallyme.crypto.contract.v1.constant_registry]"].modules;
  const fields = modules.find(module => module.nativeModule === "proto_wire").constants;
  const find = name => fields.find(entry => entry.nativeName === name);
  const overhead = find("MAX_CRYPTO_OPERATION_RESPONSE_OVERHEAD_BYTES");
  overhead.unsignedValue = "2147483647";
  assert.throws(() => wireLimits(document, changed), /operation response exceeds signed buffer capacity/u);
  overhead.unsignedValue = "32";
  const outputs = wireLimits(document, changed);
  assert.match(outputs.typescript, /MAX_CRYPTO_OPERATION_RESPONSE_BYTES = 1048608;/u);
  assert.match(outputs.swiftResponse, /maxOperationResponseBytes = 1048608\n/u);
  const limit = find("CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT");
  limit.unsignedValue = "1048577";
  assert.throws(() => wireLimits(document, changed), /error envelope exceeds message limit/u);
  limit.unsignedValue = "1024";
  find("PRIMITIVE_REASON_CODE_MAX").signedValue = "200";
  assert.throws(() => wireLimits(document, changed), {code: "constants-reason-range"});
});

test("SDK JWK profiles require unique native identities and byte widths", () => {
  const changed = structuredClone(metadata);
  const registry = changed.file.find(file => file.name.endsWith("/jwk.proto"));
  const entries = registry.options["[reallyme.crypto.sdk.v1.jwk_profile]"];
  entries.push(entries[0]);
  assert.throws(() => jwkProfiles(document, changed), /duplicate JWK/u);
  entries.pop();
  const constants = changed.file.find(file => file.name.endsWith("/algorithm_constants.proto"));
  const modules = constants.options["[reallyme.crypto.contract.v1.constant_registry]"].modules;
  const ed = modules.find(item => item.nativeModule === "ed25519");
  ed.constants = ed.constants.filter(field => field.nativeName !== "PUBLIC_KEY_LENGTH");
  assert.throws(() => jwkProfiles(document, changed), /key width/u);
});

test("SDK catalogs cannot promote an unreviewed HPKE suite or substitute a component", () => {
  const options = (data, name) => data.file.find(file => file.name.endsWith("/" + name + ".proto")).options;
  const changed = structuredClone(metadata);
  const registry = options(changed, "adapter_constants")["[reallyme.crypto.contract.v1.constant_registry]"];
  const wasm = registry.modules.find(module => module.nativeModule === "wasm_suite");
  const original = wasm.constants[0].unsignedValue;
  wasm.constants[0].unsignedValue = "7";
  assert.throws(() => algorithmSources(document, changed, "typescript"), /inconsistent SDK HPKE/u);
  wasm.constants[0].unsignedValue = original;
  const widths = structuredClone(metadata);
  const sizes = options(widths, "hpke_constants")["[reallyme.crypto.contract.v1.constant_registry]"];
  sizes.modules.find(m => m.nativeModule === "hpke").constants.find(c => c.nativeName === "HPKE_P256_PUBLIC_KEY_LEN").unit = "UNIT_IDENTIFIER";
  for (const lane of ["swift", "kotlin", "typescript"]) {
    assert.throws(() => algorithmSources(document, widths, lane), /invalid HPKE byte width/u);
  }
  wasm.constants[0].nativeName = "HPKE_SUITE_P256_SHA256_AES128GCM";
  assert.throws(() => algorithmSources(document, changed, "typescript"), /inconsistent SDK HPKE/u);
  const invalid = structuredClone(metadata);
  const suites = options(invalid, "hpke_constants")["[reallyme.crypto.contract.v1.hpke_registry]"].suites;
  const suite = suites.find(item => item.nativeName === "HPKE_DHKEM_P256_HKDF_SHA256_AES256GCM");
  suite.components.aead.valueName = "HPKE_AEAD_ID_AES_128_GCM";
  assert.throws(() => algorithmSources(document, invalid, "kotlin"), /inconsistent HPKE suite components/u);
  suite.components.aead.valueName = "HPKE_AEAD_ID_UNSPECIFIED";
  assert.throws(() => algorithmSources(document, invalid, "swift"), /invalid HPKE suite component/u);
});

test("public multicodecs exclude private identifiers and require the correct oneof", () => {
  const source = new Map(algorithmSources(document, metadata, "typescript")).get("protoIdentifiers.ts");
  assert.match(source, /MulticodecKeyAlgorithm\.ED25519_PUB/u);
  assert.doesNotMatch(source, /_PRIV|-priv"/u);
  const changed = structuredClone(document);
  const message = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoAlgorithmIdentifier");
  delete message.field.find(field => field.name === "signature").oneofIndex;
  assert.throws(() => algorithmSources(changed, metadata, "typescript"), /invalid identifier branch/u);
});

test("WASM provider status codes must be distinct nonzero identifiers", () => {
  const changed = structuredClone(metadata);
  const file = changed.file.find(item => item.name.endsWith("/adapter_constants.proto"));
  const registry = file.options["[reallyme.crypto.contract.v1.constant_registry]"];
  const status = registry.modules.find(module => module.nativeModule === "wasm_status").constants;
  for (const value of ["0", "4294967296", status[1].unsignedValue]) {
    status[0].unsignedValue = value;
    assert.throws(() => wasmProviderBindings(document, changed), /invalid WASM status/u);
  }
});

test("deterministic encapsulation requires test vectors and the complete randomness field", () => {
  const exports = wasmExports(document);
  for (const [file, count] of [["ml_kem.rs", 3], ["x_wing.rs", 1], ["hpke.rs", 1]]) {
    const source = exports.get(file);
    const bindings = source.match(/#\[cfg\(feature = "test-vectors"\)\]\s*#\[wasm_bindgen\(js_name = \w+Derand\)\]/gu);
    assert.equal(bindings?.length, count);
  }
  for (const name of ["CryptoKemConformanceEncapsulateRequest", "CryptoHpkeBaseSealConformanceRequest"]) {
    const changed = structuredClone(document);
    const types = changed.file.flatMap(file => file.messageType ?? []);
    const fields = types.find(message => message.name === name).field;
    fields.find(field => field.name === "encapsulation_randomness").type = "TYPE_UINT32";
    assert.throws(() => wasmExports(changed), TypeError);
  }
});

test("WASM projections reject changed types, missing result branches and mixed request identifiers", () => {
  for (const mutate of [
    find => { find("CryptoAeadOpenRequest").field.find(f => f.name === "key").type = "TYPE_UINT32"; },
    find => { find("CryptoOperationResult").field = find("CryptoOperationResult").field.filter(f => f.name !== "kmac256_derive"); },
    find => { find("CryptoOperationRequest").field.find(f => f.name === "signature_verify").number++; },
    find => { delete find("CryptoRsaPssParams").field.find(f => f.name === "salt_length").proto3Optional; },
  ]) {
    const changed = structuredClone(document);
    const types = changed.file.flatMap(file => file.messageType ?? []);
    mutate(name => types.find(type => type.name === name));
    assert.throws(() => wasmDeclarations(changed), TypeError);
  }
});

test("Secure Enclave prefixes use raw protocol bytes and cannot overlap", () => {
  const swift = secureEnclaveHandles(metadata);
  assert.ok(swift.includes("handlePrefix: [UInt8] = [83, 69, 58]"));
  assert.ok(swift.includes("handlePrefix: [UInt8] = [83, 69, 83, 58]"));
  const changed = structuredClone(metadata);
  const file = changed.file.find(item => item.name.endsWith("/algorithm_constants.proto"));
  const modules = file.options["[reallyme.crypto.contract.v1.constant_registry]"].modules;
  const fields = modules.find(module => module.nativeModule === "p256").constants;
  const suffix = fields.find(item => item.nativeName === "SE_SIGNING_STORAGE_SUFFIX");
  const original = suffix.bytesValue;
  suffix.bytesValue = fields.find(item => item.nativeName === "SE_AGREEMENT_STORAGE_SUFFIX").bytesValue;
  assert.throws(() => secureEnclaveHandles(changed), /ambiguous Secure Enclave storage/u);
  suffix.bytesValue = original;
  const signing = fields.find(item => item.nativeName === "SE_SIGNING_HANDLE_PREFIX");
  for (const collision of ["SE", "SE:", "SE:sign"]) {
    signing.bytesValue = Buffer.from(collision).toString("base64");
    assert.throws(() => secureEnclaveHandles(changed), /ambiguous Secure Enclave/u);
  }
});

test("primitive selector subsets preserve sparse IDs and reject unregistered values", () => {
  const hkdf = primitiveSelectors(document, metadata, "hkdf");
  assert.match(hkdf.get("hkdf_hash.rs"), /Sha3_256 = 210,/u);
  assert.match(hkdf.get("domain_key_purpose.rs"), /ManifestCommitmentKey = 400,/u);
  assert.doesNotMatch(primitiveSelectors(document, metadata, "crypto").get("operations/ecdsa_hash.rs"), /Sha3_256/u);
  assert.doesNotMatch(primitiveSelectors(document, metadata, "pbkdf2").get("pbkdf2_prf.rs"), /HmacSha384/u);
  for (const invalid of ["HASH_ALGORITHM_UNSPECIFIED", "HASH_ALGORITHM_UNKNOWN", "HASH_ALGORITHM_SHA2_256"]) {
    const changed = structuredClone(metadata);
    const file = changed.file.find(entry => entry.name.endsWith("/selectors.proto"));
    file.options["[reallyme.crypto.sdk.v1.hkdf_hash]"].push(invalid);
    assert.throws(() => primitiveSelectors(document, changed, "hkdf"), /selector/u);
  }
});

test("curve facades reject missing agreement or substituted signature algorithms", () => {
  for (const [name, key] of [["SignatureAlgorithm", "ECDSA_P256_SHA256"], ["KeyAgreementAlgorithm", "P521_ECDH"],
    ["SignatureAlgorithm", "ED25519"], ["KeyAgreementAlgorithm", "X25519"], ["SignatureAlgorithm", "ECDSA_SECP256K1_SHA256"]]) {
    const changed = structuredClone(document);
    const type = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === name);
    type.value.find(item => item.name.endsWith("_" + key)).name += "_UNKNOWN";
    assert.throws(() => primeFacades(changed, metadata), /incompatible ECDSA or ECDH/u);
  }
});

test("HPKE projections reject mismatched branches and changed secret output types", () => {
  for (const [message, field, patch] of [
    ["CryptoOperationResult", "hpke_open", {number: 62}],
    ["CryptoOperationResult", "hpke_psk_open", {typeName: ".reallyme.crypto.v1.CryptoHpkeSealedMessage"}],
    ["CryptoHpkeReceiverExportResult", "exporter_secret", {type: "TYPE_STRING"}],
    ["CryptoHpkeSenderExportConformanceRequest", "encapsulation_randomness", {type: "TYPE_UINT64"}],
  ]) {
    const changed = structuredClone(document);
    const record = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === message);
    Object.assign(record.field.find(f => f.name === field), patch);
    if (field === "hpke_open") {
      for (const lane of ["swift", "kotlin", "typescript"]) assert.throws(() => sdkViews(changed, lane), /unpaired SDK operation/u);
    }
    for (const pkg of ["crypto", "hpke"]) assert.throws(() => requestViews(changed, pkg), TypeError);
  }
});

test("JNI rejects byte slot swaps and C random outputs require an explicit purpose", () => {
  const changed = structuredClone(document);
  const messages = changed.file.flatMap(file => file.messageType ?? []);
  const fields = messages.find(m => m.name === "CryptoAeadOpenRequest").field;
  const key = fields.find(f => f.name === "key");
  const nonce = fields.find(f => f.name === "nonce");
  [key.number, nonce.number] = [nonce.number, key.number];
  assert.throws(() => nativeBufferBindings(changed, "ffi"), TypeError);
  assert.throws(() => sdkViews(changed, "kotlin"), TypeError);
  const altered = structuredClone(document);
  const random = altered.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoRandomBytesRequest");
  random.field[0].typeName = ".reallyme.crypto.v1.AeadAlgorithm";
  assert.throws(() => nativeBufferBindings(altered, "ffi"), TypeError);
});

test("HKDF extract preserves optional salt presence", () => {
  const changed = structuredClone(document);
  const type = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === "CryptoHkdfExtractSha384Request");
  delete type.field.find(field => field.name === "salt").proto3Optional;
  assert.throws(() => hkdfMaterial(changed), /incompatible HKDF material salt/u);
});

test("native C and Swift bindings require matching operation and result shapes", () => {
  for (const name of [
    "CryptoRandomBytesResult", "CryptoKdfDeriveKeyRequest", "CryptoKdfDeriveKeyResult", "CryptoKmac256DeriveRequest", "CryptoKmac256DeriveResult",
    "CryptoMacVerifyRequest", "CryptoMacAuthenticateRequest", "CryptoMacAuthenticateResult", "CryptoBip340SchnorrSignRequest", "CryptoHashRequest", "CryptoKemDecapsulateRequest",
    "CryptoSignatureSignResult", "CryptoKeyPair", "CryptoP256SignatureNormalizeRequest", "CryptoKeyAgreementDeriveSharedSecretRequest",
  ]) {
    const changed = structuredClone(document);
    const type = changed.file.flatMap(file => file.messageType ?? []).find(message => message.name === name);
    type.field.find(field => field.type === "TYPE_BYTES").type = "TYPE_UINT32";
    for (const lane of ["ffi", "swift"]) assert.throws(() => nativeBufferBindings(changed, lane), TypeError);
  }
});

test("SDKs reject incompatible shared AEAD sizes and duplicate native error codes", () => {
  const changed = structuredClone(metadata);
  const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
  const fields = modules.flatMap(module => module.constants ?? []);
  fields.find(field => field.nativeName === "CHACHA20_POLY1305_TAG_LENGTH").unsignedValue = "15";
  for (const lane of ["typescript", "swift", "kotlin"]) {
    assert.throws(() => primitiveWidths(changed, lane), /inconsistent AEAD byte width/u);
  }
  const status = structuredClone(metadata);
  const file = status.file.find(item => item.name.endsWith("/adapter_constants.proto"));
  const registry = file.options["[reallyme.crypto.contract.v1.constant_registry]"];
  const codes = registry.modules.find(module => module.nativeModule === "ffi_status").constants;
  codes.find(field => field.nativeName === "CRYPTO_INVALID_KEY").signedValue = "-1";
  assert.throws(() => swiftStatus(status), TypeError);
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
    const changed = structuredClone(metadata);
    const file = changed.file.find(item => item.name.endsWith("/primitive_constants.proto"));
    const registry = file.options["[reallyme.crypto.contract.v1.constant_registry]"];
    const module = registry.modules.find(item => item.nativeModule === "pbkdf2");
    module.constants.find(item => item.nativeName === name).unsignedValue = value;
    for (const lane of ["typescript", "swift", "kotlin"]) {
      assert.throws(() => pbkdf2Limits(changed, lane), /PBKDF2/u);
    }
  }
});

test("Secure Enclave profiles reject weakened, duplicate or unregistered policy pairs", () => {
  for (const mutate of [
    policies => { policies[1].accessibility = policies[0].accessibility; },
    policies => { policies[1] = policies[0]; },
    policies => { policies[0].accessPolicy = "APPLE_SECURE_ENCLAVE_ACCESS_POLICY_DEVICE_PASSCODE"; },
    policies => { policies.pop(); },
  ]) {
    const changed = structuredClone(metadata);
    const file = changed.file.find(entry => entry.name.endsWith("/selectors.proto"));
    mutate(file.options["[reallyme.crypto.sdk.v1.apple_ecdh_policy]"]);
    assert.throws(() => secureEnclavePolicies(changed), /Apple key profile/u);
  }
});

test("JWK readers share a nonempty private member registry disjoint from public fields", () => {
  for (const invalid of [[], ["d", "d"], ["use"], ["public_key"], ["pub"], ["bad-name"]]) {
    const changed = structuredClone(metadata);
    const registry = changed.file.find(file => file.name.endsWith("/jwk.proto"));
    registry.options["[reallyme.crypto.sdk.v1.private_jwk_member]"] = invalid;
    assert.throws(() => jwkViews(document, header, changed), /private JWK member registry/u);
    assert.throws(() => jwkSdkViews(document, header, changed), /private JWK member registry/u);
  }
});

test("open providers require complete request/result pairs and non-negotiable tag widths", () => {
  const source = openRecordBindings(document, metadata);
  assert.equal(source.match(/pub fn /gu)?.length, 4);
  assert.equal(source.match(/crate::authenticate_record::authenticate_record\(record, authenticate\)/gu)?.length, 4);
  assert.doesNotMatch(source, /const TAG_LEN|pub fn \w+</u);
  for (const name of ["aead_open", "hpke_open", "hpke_psk_open"]) {
    const changed = structuredClone(document);
    const result = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoOperationResult");
    result.field.find(field => field.name === name).number += 1000;
    assert.throws(() => openRecordBindings(changed, metadata), /inconsistent open operation/u);
  }
  for (const tag of ["AES_256_GCM_TAG_LENGTH", "AES_256_GCM_SIV_TAG_LENGTH", "CHACHA20_POLY1305_TAG_LENGTH", "HPKE_AEAD_TAG_LEN"]) {
    const changed = structuredClone(metadata);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const field = modules.flatMap(module => module.constants ?? []).find(item => item.nativeName === tag);
    field.unsignedValue = "15";
    assert.throws(() => openRecordBindings(document, changed), TypeError);
  }
});

test("X-Wing dispatch and provider restrict caller-controlled randomness to conformance", () => {
  const providers = requestViews(document, "x-wing");
  const facade = requestViews(document, "crypto").get("crates/crypto/src/gen/x_wing_facade.rs");
  const leaf = providers.get("crates/x-wing/src/gen/encapsulate.rs");
  for (const source of [leaf, facade]) {
    assert.match(source, /#\[cfg\(feature = "test-vectors"\)\]\npub fn x_wing_768_encapsulate_derand\(\s*public_key: &\[u8\],\s*encapsulation_randomness: &\[u8\],/u);
    assert.match(source, /pub fn x_wing_768_encapsulate\(\s*public_key: &\[u8\],\s*\) -> Result<\(Vec<u8>, Zeroizing<Vec<u8>>\)/u);
  }
  const changed = structuredClone(document);
  const request = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoKemConformanceEncapsulateRequest");
  request.field[2].name = "secret_key";
  assert.throws(() => requestViews(changed, "x-wing"), /incompatible native byte contract/u);
});

test("lattice facades preserve test-only encapsulation and reject reordered secret inputs", () => {
  const modules = latticeFacades(document);
  assert.equal(modules.size, 6);
  for (const [file, source] of modules) {
    if (file.startsWith("ml_kem_")) {
      assert.match(source, /#\[cfg\(feature = "test-vectors"\)\]\npub fn ml_kem_\d+_encapsulate_derand/u);
    }
  }
  const changed = structuredClone(document);
  const request = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoKemDecapsulateRequest");
  const [ciphertext, secret] = request.field.slice(1);
  [ciphertext.number, secret.number] = [secret.number, ciphertext.number];
  assert.throws(() => latticeFacades(changed), /invalid native request/u);
});

test("SEC1 admission rejects a mismatched coordinate width for each curve", () => {
  for (const curve of ["P256", "P384", "P521", "SECP256K1"]) {
    const changed = structuredClone(metadata);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const field = modules.flatMap(module => module.constants ?? []).find(item => item.nativeName === curve + "_PUBLIC_KEY_COMPRESSED_LEN");
    field.unsignedValue = "32";
    assert.throws(() => sec1Bindings(document, changed), /inconsistent SEC1/u);
    if (curve !== "SECP256K1") {
      const id = curve.toLowerCase();
      assert.throws(() => sec1Provider(document, changed, id), /inconsistent SEC1/u);
      const binding = sec1Provider(document, metadata, id);
      assert.equal(binding, readFileSync(new URL("crates/" + id + "/src/gen/sec1.rs", cwd), "utf8"));
      assert.equal(binding.match(/parse_public_key\(public_key\)\?/gu)?.length, 2);
    }
  }
});

test("both C format directions use the same suite validator as the Rust key provider", () => {
  const ffi = nativeBufferBindings(document, "ffi");
  const source = keyEncodingBindings(document).get("key_encoding.rs");
  assert.equal(readFileSync(new URL("crates/crypto/src/gen/key_encoding.rs", cwd), "utf8"), source);
  for (const id of ["ml_kem_512", "ml_kem_768", "ml_kem_1024", "ml_dsa_44", "ml_dsa_65", "ml_dsa_87"]) {
    const name = "validate_" + id + "_public_key";
    assert.equal(ffi.get(id + ".rs").split("key_encoding::" + name).length, 3);
    const body = source.split("pub fn " + name + "(")[1].split("}")[0];
    assert.ok(body.includes("crypto_" + id + "::assert_public_key(public_key)"));
  }
});

test("Rust and C digest bindings reject an unknown or missing hash selector", () => {
  for (const mutate of [
    entries => entries.pop(),
    entries => { entries.at(-1).name = "HASH_ALGORITHM_SHA3_768"; },
  ]) {
    const changed = structuredClone(document);
    const registry = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "HashAlgorithm");
    mutate(registry.value);
    assert.throws(() => requestViews(changed, "sha3"), TypeError);
    assert.throws(() => nativeBufferBindings(changed, "ffi"), TypeError);
  }
});

test("JWK transformations reject changed wire types and omit unregistered native encoders", () => {
  for (const [pkg, name] of [["jwk", "CryptoPublicKeyToJwkRequest"], ["jwk-multikey", "CryptoMultikeyToJwkRequest"]]) {
    const changed = structuredClone(document);
    const request = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === name);
    request.field.find(field => field.type === "TYPE_BYTES").type = "TYPE_STRING";
    assert.throws(() => jwkTransforms(changed, metadata, pkg), /incompatible JWK transform/u);
  }
  const changed = structuredClone(metadata);
  const registry = changed.file.find(file => file.name.endsWith("/jwk.proto"));
  const entries = registry.options["[reallyme.crypto.sdk.v1.jwk_profile]"];
  const removed = entries.pop();
  assert.ok(jwkTransforms(document, metadata, "jwk").includes(removed.key));
  assert.ok(!jwkTransforms(document, changed, "jwk").includes(removed.key));
});

test("HPKE suite projection rejects substituted registry components and presence drift", () => {
  for (const mutation of [{typeName: ".reallyme.crypto.v1.HpkeKdfId"}, {proto3Optional: true}, {number: 4}]) {
    const changed = structuredClone(document);
    const suite = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === "HpkeSuiteIdentifier");
    Object.assign(suite.field.find(field => field.name === "kem"), mutation);
    assert.throws(() => requestViews(changed, "hpke"), { name: "ContractConstantsGenerationError" });
  }
});

test("JWK admission rejects ambiguous names, family swaps and incompatible key selectors", () => {
  for (const [type, name, mutation] of [
    ["PublicJwkJsonFields", "usage", {jsonName: "kid"}],
    ["PublicJwk", "ec", {typeName: ".reallyme.crypto.v1.PublicOkpJwk"}],
    ["PublicOkpJwk", "key_algorithm", {typeName: ".reallyme.crypto.v1.HashAlgorithm"}],
    ["PublicAkpJwk", "public_key_base64url", {label: "LABEL_REPEATED"}],
    ["PublicJwks", "keys", {number: 2}],
  ]) {
    const changed = structuredClone(document);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === type);
    Object.assign(message.field.find(field => field.name === name), mutation);
    assert.throws(() => jwkViews(changed, header, metadata), TypeError);
  }
});

test("managed KDF limits reject absent, unreachable and overflowing outputs", () => {
  for (const mutation of [
    {hkdfMinInputKeyMaterialLength: 0},
    {hkdfMaxInputLength: undefined},
    {hkdfMaxOutputLength: 255 * 32 + 1},
    {jwaConcatKdfMaxOutputLength: 2 ** 28},
  ]) {
    const changed = structuredClone(metadata);
    const registry = changed.file.find(file => file.name.endsWith("/selectors.proto"));
    Object.assign(registry.options["[reallyme.crypto.sdk.v1.kdf_limits]"], mutation);
    for (const lane of ["typescript", "kotlin", "swift"]) {
      assert.throws(() => primitiveWidths(changed, lane), /KDF/u);
    }
  }
});

test("JNI plaintext cap leaves room for the generated authentication tag", () => {
  const changed = structuredClone(metadata);
  const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
  const limit = modules.flatMap(module => module.constants ?? []).find(field => field.nativeName === "MAX_JNI_BYTE_INPUT_LENGTH");
  limit.unsignedValue = String(0x7fff_ffff);
  assert.throws(() => primitiveWidths(changed, "kotlin"), /JNI ciphertext overflow/u);
});

test("secret owners reject changed field types and swapped byte slots", () => {
  for (const [pkg, name, field, replacement] of [
    ["pbkdf2", "CryptoPbkdf2StandardsDeriveRequest", "password", "salt"],
    ["hmac", "CryptoMacAuthenticateRequest", "key", "message"],
    ["hmac", "CryptoMacVerifyRequest", "key", "tag"],
    ["kmac", "CryptoKmac256DeriveRequest", "key", "context"],
  ]) {
    const changed = structuredClone(document);
    const fields = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === name).field;
    const a = fields.find(item => item.name === field);
    const b = fields.find(item => item.name === replacement);
    [a.number, b.number] = [b.number, a.number];
    assert.throws(() => requestViews(changed, pkg), TypeError);
    [a.number, b.number] = [b.number, a.number];
    a.type = "TYPE_STRING";
    assert.throws(() => requestViews(changed, pkg), TypeError);
  }
});

test("SDK operations reject changed result ownership, status types and reordered input buffers", () => {
  for (const [message, first, second] of [
    ["CryptoKeyPair", "public_key", "secret_key"],
    ["CryptoHpkeSealedMessage", "encapsulated_key", "ciphertext"],
    ["CryptoVerificationResult", "status", "error"],
    ["CryptoAeadOpenRequest", "key", "nonce"],
    ["CryptoHkdfDeriveRequest", "salt", "info"],
  ]) {
    const changed = structuredClone(document);
    const fields = changed.file.flatMap(file => file.messageType ?? []).find(m => m.name === message).field;
    const left = fields.find(f => f.name === first);
    const right = fields.find(f => f.name === second);
    [left.number, right.number] = [right.number, left.number];
    for (const lane of ["swift", "kotlin", "typescript"]) {
      assert.throws(() => sdkViews(changed, lane), TypeError, lane + " " + message);
    }
  }
});

test("Android v1 key handles preserve installed aliases and reject ambiguous hardware codes", () => {
  const source = androidKeystore(document, metadata);
  assert.match(source, /SIGNING\(1\),\s+KEY_AGREEMENT\(2\),/);
  assert.match(source, /TRUSTED_ENVIRONMENT\(1\),\s+STRONGBOX\(2\),/);
  for (const change of [
    profile => { profile.levels[1].level = "PLATFORM_KEY_SECURITY_LEVEL_SOFTWARE"; },
    profile => { profile.levels[1].code = profile.levels[0].code; },
    profile => { profile.purposes[0].code = 256; },
    profile => profile.purposes.pop(),
    profile => { profile.maxAttestationChallengeLength = profile.minAttestationChallengeLength - 1; },
  ]) {
    const copy = structuredClone(metadata);
    const file = copy.file.find(item => item.name === "reallyme/crypto/sdk/v1/android.proto");
    change(file.options["[reallyme.crypto.sdk.v1.android_keystore]"]);
    assert.throws(() => androidKeystore(document, copy), TypeError);
  }
});
