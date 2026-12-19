// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { bip340Operations, bip340Provider } from "./generate_bip340_bindings.mjs";
import { bufferProjections } from "./generate_buffer_bindings.mjs";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { compactOperations, curveKeypairs, primeDerBindings, seedKeypairs, nistAgreement, secpAgreement, signatureTranscode, stackBindings } from "./generate_curve_keypairs.mjs";
import { curveWidths } from "./generate_curve_widths.mjs";
import { protectedDigest } from "./generate_hash_operations.mjs";
import { hkdfMaterial } from "./generate_hkdf_views.mjs";
import { hpkeBackends } from "./generate_hpke_backends.mjs";
import { hpkeProofs } from "./generate_hpke_proofs.mjs";
import { ed25519Identity, formatSignatures, identityEncodings } from "./generate_identity_encodings.mjs";
import { ecdsaDomains } from "./generate_domain_views.mjs";
import { identityProviders, primeSignatureBindings } from "./generate_prime_agreement.mjs";
import { latticeSuites, slhWidths } from "./generate_lattice_widths.mjs";
import { androidPlatformHandles, swiftPlatformHandles } from "./generate_platform_handles.mjs";
import { signingOwner } from "./generate_signing_owners.mjs";
import { typescriptFacade } from "./generate_typescript_facade.mjs";
import { kotlinFacade } from "./generate_kotlin_facade.mjs";
import { swiftAsymmetricProviders } from "./generate_swift_facade.mjs";
import { nativeSignatures, transportBindings } from "./generate_transport_bindings.mjs";
import { x448Bindings } from "./generate_x448_bindings.mjs";
import { kdfOperations, kmacProvider } from "./generate_kdf_operations.mjs";
import { sdkErrorViews } from "./generate_sdk_errors.mjs";
import { sha2Providers } from "./generate_typescript_facade.mjs";
import { rustStatus, swiftStatus } from "./generate_sdk_widths.mjs";
import { bundledWasmBindings } from "./generate_wasm_declarations.mjs";
import { managedCleanup } from "./generate_native_adapters.mjs";
import { providerCatalog } from "./generate_sdk_views.mjs";
import { jwkExports, jwkProfiles, sdkDescriptor } from "./generate_jwk_profiles.mjs";

const descriptor = sdkDescriptor();

test("identity conversions require their exact wire operations", () => {
  for (const name of ["ASSERT", "ENCODE", "DECODE", "BIP340_ENCODE", "BIP340_DECODE"]) {
    const changed = structuredClone(descriptor);
    const type = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === "PublicKeyFormatOperation");
    const member = type.value.find(entry => entry.name === "PUBLIC_KEY_FORMAT_OPERATION_" + name);
    member.name += "_UNREVIEWED";
    assert.throws(() => identityEncodings(changed, descriptor, "secp256k1"), /public key|BIP-340/u);
  }
});

test("wire identities reject drift in each provider width", () => {
  for (const [provider, width] of [
    ["ed25519", "PUBLIC_KEY_LENGTH"], ["x25519", "X25519_PUBLIC_KEY_LEN"],
    ["secp256k1", "SECP256K1_PUBLIC_KEY_COMPRESSED_LEN"], ["secp256k1", "BIP340_SCHNORR_PUBLIC_KEY_LEN"],
  ]) {
    const changed = structuredClone(descriptor);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const module = modules.find(item => item.nativeModule === provider);
    module.constants.find(item => item.nativeName === width).unsignedValue = "31";
    assert.throws(() => identityEncodings(descriptor, changed, provider), /inconsistent public key width/u);
  }
});

test("BIP-340 preserves native argument order and rejects changes to fixed widths", () => {
  const views = bufferProjections(descriptor);
  const native = bip340Operations(views);
  assert.deepEqual(views.bipInputs, ["message32", "secret_key", "aux_rand32"]);
  assert.deepEqual(native.sign.inputs, ["secret_key", "message32", "aux_rand32"]);
  assert.deepEqual(native.verify.inputs, ["signature", "message32", "public_key_xonly"]);
  for (const width of ["SECP256K1_SECRET_KEY_LEN", "BIP340_SCHNORR_MESSAGE_LEN",
    "BIP340_SCHNORR_AUX_RAND_LEN", "BIP340_SCHNORR_SIGNATURE_LEN", "BIP340_SCHNORR_PUBLIC_KEY_LEN"]) {
    const changed = structuredClone(descriptor);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const module = modules.find(item => item.nativeModule === "secp256k1");
    module.constants.find(item => item.nativeName === width).unsignedValue = "31";
    const metadata = parseContractConstantsDescriptor(changed);
    assert.throws(() => bip340Provider(views, metadata.modules), /invalid BIP-340 width/u);
  }
});

test("SEC1 keypair imports require consistent scalar and compressed widths", () => {
  for (const curve of ["p256", "p384", "p521", "secp256k1"]) {
    const changed = structuredClone(descriptor);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const module = modules.find(item => item.nativeModule === curve);
    const scalar = module.constants.find(item => item.nativeName === curve.toUpperCase() + "_SECRET_KEY_LEN");
    scalar.unsignedValue = String(Number(scalar.unsignedValue) + 1);
    assert.throws(() => curveKeypairs(descriptor, changed, curve), /inconsistent SEC1 keypair sizes/u);
  }
});

test("SEC1 keypair providers preserve stack clearing for generation and import", () => {
  for (const curve of ["p256", "p384", "p521"]) {
    const binding = curveKeypairs(descriptor, descriptor, curve);
    const stack = curve === "p256" ? "with_sensitive_stack" : "with_sensitive_large_stack";
    assert.equal(binding.split("crypto_core::" + stack + "(||").length, 3);
    assert.equal(binding.split("secret.to_bytes()").length, 2);
    assert.ok(!binding.includes(".to_vec()"));
  }
});

test("ECDH output widths and standalone peer encodings cannot be substituted", () => {
  for (const curve of ["p256", "p384", "p521", "secp256k1"]) {
    const changed = structuredClone(descriptor);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const module = modules.find(item => item.nativeModule === curve);
    module.constants.find(item => item.nativeName === curve.toUpperCase() + "_SHARED_SECRET_LEN").unsignedValue = "31";
    const render = curve === "secp256k1" ? secpAgreement : nistAgreement;
    assert.throws(() => render(descriptor, changed, curve), /ECDH .*width/u);
  }
  assert.throws(() => nistAgreement(descriptor, descriptor, "secp256k1"), /unregistered NIST/u);
  const changed = structuredClone(descriptor);
  const request = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === "CryptoSecp256k1AgreementRequest");
  request.field.find(field => field.name === "peer_public_key_sec1").name = "peer_public_key";
  assert.throws(() => secpAgreement(changed, descriptor), /changed dispatch message/u);
});

test("JOSE bindings require both encoding selectors and matching scalar widths", () => {
  for (const [provider, name] of [["p256", "CryptoEcdsaSignatureTranscodeRequest"],
    ["secp256k1", "CryptoSecp256k1SignatureTranscodeRequest"]]) {
    for (const selector of ["source_encoding", "target_encoding"]) {
      const changed = structuredClone(descriptor);
      const request = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === name);
      request.field.find(field => field.name === selector).typeName = ".reallyme.crypto.v1.KeyAlgorithm";
      assert.throws(() => signatureTranscode(changed, descriptor, provider), /changed dispatch message/u);
    }
    const changed = structuredClone(descriptor);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const module = modules.find(item => item.nativeModule === provider);
    module.constants.find(item => item.nativeName.endsWith("_ECDSA_JOSE_SIGNATURE_LEN")).unsignedValue = "63";
    assert.throws(() => signatureTranscode(descriptor, changed, provider), /inconsistent JOSE width/u);
  }
});

test("native identity providers require matching signature and agreement selectors", () => {
  for (const [name, selector] of [
    ["SignatureAlgorithm", "SIGNATURE_ALGORITHM_ED25519"],
    ["SignatureAlgorithm", "SIGNATURE_ALGORITHM_ECDSA_SECP256K1_SHA256"],
    ["KeyAgreementAlgorithm", "KEY_AGREEMENT_ALGORITHM_X25519"],
  ]) {
    const changed = structuredClone(descriptor);
    const type = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === name);
    type.value.find(value => value.name === selector).name += "_UNREVIEWED";
    assert.throws(() => identityProviders(changed), /missing identity algorithm/u);
  }
});

test("Swift seed providers require their selector and exact byte argument order", () => {
  const changed = structuredClone(descriptor);
  const type = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === "SignatureAlgorithm");
  type.value = type.value.filter(value => value.name !== "SIGNATURE_ALGORITHM_ED25519");
  assert.throws(() => latticeSuites(changed, "swift"), /missing Ed25519 signature selector/u);
  for (const name of ["CryptoSignatureSignRequest", "CryptoKemDecapsulateRequest"]) {
    const swapped = structuredClone(descriptor);
    const fields = swapped.file.flatMap(file => file.messageType ?? []).find(item => item.name === name).field;
    [fields[1].number, fields[2].number] = [fields[2].number, fields[1].number];
    assert.throws(() => latticeSuites(swapped, "swift"), /invalid native request/u);
  }
});

test("Swift SLH-DSA validates signature order before generating native calls", () => {
  const swapped = structuredClone(descriptor);
  const fields = swapped.file.flatMap(file => file.messageType ?? [])
    .find(item => item.name === "CryptoSignatureVerifyRequest").field;
  [fields[1].number, fields[2].number] = [fields[2].number, fields[1].number];
  assert.throws(() => slhWidths(swapped, descriptor, "swift"), /invalid native request signature_verify/u);
});

test("explicit ECDSA providers reject unreviewed representations and curves", () => {
  const changed = structuredClone(descriptor);
  const encoding = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === "EcdsaEncoding");
  encoding.value.push({ name: "ECDSA_ENCODING_NEW", number: 120 });
  assert.throws(() => ecdsaDomains(changed, []), /unreviewed ECDSA encoding/u);
  assert.throws(() => ecdsaDomains(descriptor, [{ suffix: "NIST_P999", variant: "P999" }]),
    /unreviewed ECDSA provider/u);
});

test("all public JWK readers share the schema extension namespace", async () => {
  const { jwkViews, jwkSdkViews } = await import("./generate_jwk_views.mjs");
  const changed = structuredClone(descriptor);
  const registry = changed.file.find(file => file.name === "reallyme/crypto/sdk/v1/jwk.proto");
  const option = "[reallyme.crypto.sdk.v1.jwk_extension_prefix]";
  assert.equal(registry.options[option], "x-");
  for (const invalid of [undefined, "", "d", "X-", "x-\n", "a".repeat(64) + "-"]) {
    registry.options[option] = invalid;
    assert.throws(() => jwkViews(descriptor, "", changed), /invalid JWK extension prefix/u);
    assert.throws(() => jwkSdkViews(descriptor, "", changed), /invalid JWK extension prefix/u);
  }
  registry.options[option] = "custom-";
  const rust = jwkViews(descriptor, "", changed);
  const sdk = jwkSdkViews(descriptor, "", changed);
  assert.match(rust.get("jwk.rs"), /JWK_EXTENSION_PREFIX: &str = "custom-"/u);
  assert.match(sdk.get("packages/ts/src/jwk-contract.ts"), /extensionPrefix: "custom-"/u);
  assert.match(sdk.get("packages/swift/Sources/ReallyMeCrypto/JwkDocument.swift"), /extensionPrefix = "custom-"/u);
  assert.match(sdk.get("packages/kotlin/src/main/kotlin/me/really/crypto/JwkDocument.kt"), /EXTENSION_PREFIX = "custom-"/u);
});

test("JWKS admission and serialization must use the same repeated field", async () => {
  const { jwkViews } = await import("./generate_jwk_views.mjs");
  for (const patch of [{ name: "other" }, { number: 2 }, { jsonName: "items" }]) {
    const changed = structuredClone(descriptor);
    const set = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === "PublicJwksJsonFields");
    Object.assign(set.field[0], patch);
    assert.throws(() => jwkViews(changed, "", descriptor), /invalid JWKS staging field/u);
  }
});

test("protected digests reject width drift and keep the circuit encoding output-only", () => {
  const {modules} = parseContractConstantsDescriptor(descriptor);
  const output = protectedDigest(descriptor, modules, "poseidon2").join("\n");
  assert.doesNotMatch(output, /pub fn (?:new|try_from_slice|into_bytes)|pub bytes:/u);
  for (const [target, family, width] of [
    ["p256", "sha2_256", "SHA2_256_DIGEST_LENGTH"],
    ["p256", "p256", "P256_SHA256_DIGEST_LEN"],
    ["poseidon2", "poseidon2", "DIGEST_BYTES"],
    ["key_identifier", "key_identifier", "SUBJECT_KEY_IDENTIFIER_LEN"],
  ]) {
    const changed = structuredClone(modules);
    changed.find(item => item.name === family).constants.find(item => item.name === width).value = 31;
    assert.throws(() => protectedDigest(descriptor, changed, target), /digest|encoding width/u);
  }
  const changed = structuredClone(descriptor);
  const result = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === "CryptoPoseidon2HashResult");
  result.field[0].type = "TYPE_STRING";
  assert.throws(() => protectedDigest(changed, modules, "poseidon2"), /incompatible native message/u);
});

test("HPKE facade and primitive reject reordered record bytes and changed plaintext ownership", () => {
  for (const suffix of ["SenderSealRequest", "ReceiverOpenRequest", "ReceiverOpenResult"]) {
    const changed = structuredClone(descriptor);
    const fields = changed.file.flatMap(file => file.messageType ?? [])
      .find(type => type.name === "CryptoHpke" + suffix).field;
    if (fields.length === 2) [fields[0].number, fields[1].number] = [2, 1];
    else fields[0].type = "TYPE_STRING";
    for (const target of ["crypto", "hpke"]) {
      assert.throws(() => hpkeProofs(changed, target), /changed dispatch message/u);
    }
  }
});

test("HPKE protobuf adapters reject changed deterministic inputs and private descriptor fields", () => {
  for (const [message, member] of [
    ["BaseSealConformanceRequest", "aad"],
    ["SenderExportConformanceRequest", "output_length"],
    ["PskSenderSetupConformanceRequest", "psk_id"],
    ["PublicKeyDescriptor", "public_key"],
  ]) {
    const changed = structuredClone(descriptor);
    const record = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === "CryptoHpke" + message);
    record.field.find(item => item.name === member).name = "private_key";
    assert.throws(() => hpkeProofs(changed, "hpke"), /changed dispatch message/u);
  }
});

test("HPKE capability and dispatch must agree on every reviewed backend", () => {
  const outputs = hpkeBackends(descriptor);
  const dispatch = outputs.get("dispatch.rs");
  const support = outputs.get("availability.rs");
  const gates = text => [...new Set([...text.matchAll(/feature = "([^"]+)"/gu)].map(match => match[1]))].sort();
  assert.deepEqual(gates(support), gates(dispatch));
  assert.equal(gates(dispatch).length, 20);
  const [sealing, exporting] = dispatch.split("macro_rules! dispatch_export_aead");
  assert.doesNotMatch(sealing, /ExportOnlyAead/u);
  assert.match(exporting, /ExportOnlyAead/u);
  const changed = structuredClone(descriptor);
  const registry = changed.file.find(file => file.name.endsWith("/hpke_constants.proto"))
    .options["[reallyme.crypto.contract.v1.hpke_registry]"];
  const [first, second] = registry.nativeEnums[0].values;
  [first.nativeVariant, second.nativeVariant] = [second.nativeVariant, first.nativeVariant];
  assert.throws(() => hpkeBackends(changed), /HPKE backend binding changed/u);
});

test("seed keypairs require a registered provider and both guarded output fields", () => {
  const changed = structuredClone(descriptor);
  const pair = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === "CryptoKeyPair");
  pair.field.find(field => field.name === "secret_key").name = "private_key";
  for (const provider of ["ed25519", "x25519"]) {
    assert.throws(() => seedKeypairs(changed, descriptor, provider), TypeError);
  }
  assert.throws(() => seedKeypairs(descriptor, descriptor, "ed448"), /unregistered/u);
});

test("compact operations require the reviewed signature and agreement payloads", () => {
  for (const [name, field, provider] of [
    ["CryptoSignatureSignRequest", "secret_key", "ed25519"],
    ["CryptoSignatureSignResult", "signature", "secp256k1"],
    ["CryptoKeyAgreementDeriveSharedSecretResult", "shared_secret", "x25519"],
  ]) {
    const changed = structuredClone(descriptor);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === name);
    message.field.find(item => item.name === field).type = "TYPE_STRING";
    assert.throws(() => compactOperations(changed, descriptor, provider), /invalid native/u);
  }
});

test("X448 material rejects independent drift of each RFC 7748 width", () => {
  for (const width of ["X448_PRIVATE_KEY_LEN", "X448_PUBLIC_KEY_LEN", "X448_SHARED_SECRET_LEN"]) {
    const changed = structuredClone(descriptor);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const module = modules.find(item => item.nativeModule === "x448");
    module.constants.find(item => item.nativeName === width).unsignedValue = "55";
    assert.throws(() => x448Bindings(descriptor, changed), /inconsistent RFC 7748 width/u);
  }
});

test("signing owners require the exact import, generation and borrowed signing contracts", () => {
  for (const [family, input] of [["Ecdsa", "scalar"], ["Ed448", "seed"]]) {
    const altered = structuredClone(descriptor);
    const record = altered.file.flatMap(file => file.messageType ?? [])
      .find(type => type.name === "Crypto" + family + "KeyImportRequest");
    record.field.find(field => field.name === input).type = "TYPE_STRING";
    assert.throws(() => nativeSignatures(altered, descriptor), /incompatible native message/u);
    const metadata = structuredClone(descriptor);
    const service = metadata.file.flatMap(file => file.service ?? [])
      .find(type => type.name === family + "Service");
    service.method.find(method => method.name === "Sign").inputType = ".reallyme.crypto.v1.CryptoNativeKeyGenerateRequest";
    assert.throws(() => nativeSignatures(descriptor, metadata), /unexpected signing owner/u);
  }
});

test("opaque signing requires unary borrowed operations and the exact prehash contract", () => {
  for (const family of ["Ecdsa", "Ed448"]) {
    for (const operation of ["PublicKey", "Sign"]) {
      for (const field of ["clientStreaming", "serverStreaming", "outputType"]) {
        const changed = structuredClone(descriptor);
        const service = changed.file.flatMap(file => file.service ?? []).find(item => item.name === family + "Service");
        service.method.find(item => item.name === operation)[field] =
          field === "outputType" ? ".reallyme.crypto.v1.CryptoNativeVerificationResult" : true;
        assert.throws(() => signingOwner(descriptor, service, family + "Key", new Map()), /unexpected signing owner/u);
        assert.throws(() => nativeSignatures(descriptor, changed), /invalid native provider boundary/u);
      }
    }
  }
  const changed = structuredClone(descriptor);
  const prehash = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoEcdsaPrehashInput");
  prehash.field[1].name = "message";
  assert.throws(() => nativeSignatures(changed, descriptor), /changed dispatch message/u);
});

test("platform handles reject drift in secret output policy and authentication prompts", () => {
  const options = descriptor.file.find(file => file.name.endsWith("/selectors.proto")).options;
  const changed = structuredClone(options);
  const source = swiftPlatformHandles(descriptor, options);
  assert.equal(source.match(/accessPolicy: accessPolicy/gu)?.length, 3);
  assert.equal(source.match(/authenticationContext: authenticationContext/gu)?.length, 3);
  const policies = changed["[reallyme.crypto.sdk.v1.platform_key_contract]"];
  policies.find(item => item.operation.endsWith("_DERIVE_SHARED_SECRET")).producesSecretMaterial = false;
  assert.throws(() => swiftPlatformHandles(descriptor, changed), /incompatible platform handle policy/u);
  assert.throws(() => androidPlatformHandles(descriptor, changed), /incompatible platform handle policy/u);
  const android = androidPlatformHandles(descriptor, options);
  assert.match(android, /createPlatformKeyPair\(ReallyMeAndroidPlatformKeyPurpose.KEY_AGREEMENT,/u);
  assert.match(android, /createPlatformKeyPair\(ReallyMeAndroidPlatformKeyPurpose.SIGNING,/u);
  const drift = structuredClone(descriptor);
  const sign = drift.file.flatMap(file => file.messageType ?? []).find(item => item.name === "CryptoPlatformSignatureSignRequest");
  sign.field.find(field => field.name === "authentication_prompt").type = "TYPE_BYTES";
  assert.throws(() => swiftPlatformHandles(drift, options), /incompatible native message/u);
});

test("hardware probes require a read-only empty query and repeated capability snapshots", () => {
  const options = descriptor.file.find(file => file.name.endsWith("/selectors.proto")).options;
  for (const name of ["CryptoPlatformKeyCapabilitiesResult", "PlatformKeyProviderCapability"]) {
    const drift = structuredClone(descriptor);
    const records = drift.file.flatMap(file => file.messageType ?? []);
    const fields = records.find(record => record.name === name).field;
    fields.at(-1).label = "LABEL_OPTIONAL";
    for (const generate of [swiftPlatformHandles, androidPlatformHandles]) {
      assert.throws(() => generate(drift, options), /incompatible native message/u);
    }
  }
  const drift = structuredClone(descriptor);
  const records = drift.file.flatMap(file => file.messageType ?? []);
  records.find(record => record.name === "CryptoPlatformKeyCapabilitiesRequest").field =
    records.find(record => record.name === "CryptoPlatformKeyDeleteRequest").field;
  assert.throws(() => swiftPlatformHandles(drift, options), /incompatible native message/u);
});

test("HKDF v1 purpose labels and domain bytes are stable", () => {
  const purposes = descriptor.file.flatMap(file => file.enumType ?? []).find(type => type.name === "HkdfDomainKeyPurpose");
  assert.deepEqual(purposes.value.map(({name, number}) => [name, number]), [
    ["HKDF_DOMAIN_KEY_PURPOSE_UNSPECIFIED", 0],
    ["HKDF_DOMAIN_KEY_PURPOSE_AEAD_CONTENT_KEY", 100],
    ["HKDF_DOMAIN_KEY_PURPOSE_AEAD_WRAP_KEY", 200],
    ["HKDF_DOMAIN_KEY_PURPOSE_AUTH_PROOF_KEY", 300],
    ["HKDF_DOMAIN_KEY_PURPOSE_MANIFEST_COMMITMENT_KEY", 400],
  ]);
  const changed = structuredClone(descriptor);
  const tag = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoHkdfDomainTag");
  tag.field[0].type = "TYPE_STRING";
  assert.throws(() => hkdfMaterial(changed), /incompatible native message CryptoHkdfDomainTag/u);
});

test("native secp256k1 buffers must match the fixed C ABI", () => {
  for (const width of ["SECRET_KEY_LEN", "ECDSA_JOSE_SIGNATURE_LEN", "PUBLIC_KEY_COMPRESSED_LEN", "UNCOMPRESSED_PUBLIC_KEY_LEN"]) {
    const changed = structuredClone(descriptor);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const constants = modules.find(item => item.nativeModule === "secp256k1").constants;
    constants.find(item => item.nativeName === "SECP256K1_" + width).unsignedValue = "31";
    assert.throws(() => curveWidths(changed, "swift"), /libsecp256k1 buffer widths/u);
  }
});

test("P-256 handle bindings require presence for an empty decoded tag", () => {
  const changed = structuredClone(descriptor);
  const decoded = changed.file.flatMap(file => file.messageType ?? []).find(type =>
    type.name === "CryptoP256SecureEnclaveHandleDecodeResult");
  delete decoded.field[0].proto3Optional;
  delete decoded.field[0].oneofIndex;
  for (const target of ["crypto", "p256"]) {
    assert.throws(() => formatSignatures(changed, target), /HandleDecodeResult/u);
  }
});

test("DER providers fail generation on inconsistent output limits or prehash widths", () => {
  for (const curve of ["p256", "p384", "p521"]) {
    const changed = structuredClone(descriptor);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const module = modules.find(item => item.nativeModule === curve);
    module.constants.find(item => item.nativeName === curve.toUpperCase() + "_SIGNATURE_DER_MAX_LEN").unsignedValue = "1";
    assert.throws(() => primeDerBindings(descriptor, changed, curve), /inconsistent DER signature limit/u);
  }
  const changed = structuredClone(descriptor);
  const fields = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoEcdsaDigestVerifyRequest").field;
  fields[2].name = "message";
  assert.throws(() => primeDerBindings(changed, descriptor, "p384"), /changed dispatch message/u);
});

test("Swift RSA and HPKE bind the complete provider set and C buffer order", () => {
  const {providers} = transportBindings(descriptor);
  const source = swiftAsymmetricProviders(descriptor, providers);
  assert.match(source, /suite\.messageHashSuite,\s+suite\.mgf1HashSuite,\s+suite\.saltLength,/u);
  assert.match(source, /messageBuffer\.baseAddress,\s+messageBuffer\.count,\s+signatureBuffer\.baseAddress,/u);
  assert.throws(() => swiftAsymmetricProviders(descriptor, providers.slice(1)), /provider operations/u);
  const rsa = providers.find(item => item.name === "RsaVerifyPss");
  const inputs = rsa.fields.filter(([, kind]) => kind === "input");
  [inputs[1][0], inputs[2][0]] = [inputs[2][0], inputs[1][0]];
  assert.throws(() => swiftAsymmetricProviders(descriptor, providers), /RSA input order/u);
});

test("P-256 normalization rejects new encodings and changed output ownership in every SDK", () => {
  for (const lane of ["swift", "kotlin", "typescript"]) {
    const changed = structuredClone(descriptor);
    const encodings = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "EcdsaEncoding").value;
    encodings.push({name: "ECDSA_ENCODING_FUTURE", number: 120});
    assert.throws(() => primeSignatureBindings(changed, lane), /unreviewed P-256/u);
    encodings.pop();
    const result = changed.file.flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoNativeSignatureResult");
    result.field[0].type = "TYPE_STRING";
    assert.throws(() => primeSignatureBindings(changed, lane), TypeError);
  }
});

test("prime group imports reject scalar export fields, optional encodings and generation inputs", () => {
  for (const suffix of ["ScalarImportRequest", "Element", "ScalarGenerateRequest", "MultiplyRequest", "LinearCombinationRequest", "DomainRequest",
    "FieldValue", "ReduceToFieldRequest"]) {
    const changed = structuredClone(descriptor);
    const fields = changed.file.flatMap(file => file.messageType ?? [])
      .find(type => type.name === "CryptoPrimeGroup" + suffix).field;
    if (suffix === "Element") fields[1].proto3Optional = true;
    else fields.push({...fields[0], name: "private_bytes", type: "TYPE_BYTES", typeName: undefined, number: fields.length + 1});
    assert.throws(() => nativeSignatures(changed, descriptor), /changed dispatch message|unexpected dispatch field/u);
  }
});

test("Ed25519 identity validation requires its own operation independently of assertion", () => {
  const changed = structuredClone(descriptor);
  const format = changed.file.flatMap(file => file.enumType ?? []).find(type => type.name === "PublicKeyFormatOperation");
  format.value = format.value.filter(entry => entry.name !== "PUBLIC_KEY_FORMAT_OPERATION_VALIDATE_IDENTITY");
  assert.throws(() => ed25519Identity(changed, descriptor), /missing Ed25519 identity/u);
});

test("KMAC primitive and facade reject a context and customization swap", () => {
  const changed = structuredClone(descriptor);
  const fields = changed.file.flatMap(file => file.messageType ?? [])
    .find(type => type.name === "CryptoKmac256DeriveRequest").field;
  [fields[2].name, fields[3].name] = [fields[3].name, fields[2].name];
  for (const render of [kmacProvider, kdfOperations]) {
    assert.throws(() => render(changed), /CryptoKmac256DeriveRequest/u);
  }
});

test("Rust and Swift C statuses agree on width, sign and distinct success", () => {
  const changed = structuredClone(descriptor);
  const file = changed.file.find(item => item.name.endsWith("/adapter_constants.proto"));
  const registry = file.options["[reallyme.crypto.contract.v1.constant_registry]"];
  const codes = registry.modules.find(module => module.nativeModule === "ffi_status").constants;
  const key = codes.find(code => code.nativeName === "CRYPTO_INVALID_KEY");
  for (const value of ["-1", "0", "1"]) {
    key.signedValue = value;
    for (const render of [rustStatus, swiftStatus]) assert.throws(() => render(changed), TypeError);
  }
  key.signedValue = "-2147483649";
  for (const render of [rustStatus, swiftStatus]) assert.throws(() => render(changed), {code: "constants-overflow"});
  key.signedValue = "-2";
  key.nativeName = "CRYPTO_PROTO_ERROR";
  assert.throws(() => rustStatus(changed), /unreviewed native status/u);
});

test("TypeScript SHA-2 providers require matching MAC and HKDF selectors and widths", () => {
  const width = name => Number(name.split("_")[1].slice(3)) / 8;
  for (const family of ["MacAlgorithm", "KdfAlgorithm"]) {
    const changed = structuredClone(descriptor);
    const type = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === family);
    type.value = type.value.filter(item => !item.name.endsWith(family === "MacAlgorithm" ? "HMAC_SHA384" : "HKDF_SHA384"));
    assert.throws(() => sha2Providers(changed, width), /missing SHA-2 provider selector/u);
  }
  assert.throws(() => sha2Providers(descriptor, name => width(name) + 1), /inconsistent SHA-2 provider width/u);
});

test("native error adapters require one exact failure mapping per transport status", () => {
  for (const change of [
    list => list.pop(),
    list => list.push({...list[0]}),
    list => { list[0].nativeName = "CRYPTO_OK"; },
    list => { list[0].reason = "CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_SIGNATURE"; },
    list => { list[0].nativeName = "KOTLIN_NATIVE_UNKNOWN"; },
  ]) {
    const metadata = structuredClone(descriptor);
    const errors = metadata.file.find(file => file.name === "reallyme/crypto/sdk/v1/errors.proto");
    change(errors.options["[reallyme.crypto.sdk.v1.sdk_error]"][0].nativeStatus);
    for (const lane of ["kotlin", "swift"]) {
      assert.throws(() => sdkErrorViews(descriptor, metadata, lane), /native error mapping/u);
    }
  }
});

test("Swift provider diagnostics require exclusive ownership and exhaustive registration", () => {
  const key = "[reallyme.crypto.sdk.v1.registration]";
  for (const mutate of [
    item => { item.swift = false; },
    item => { item.swiftDiagnostics.pop(); },
    item => { item.swiftDiagnostics.push(item.swiftDiagnostics[0]); },
    (item, other) => { other.swiftDiagnostics = item.swiftDiagnostics; },
  ]) {
    const drift = structuredClone(descriptor);
    const providers = drift.file.flatMap(file => file.enumType ?? []).find(type => type.name === "SdkProvider").value;
    const owner = providers.find(entry => entry.name === "SDK_PROVIDER_RUST_C_ABI");
    mutate(owner.options[key], providers[1].options[key]);
    assert.throws(() => providerCatalog(drift, "swift"), /Swift diagnostic/u);
  }
});

test("WASM initialization requires one registered AEAD probe on the TypeScript host", () => {
  const key = "[reallyme.crypto.sdk.v1.registration]";
  for (const mutate of [
    item => { item.typescript = false; },
    item => { delete item.wasmOpenProbe; },
    item => { item.wasmOpenProbe = "AEAD_ALGORITHM_UNSPECIFIED"; },
    (item, other) => { other.wasmOpenProbe = item.wasmOpenProbe; },
  ]) {
    const drift = structuredClone(descriptor);
    const providers = drift.file.flatMap(file => file.enumType ?? []).find(type => type.name === "SdkProvider").value;
    const owner = providers.find(entry => entry.name === "SDK_PROVIDER_RUST_WASM");
    mutate(owner.options[key], providers[1].options[key]);
    assert.throws(() => bundledWasmBindings(descriptor, drift), /invalid WASM probe registration/u);
  }
});

test("native loaders require identical bundled and explicit source contracts", () => {
  const key = "[reallyme.crypto.sdk.v1.registration]";
  for (const mutate of [
    item => { item.kotlin = false; },
    item => { item.nativeSources.pop(); },
    item => { item.nativeSources[1] = item.nativeSources[0]; },
    (item, other) => { other.nativeSources = item.nativeSources; },
  ]) {
    const drift = structuredClone(descriptor);
    const providers = drift.file.flatMap(file => file.enumType ?? []).find(type => type.name === "SdkProvider").value;
    const owner = providers.find(entry => entry.name === "SDK_PROVIDER_RUST_C_ABI");
    mutate(owner.options[key], providers[1].options[key]);
    for (const lane of ["swift", "kotlin"]) {
      assert.throws(() => providerCatalog(drift, lane), /invalid native library sources/u);
    }
  }
});

test("process provider bindings reject missing or duplicate installation policies", () => {
  const key = "[reallyme.crypto.sdk.v1.install_once]";
  for (const change of [items => items.pop(), items => { items[0] = items[1]; }]) {
    const drift = structuredClone(descriptor);
    change(drift.file.find(file => file.name.endsWith("/providers.proto")).options[key]);
    for (const lane of ["swift", "typescript"]) {
      assert.throws(() => providerCatalog(drift, lane), /invalid process provider contract/u);
    }
  }
});

test("explicit DH parameters retain their wire order and optional presence", () => {
  for (const name of ["p", "g", "q", "j"]) {
    const drift = structuredClone(descriptor);
    const request = drift.file.flatMap(file => file.messageType ?? [])
      .find(type => type.name === "CryptoPrimeGroupDhParametersValidationRequest");
    const field = request.field.find(item => item.name === name);
    if (field.proto3Optional) {
      delete field.oneofIndex;
      delete field.proto3Optional;
    } else {
      field.name = name === "p" ? "g" : "p";
    }
    assert.throws(() => nativeSignatures(drift, descriptor), /incompatible native message/u);
  }
});

test("Apple ECDH local references cannot acquire signing or arbitrary existence probes", () => {
  const options = descriptor.file.find(file => file.name.endsWith("/selectors.proto")).options;
  const source = swiftPlatformHandles(descriptor, options);
  assert.equal(source.match(/public static func keyExists/gu)?.length, 1);
  assert.doesNotMatch(source, /init\(storageTag:/u);
  for (const operation of ["SIGN", "DELETE", "GET_PUBLIC_KEY"]) {
    const changed = structuredClone(options);
    const rows = changed["[reallyme.crypto.sdk.v1.platform_key_contract]"];
    rows.find(row => row.operation === "PLATFORM_KEY_OPERATION_" + operation).appleEcdhReference =
      "APPLE_ECDH_REFERENCE_BINDING_" + (operation === "DELETE" ? "LOOKUP_AND_EXISTENCE" : "DIRECT");
    assert.throws(() => swiftPlatformHandles(descriptor, changed), /Apple ECDH reference policy/u);
  }
});

test("managed cleanup rejects changed ownership, retention, export and erasure obligations", () => {
  const options = descriptor.file.find(file => file.name.endsWith("/selectors.proto")).options;
  const key = "[reallyme.crypto.sdk.v1.managed_cleanup]";
  for (const field of ["owner", "sensitivity", "retention", "export", "zeroization", "destruction"]) {
    const drift = structuredClone(options);
    delete drift[key][field];
    for (const lane of ["kotlin", "swift", "typescript"]) {
      assert.throws(() => managedCleanup(drift, lane), /invalid managed cleanup policy/u);
    }
  }
});

test("TypeScript and Kotlin reject cross-family selectors and unreviewed curve/digest pairs", () => {
  for (const id of ["X25519", "ECDSA_P256_SHA512"]) {
    const changed = structuredClone(descriptor);
    const type = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === "SignatureAlgorithm");
    type.value.push({ name: "SIGNATURE_ALGORITHM_" + id, number: 9999 });
    for (const render of [typescriptFacade, kotlinFacade]) {
      assert.throws(() => render(changed), { name: "TypeError", message: "unreviewed SDK provider " + id });
    }
  }
});

test("JWK encoder exports follow admitted profiles in both Rust packages", () => {
  const changed = structuredClone(descriptor);
  const registry = changed.file.find(file => file.name.endsWith("/jwk.proto"));
  const key = "[reallyme.crypto.sdk.v1.jwk_profile]";
  registry.options[key] = registry.options[key].filter(entry => entry.key !== "KEY_ALGORITHM_ML_DSA_44");
  const original = jwkProfiles(descriptor, descriptor);
  const reduced = jwkProfiles(descriptor, changed);
  for (const facade of [false, true]) {
    const before = jwkExports(original, facade);
    const after = jwkExports(reduced, facade);
    assert.match(before, /mldsa44_public_key_to_jwk, mldsa44_public_key_to_jwk_jcs/u);
    assert.doesNotMatch(after, /mldsa44_public_key_to_jwk/u);
    assert.match(after, /mldsa65_public_key_to_jwk, mldsa65_public_key_to_jwk_jcs/u);
  }
});

test("retired stack profiles preserve the measured boundaries and HPKE backend choices", () => {
  const core = stackBindings(descriptor);
  assert.match(core, /not\(target_arch = "wasm32"\)\)\]\nconst SENSITIVE_STACK_BYTES: usize = 65536;/u);
  assert.match(core, /cfg\(target_arch = "wasm32"\)\]\nconst SENSITIVE_STACK_BYTES: usize = 196608;/u);
  assert.match(core, /const SENSITIVE_LARGE_STACK_BYTES: usize = 196608;/u);
  assert.equal(core.match(/#\[inline\(never\)\]\npub fn with_sensitive_(?:large_)?stack<R>/gu)?.length, 2);
  const hpke = hpkeBackends(descriptor).get("kem_stack.rs");
  const routes = new Map([...hpke.matchAll(/HpkeKemId::(\w+) => (?:crypto_core::)?(\w+)\(/gu)]
    .map(([, id, method]) => [id, method]));
  assert.equal(routes.size, 17);
  for (const [name, method] of routes) {
    const expected = /^DhKemC?p256/iu.test(name) ? "with_sensitive_stack"
      : /^(DhKemC?P(?:384|521)|MlKem(?:768P256|1024P384))/iu.test(name) ? "with_sensitive_large_stack" : "operation";
    assert.equal(method, expected, name);
  }
});

test("retired stack profiles reject missing, conflicting and smaller curve budgets", () => {
  for (const change of [
    small => { delete small.nativeBytes; },
    small => { small.wasmBytes = small.nativeBytes; },
    (small, large) => { large.nativeBytes = small.nativeBytes; },
    (small, large) => { large.curves.pop(); },
    (small, large) => { small.curves.push(large.curves[0]); },
    (small, large) => { [small.curves[0], large.curves[0]] = [large.curves[0], small.curves[0]]; },
  ]) {
    const changed = structuredClone(descriptor);
    const file = changed.file.find(item => item.name.endsWith("/native_operations.proto"));
    change(file.options["[reallyme.crypto.sdk.v1.standard_stack]"], file.options["[reallyme.crypto.sdk.v1.large_stack]"]);
    assert.throws(() => stackBindings(changed), /retired stack/u);
    assert.throws(() => nistAgreement(descriptor, changed, "p256"), /retired stack/u);
    assert.throws(() => hpkeBackends(changed), /retired stack/u);
  }
});
