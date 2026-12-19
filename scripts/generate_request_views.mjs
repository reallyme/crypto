// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { bip340Provider } from "./generate_bip340_bindings.mjs";
import { p256Containers } from "./generate_prime_agreement.mjs";
import { nativeSignatures, responseSignatures } from "./generate_transport_bindings.mjs";
import { hkdfMaterial } from "./generate_hkdf_views.mjs";
import { randomOperations, randomPolicy, randomProducts } from "./generate_random_views.mjs";
import { bufferProjections, hashProfiles } from "./generate_buffer_bindings.mjs";
import { latticeFacades, latticeProviders, slhProviders, xWingBindings } from "./generate_lattice_widths.mjs";
import { keyWrapFacade } from "./generate_key_wrap_views.mjs";
import { x448Bindings } from "./generate_x448_bindings.mjs";
import { curveMarkerTypes, ecdsaVerification, keyEncodingBindings, primeFacades, sec1Bindings, sec1Provider } from "./generate_curve_widths.mjs";
import { compactOperations, curveKeypairs, primeDerBindings, seedKeypairs, nistAgreement, secpAgreement, signatureTranscode, stackBindings } from "./generate_curve_keypairs.mjs";
import { ed25519Identity, formatSignatures, identityEncodings } from "./generate_identity_encodings.mjs";
import { jwkTransforms, multikeyRoutes } from "./generate_jwk_views.mjs";
import { jwkExports, jwkProfiles, sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { hpkeSupport, policyEnums, primitiveSelectors, rsaEnums, rsaSigningFacade, shakeBindings } from "./generate_policy_enums.mjs";
import { boundedInputs, dispatchAdapters, keyPairOperations, operationProofs, signerViews } from "./generate_dispatch_proofs.mjs";
import { hpkeBackends } from "./generate_hpke_backends.mjs";
import { hpkeProofs } from "./generate_hpke_proofs.mjs";
import { dispatchViews as providerViews } from "./generate_dispatch_views.mjs";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { byteReader } from "./generate_sdk_widths.mjs";
import { algorithmViews, hmacProviders, label, values } from "./generate_algorithm_views.mjs";
import { compareOperations, compareViews } from "./generate_compare_views.mjs";
import { concatViews } from "./generate_concat_views.mjs";
import { digestBindings, incrementalBindings, protectedDigest } from "./generate_hash_operations.mjs";
import { kdfOperations, pbkdf2Provider } from "./generate_kdf_operations.mjs";
import { argonViews } from "./generate_argon_views.mjs";
import { format, header as nativeHeader, origin, verifyMessage } from "./generate_rust_views.mjs";

// The primitive crates do not depend on the dispatch crate. Generate their
// borrowed APIs from the dispatch descriptors without introducing that cycle.
// A native key, nonce, salt or mutable context must never be weakened into an
// untyped owned buffer just to fit the representation used at the FFI boundary.
const generated = nativeHeader.join("\n") + "\n";
export const aeadChoices = [
  ["aes256-gcm", "Aes256Gcm", ""],
  ["aes256-gcm", "Aes128Gcm", "Aes128Gcm"],
  ["aes256-gcm", "Aes192Gcm", "Aes192Gcm"],
  ["aes256-gcm-siv", "Aes256GcmSiv", ""],
  ["chacha20-poly1305", "ChaCha20Poly1305", ""],
  ["chacha20-poly1305", "XChaCha20Poly1305", "XChaCha20Poly1305"],
];

// Both Rust surfaces must return the authenticated allocation with its
// clearing owner intact. Never generate a plaintext Vec escape hatch.
export function aeadOperations(prefix, symbol) {
  const suffix = prefix ? "_" + symbol.toLowerCase().replace(/^aes_/u, "aes") : "";
  return [
    ["encrypt" + suffix, prefix + "EncryptRequest", "CiphertextWithTag", "seal", "The caller manages nonce uniqueness."],
    ["decrypt" + suffix, prefix + "DecryptRequest", "zeroize::Zeroizing<Vec<u8>>", "open", "Plaintext is wiped on drop."],
  ];
}

function aeadFacades(document) {
  const schema = document.file.find(file => file.name === origin);
  verifyMessage(schema, "CryptoAeadSealRequest", ["key", "nonce", "aad", "plaintext"]);
  verifyMessage(schema, "CryptoAeadOpenRequest", ["key", "nonce", "aad", "ciphertext_with_tag"]);
  verifyMessage(schema, "CryptoAeadSealResult", ["ciphertext_with_tag"]);
  verifyMessage(schema, "CryptoAeadOpenResult", ["plaintext"]);
  const modules = new Map();
  const algorithms = values(document, "AeadAlgorithm");
  const providers = [];
  for (const symbol of algorithms.keys()) {
    const choice = aeadChoices.find(([, variant]) => variant.toUpperCase() === symbol.replaceAll("_", ""));
    if (!choice) throw new TypeError("unsupported AEAD algorithm");
    const [pkg, variant, prefix] = choice;
    providers.push({variant, module: pkg.replaceAll("-", "_").replace("aes256", "aes"),
      symbol: symbol.toLowerCase().replace(/^aes_/u, "aes")});
    const path = pkg.replaceAll("-", "_") + "_facade.rs";
    const lines = modules.get(path) ?? [...nativeHeader];
    for (const [name, request, result, route, note] of aeadOperations(prefix, symbol)) {
      const seal = route === "seal";
      lines.push("", "/// " + (seal ? "Encrypt" : "Decrypt") + " using " + label(symbol) + ". " + note,
        "pub fn " + name + "(request: &" + request + "<'_>) -> Result<" + result + ", CryptoError> {",
        (seal ? "let bytes = " : "") + "crate::operations::aead::" + route + "(AeadAlgorithm::" + variant + ",",
        "request.key.as_bytes(), request.nonce.as_bytes(), request.aad,",
        seal ? "request.plaintext,)?;" : "request.ciphertext.as_bytes(),)");
      if (seal) lines.push("CiphertextWithTag::from_vec(bytes).map_err(|_| CryptoError::BACKEND_INVALID_STATE)");
      lines.push("}");
    }
    modules.set(path, lines);
  }
  if (algorithms.size !== aeadChoices.length) throw new TypeError("missing AEAD algorithm");
  // A single suite registry drives both directions. Every enabled suite
  // must have a matching provider or an explicit unsupported implementation.
  const routes = [...nativeHeader];
  const views = bufferProjections(document);
  for (const [method, policy, doc] of [
    ["seal", "AeadSeal", "Encrypts plaintext and appends the authentication tag. Never reuse a nonce with the same key."],
    ["open", "AeadOpen", "Releases plaintext in a clearing owner only after the authentication tag verifies."],
  ]) {
    const {inputs, outputs} = views[method];
    const result = outputs[0] === "plaintext" ? "Zeroizing<Vec<u8>>" : "Vec<u8>";
    routes.push("/// " + doc, "pub fn " + method + "(algorithm: AeadAlgorithm,",
      ...inputs.map(field => field + ": &[u8],"), ") -> Result<" + result + ", CryptoError> {",
      "let _policy = bind_operation_policy(SecretMaterialOperation::" + policy + ");", "match algorithm {");
    for (const {module, variant, symbol} of providers) {
      routes.push("AeadAlgorithm::" + variant + " => " + module + "::" + method + "_" + symbol +
        "(" + inputs.join(", ") + "),");
    }
    routes.push("}", "}");
  }
  modules.set("aead_operations.rs", routes);
  return new Map([...modules].map(([path, lines]) => [path, format(lines)]));
}

function profiles() {
  const output = [];
  for (const [pkg, variant, prefix] of aeadChoices) {
    for (const [operation, native] of [["Seal", "Encrypt"], ["Open", "Decrypt"]]) {
      output.push([pkg + "/src/types", prefix + native + "Request", "CryptoAead" + operation + "Request", variant]);
    }
  }
  for (const operation of ["Seal", "Open", "PskSeal", "PskOpen", "SenderExport", "ReceiverExport",
    "PskSenderSetup", "PskReceiverSetup", "SenderSeal", "ReceiverOpen"]) {
    const path = { PskSenderSetup: "setup_sender", PskReceiverSetup: "setup_receiver",
      SenderSeal: "proto_protocol/content", ReceiverOpen: "proto_protocol/content" }[operation] ?? "types";
    const name = "Hpke" + operation + "Request";
    output.push(["hpke/src/" + path, name, "Crypto" + name]);
    if (["Seal", "SenderExport", "PskSenderSetup"].includes(operation)) {
      const suite = operation === "Seal" ? "BaseSeal" : operation;
      output.push(["hpke/src/" + path, "HpkeDerand" + operation + "Request", "CryptoHpke" + suite + "ConformanceRequest"]);
    }
  }
  return output.concat([
    ["argon2id/src/derive", "DeriveKeyRequest", "CryptoArgon2FixedDeriveRequest"],
    ["pbkdf2/src/derive_key", "Pbkdf2Request", "CryptoPbkdf2StandardsDeriveRequest"],
    ["hkdf/src/derive", "DeriveRequest", "CryptoHkdfDeriveInputs"],
    ["concat-kdf/src/types", "JwaConcatKdfRequest", "CryptoJwaConcatKdfSha256DeriveRequest"],
  ]);
}

function projectField(field, contract, variant) {
  const { name, type, typeName } = field;
  const hpke = contract.startsWith("CryptoHpke");
  const concat = contract === "CryptoJwaConcatKdfSha256DeriveRequest";
  const setup = contract.includes("Setup");
  if (field.label !== "LABEL_OPTIONAL") throw new TypeError("unsupported primitive cardinality");
  if (type === "TYPE_MESSAGE" || type === "TYPE_ENUM") {
    if (typeName === ".reallyme.crypto.v1.CryptoAlgorithmIdentifier" && name === "algorithm") {
      // AEAD and concat-KDF specialization is fixed by the entry point.
      if (variant || concat) return null;
      if (hpke) return ["suite", "HpkeSuite"];
    }
    const selector = {HpkeSuiteIdentifier: "HpkeSuite", CryptoArgon2idProfileIdentifier: "Argon2Profile",
      CryptoPbkdf2PrfIdentifier: "Pbkdf2Prf", CryptoHkdfSuiteIdentifier: "HkdfSuite"}[typeName.split(".").at(-1)];
    if (selector) return [name, selector];
  }
  if (type === "TYPE_UINT32" || type === "TYPE_UINT64") {
    if (name === "iterations") return [name, "Pbkdf2Iterations"];
    if (name === "output_length") {
      if (concat) return null; // The output width is a checked const generic.
      return [contract.includes("Pbkdf2") ? "output_len" : name, "usize"];
    }
  }
  if (type !== "TYPE_BYTES") throw new TypeError("unknown primitive field");
  if (variant) {
    if (name === "key") return [name, "&'a " + variant.replace(/^XChaCha/u, "ChaCha") + "Key"];
    if (name === "nonce") return [name, variant + "Nonce"];
    if (name === "ciphertext_with_tag") return ["ciphertext", "CiphertextWithTagRef<'a>"];
  }
  if (hpke && setup && name === "psk") return [name, "HpkePskRef<'a>"];
  if (hpke && setup && name === "psk_id") return [name, "HpkePskIdRef<'a>"];
  if (hpke || variant) return [name === "recipient_secret_key" ? "recipient_private_key" : name, "&'a [u8]"];
  const kind = {
    CryptoArgon2FixedDeriveRequest: {secret: "Argon2Secret", salt: "Argon2Salt"},
    CryptoPbkdf2StandardsDeriveRequest: {password: "Pbkdf2Password", salt: "Pbkdf2Salt"},
    CryptoJwaConcatKdfSha256DeriveRequest: {shared_secret: "JwaSharedSecret", algorithm_id: "JwaAlgorithmId", party_u_info: "JwaPartyInfo", party_v_info: "JwaPartyInfo"},
    CryptoHkdfDeriveInputs: {input_key_material: "HkdfInputKeyMaterial", salt: "HkdfSalt", info: "HkdfInfo"},
  }[contract]?.[name];
  if (!kind) throw new TypeError("unknown KDF input");
  const reference = "&'a " + kind;
  return [name === "input_key_material" ? "ikm" : name, field.proto3Optional ? "Option<" + reference + ">" : reference];
}

function outputRoot(pkg) {
  return "crates/" + pkg + "/src/gen/";
}

export function requestViews(document, pkg) {
  const definitions = new Map(document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.messageType ?? []).map(message => [message.name, message.field]));
  const outputs = new Map();
  for (const [module, name, contract, variant] of profiles()) {
    const fields = definitions.get(contract);
    if (!fields?.length) throw new TypeError("missing native request contract");
    const path = "crates/" + module + "_requests.rs";
    const lines = [outputs.get(path) ?? generated];
    lines.push("/// Native inputs for `" + contract + "`.");
    if (contract.includes("Conformance")) lines.push('#[cfg(feature = "test-vectors")]');
    lines.push("pub struct " + name + "<'a> {");
    // HPKE contexts stay local, mutable and exclusive. The transport schema
    // intentionally contains no serialized context or process-global handle.
    if (module.endsWith("proto_protocol/content")) {
      lines.push("    /// Exclusive context for this operation.");
      lines.push("    pub context: &'a mut Hpke" + (name.includes("Sender") ? "Sender" : "Receiver") + "Context,");
    }
    for (const field of fields) {
      const projected = projectField(field, contract, variant);
      if (!projected) continue;
      const [member, kind] = projected;
      lines.push("    /// Native projection of `" + field.name + "`.");
      lines.push("    pub " + member + ": " + kind + ",");
    }
    lines.push("}", "");
    outputs.set(path, lines.join("\n"));
  }
  // One immutable descriptor snapshot for every projection in this invocation.
  let sdk;
  const sdkMetadata = () => sdk ??= sdkDescriptor();
  rsaParameters(definitions, outputs);
  operationViews(definitions, outputs);
  const generatedFiles = new Map(Array.from(outputs, ([path, source]) => [outputRoot(path.split("/")[1]) + path.split("/src/")[1], source]));
  for (const target of ["crypto", "p256"]) {
    if (pkg && pkg !== target) continue;
    for (const [file, source] of formatSignatures(document, target)) {
      generatedFiles.set(outputRoot(target) + file, source);
    }
  }
  if (!pkg || pkg === "crypto") {
    const buffers = bufferProjections(document);
    generatedFiles.set(outputRoot("crypto") + "curve_markers.rs", curveMarkerTypes(document));
    generatedFiles.set(outputRoot("crypto") + "ecdsa_verification.rs", ecdsaVerification(document));
    generatedFiles.set(outputRoot("crypto") + "slh_facade.rs", slhProviders(document, true));
    generatedFiles.set(outputRoot("crypto") + "dispatch_requests.rs", dispatchAdapters(buffers));
    for (const [file, content] of nativeSignatures(document, sdkMetadata())) {
      generatedFiles.set(outputRoot("crypto") + file, content);
    }
    for (const [file, content] of operationProofs(buffers, document)) {
      generatedFiles.set(outputRoot("crypto") + file, content);
    }
  }
  if (!pkg || pkg === "crypto" || pkg === "x-wing") {
    const { facade, providers } = xWingBindings(document);
    if (!pkg || pkg === "crypto") generatedFiles.set(outputRoot("crypto") + "x_wing_facade.rs", facade);
    if (!pkg || pkg === "x-wing") {
      for (const [file, content] of providers) generatedFiles.set(outputRoot("x-wing") + file, content);
    }
  }
  if (!pkg || pkg === "slh-dsa") {
    for (const [file, source] of slhProviders(document)) generatedFiles.set(outputRoot("slh-dsa") + file, source);
  }
  if (!pkg || /^ml-(?:kem|dsa)-/u.test(pkg)) {
    for (const [file, content] of latticeProviders(document, pkg)) generatedFiles.set(file, content);
  }
  if (!pkg || pkg === "hpke") {
    for (const [file, content] of hpkeBackends(sdkMetadata())) generatedFiles.set(outputRoot("hpke") + file, content);
  }
  for (const target of ["hpke", "crypto"]) {
    if (pkg && pkg !== target) continue;
    for (const [file, content] of hpkeProofs(document, target)) generatedFiles.set(outputRoot(target) + file, content);
  }
  for (const target of ["pbkdf2", "hmac", "kmac"]) {
    if (!pkg || target === pkg) generatedFiles.set(outputRoot(target) + "inputs.rs", boundedInputs(document, target));
  }
  for (const target of ["crypto", "p256"]) {
    if (pkg && target !== pkg) continue;
    for (const [name, source] of p256Containers(document, target)) generatedFiles.set(outputRoot(target) + name, source);
  }
  for (const [target, render] of [["crypto", responseSignatures], ["pbkdf2", pbkdf2Provider], ["x448", doc => x448Bindings(doc, sdkMetadata())], ["hmac", doc => hmacProviders(doc, bufferProjections(doc), byteReader(parseContractConstantsDescriptor(sdkMetadata()).modules, "hmac"))], ["hpke", hpkeSupport], ["rsa", rsaEnums], ["crypto", rsaSigningFacade], ["crypto", doc => policyEnums(doc, sdkMetadata())], ["crypto", latticeFacades], ["crypto", aeadFacades], ["crypto", doc => primeFacades(doc, sdkMetadata())], ["crypto", keyWrapFacade], ["crypto", keyEncodingBindings], ["crypto", keyPairOperations], ["crypto", randomOperations], ["argon2id", argonViews], ["concat-kdf", concatViews], ["constant-time", compareViews], ["crypto", compareOperations], ["crypto", kdfOperations], ["hkdf", hkdfMaterial], ["crypto/core", algorithmViews], ["crypto/core", randomPolicy], ["csprng", randomProducts], ["crypto/dispatch", providerViews], ["crypto/signer", signerViews]]) {
    if (pkg && target !== pkg) continue;
    for (const [name, content] of render(document)) generatedFiles.set(outputRoot(target) + name, content);
  }
  if (!pkg || pkg === "crypto" || pkg === "sha3") {
    const shake = shakeBindings(document);
    if (!pkg || pkg === "sha3") {
      generatedFiles.set(outputRoot("sha3") + "shake.rs", shake.leaf);
      generatedFiles.set(outputRoot("sha3") + "shake256_proto.rs", shake.standalone);
    }
    if (!pkg || pkg === "crypto") {
      generatedFiles.set(outputRoot("crypto") + "shake_operations.rs", shake.operations);
      generatedFiles.set(outputRoot("crypto") + "shake_dispatch.rs", shake.dispatch);
    }
  }
  if (!pkg || ["crypto", "sha2", "sha3", "sha2-256", "sha3-256"].includes(pkg)) {
    if (!pkg || pkg === "crypto") {
      const modules = parseContractConstantsDescriptor(sdkMetadata()).modules;
      generatedFiles.set(outputRoot("crypto") + "subject_identifier.rs", format(protectedDigest(document, modules, "key_identifier")));
      for (const family of ["sha2", "sha3"]) {
        const aliases = hashProfiles(document).filter(profile => profile.family === family)
          .map(({id, operation}) => "pub use crate::operations::hash::" + id + " as " + operation + ";");
        generatedFiles.set(outputRoot("crypto") + family + "_facade.rs", format([...nativeHeader, ...aliases]));
      }
    }
    for (const [target, lines] of incrementalBindings(document)) {
      if (!pkg || pkg === target) generatedFiles.set(outputRoot(target) + "incremental.rs", format(lines));
    }
    for (const [target, lines] of digestBindings(document)) {
      if (!pkg || pkg === target) {
        const name = target === "crypto" ? "hash_operations.rs" : "digest.rs";
        generatedFiles.set(outputRoot(target) + name, format(lines));
      }
    }
  }
  for (const target of ["p256", "poseidon2"]) {
    if (pkg && pkg !== target) continue;
    const modules = parseContractConstantsDescriptor(sdkMetadata()).modules;
    generatedFiles.set(outputRoot(target) + "digest.rs", format(protectedDigest(document, modules, target)));
  }
  const selectors = ["hkdf", "pbkdf2", "crypto"].filter(target => !pkg || target === pkg);
  const transforms = ["jwk", "jwk-multikey"].filter(target => !pkg || target === pkg);
  const curves = ["p256", "p384", "p521"].filter(target => !pkg || pkg === target);
  const identities = ["ed25519", "x25519", "secp256k1"].filter(target => !pkg || pkg === target);
  if (selectors.length || transforms.length || curves.length || identities.length || pkg === "crypto/core") {
    const metadata = sdkMetadata();
    for (const curve of curves) {
      for (const [file, source] of primeDerBindings(document, metadata, curve)) {
        generatedFiles.set(outputRoot(curve) + file, source);
      }
    }
    for (const curve of [...curves, ...identities.filter(id => id === "secp256k1")]) {
      if (curve === "p256" || curve === "secp256k1") {
        generatedFiles.set(outputRoot(curve) + "signature_transcode.rs", signatureTranscode(document, metadata, curve));
      }
      generatedFiles.set(outputRoot(curve) + "keypair.rs", curveKeypairs(document, metadata, curve));
    }
    if (identities.includes("secp256k1")) {
      for (const [file, source] of secpAgreement(document, metadata)) {
        generatedFiles.set(outputRoot("secp256k1") + file, source);
      }
      generatedFiles.set(outputRoot("secp256k1") + "schnorr.rs",
        bip340Provider(bufferProjections(document), parseContractConstantsDescriptor(metadata).modules));
    }
    for (const provider of identities) {
      for (const [file, source] of compactOperations(document, metadata, provider)) {
        generatedFiles.set(outputRoot(provider) + file, source);
      }
      if (provider !== "secp256k1") {
        generatedFiles.set(outputRoot(provider) + "keypair.rs", seedKeypairs(document, metadata, provider));
      }
      if (provider === "ed25519") generatedFiles.set(outputRoot(provider) + "identity.rs", ed25519Identity(document, metadata));
      generatedFiles.set(outputRoot(provider) + "encoding.rs", identityEncodings(document, metadata, provider));
    }
    for (const curve of curves) {
      generatedFiles.set(outputRoot(curve) + "agreement.rs", nistAgreement(document, metadata, curve));
      generatedFiles.set(outputRoot(curve) + "sec1.rs", sec1Provider(document, metadata, curve));
    }
    if (!pkg || pkg === "crypto") generatedFiles.set(outputRoot("crypto") + "jwk_exports.rs", jwkExports(jwkProfiles(document, metadata), true));
    if (transforms.includes("jwk-multikey")) {
      for (const [file, source] of multikeyRoutes(document, metadata)) generatedFiles.set(outputRoot("jwk-multikey") + file, source);
    }
    for (const target of transforms) {
      generatedFiles.set(outputRoot(target) + "transforms.rs", jwkTransforms(document, metadata, target));
    }
    if (!pkg || pkg === "crypto/core") {
      const root = outputRoot("crypto/core");
      generatedFiles.set(root + "stack.rs", stackBindings(metadata));
      generatedFiles.set(root + "open_record.rs", openRecordBindings(document, metadata));
      generatedFiles.set(root + "sec1_encodings.rs", sec1Bindings(document, metadata));
    }
    for (const target of selectors) {
      for (const [name, content] of primitiveSelectors(document, metadata, target)) {
        generatedFiles.set(outputRoot(target) + name, content);
      }
    }
  }
  return generatedFiles;
}

function rsaParameters(definitions, outputs) {
  const pss = definitions.get("CryptoRsaPssParams");
  if (!pss?.length) throw new TypeError("missing PSS parameters");
  const rsa = [generated, "/// Validated native parameters for RSASSA-PSS verification.",
    "#[derive(Debug, Clone, Copy, PartialEq, Eq)]", "pub struct RsaPssParams {"];
  for (const field of pss) {
    if (field.label !== "LABEL_OPTIONAL") throw new TypeError("invalid PSS cardinality");
    if (field.name === "salt_length" && field.type === "TYPE_UINT32" && field.proto3Optional) {
      rsa.push("    /// Salt length in bytes after the wire presence check.", "    pub salt_len: usize,");
    } else if (!field.proto3Optional && field.typeName === ".reallyme.crypto.v1.RsaHashAlgorithm") {
      rsa.push("    /// Hash selected by `" + field.name + "`.", "    pub " + field.name + ": RsaHash,");
    } else throw new TypeError("unsupported PSS parameter");
  }
  rsa.push("}", "");
  outputs.set("crates/rsa/src/types_requests.rs", rsa.join("\n"));
}

// These projections keep the live sender context out of the protobuf. It is
// never serialized, cloned or reconstituted from an untrusted handle.
function operationViews(definitions, outputs) {
  const prefix = ".reallyme.crypto.v1.";
  function fields(name) {
    const members = definitions.get(name);
    if (!members?.length || members.some(f => f.label !== "LABEL_OPTIONAL" || f.proto3Optional)) {
      throw new TypeError("unsupported native operation member");
    }
    return members;
  }
  const hpke = "crates/hpke/src/types_requests.rs";
  for (const [contract, name, path, context] of [
    ["CryptoHpkeSealedMessage", "HpkeSealOutput", hpke],
    ["CryptoHpkeOpenResult", "HpkeOpenOutput", hpke],
    ["CryptoHpkeSenderExportResult", "HpkeSenderExportOutput", hpke],
    ["CryptoHpkePskSenderSetupResult", "HpkePskSenderSetupOutput", "crates/hpke/src/setup_sender_requests.rs", "HpkeSenderContext"],
    ["CryptoHpkePskSenderSetupResult", "HpkePskSenderSetupOutput", "crates/crypto/src/operations/hpke_outputs.rs", "HpkeSenderContext"],
  ]) {
    const lines = [outputs.get(path) ?? generated, "/// Native output for `" + contract + "`.", "pub struct " + name + " {"];
    for (const field of fields(contract)) {
      if (field.name === "algorithm" && field.typeName === prefix + "CryptoAlgorithmIdentifier") continue;
      const kind = {encapsulated_key: "Vec<u8>", ciphertext: "Vec<u8>", plaintext: "Zeroizing<Vec<u8>>", exporter_secret: "HpkeExporterSecret"}[field.name];
      if (!kind || field.type !== "TYPE_BYTES") throw new TypeError("unclassified HPKE output");
      const access = field.name === "exporter_secret" ? "" : "pub ";
      lines.push("    /// Native projection of `" + field.name + "`.", "    " + access + field.name + ": " + kind + ",");
    }
    if (context) lines.push("    /// Non-exportable sender state.", "    pub context: " + context + ",");
    outputs.set(path, [...lines, "}", ""].join("\n"));
  }

  const policies = [generated];
  for (const name of ["MaterialPolicy", "OperationSecretMaterialPolicy"]) {
    policies.push("/// Native projection of `" + name + "`.", "#[derive(Debug, Clone, Copy, PartialEq, Eq)]", "#[non_exhaustive]", "pub struct " + name + " {");
    for (const f of fields(name)) {
      if (!f.typeName?.startsWith(prefix)) throw new TypeError("unsupported policy field");
      policies.push("    /// Policy for `" + f.name + "`.", "    pub " + f.name + ": " + f.typeName.slice(prefix.length) + ",");
    }
    policies.push("}", "");
  }
  outputs.set("crates/crypto/src/secret_material/policy_views.rs", policies.join("\n"));

  const ecdsa = [generated, "/// Explicit input selector. A prehash is never hashed again.", "#[derive(Clone, Copy)]", "pub enum EcdsaInput<'a> {"];
  for (const choice of fields("CryptoEcdsaInput")) {
    const variant = {message: "Message", prehash: "Prehash"}[choice.name];
    if (!variant || choice.oneofIndex !== 0 || choice.typeName !== prefix + "CryptoEcdsa" + variant + "Input") {
      throw new TypeError("invalid ECDSA input choice");
    }
    ecdsa.push("    /// " + (variant === "Message" ? "Hash the message exactly once." : "Use the exact caller-supplied digest.") , "    " + variant + " {");
    for (const f of fields(choice.typeName.slice(prefix.length))) {
      if (f.typeName === prefix + "HashAlgorithm" && f.name === "hash") {
        ecdsa.push("        /// Hash selected for this signature.", "        hash: EcdsaHash,");
      } else if (f.type === "TYPE_BYTES" && f.name === (variant === "Message" ? "message" : "digest")) {
        ecdsa.push("        /// Exact borrowed " + f.name + " bytes.", "        bytes: &'a [u8],");
      } else throw new TypeError("invalid ECDSA input field");
    }
    ecdsa.push("    },");
  }
  outputs.set("crates/crypto/src/ecdsa_inputs.rs", [...ecdsa, "}", ""].join("\n"));
}

export function packageRequests(document, pkg) {
  const prefix = outputRoot(pkg);
  const output = new Map();
  for (const [path, source] of requestViews(document, pkg)) {
    if (path.startsWith(prefix)) output.set(path.slice(prefix.length), source);
  }
  if (!output.size) throw new TypeError("unknown native request package");
  return output;
}

// A provider can authenticate a borrowed record, but must never choose
// the tag width or take ownership of plaintext before authentication.
export function openRecordBindings(document, metadata) {
  const schema = document.file.find(file => file.name === origin);
  const messages = new Map(schema.messageType.map(type => [type.name, type]));
  function branch(owner, name, type) {
    const envelope = messages.get(owner);
    const field = envelope?.field.find(item => item.name === name);
    if (field?.type !== "TYPE_MESSAGE" || field.label !== "LABEL_OPTIONAL" ||
        field.proto3Optional || field.oneofIndex !== 0 || envelope.oneofDecl?.length !== 1 ||
        field.typeName !== ".reallyme.crypto.v1." + type) throw new TypeError("invalid open branch");
    return field.number;
  }
  const hpke = ["recipient_secret_key", "encapsulated_key", "info", "aad", "ciphertext"];
  for (const [name, input, output, fields] of [
    ["aead_open", "CryptoAeadOpenRequest", "CryptoAeadOpenResult", ["key", "nonce", "aad", "ciphertext_with_tag"]],
    ["hpke_open", "CryptoHpkeOpenRequest", "CryptoHpkeOpenResult", hpke],
    ["hpke_psk_open", "CryptoHpkePskOpenRequest", "CryptoHpkeOpenResult", [...hpke, "psk", "psk_id"]],
  ]) {
    if (branch("CryptoOperationRequest", name, input) !== branch("CryptoOperationResult", name, output)) {
      throw new TypeError("inconsistent open operation");
    }
    verifyMessage(schema, input, fields);
    verifyMessage(schema, output, ["plaintext"]);
  }

  const modules = parseContractConstantsDescriptor(metadata).modules;
  const algorithms = values(document, "AeadAlgorithm");
  const providers = [];
  const lines = [...nativeHeader, "", "use crate::CryptoError;", "use zeroize::Zeroizing;"];
  for (const [name, module, tag, selectors] of [
    ["aes_gcm", "aes256_gcm", "AES_256_GCM_TAG_LENGTH", ["AES_128_GCM", "AES_192_GCM", "AES_256_GCM"]],
    ["aes_gcm_siv", "aes256_gcm_siv", "AES_256_GCM_SIV_TAG_LENGTH", ["AES_256_GCM_SIV"]],
    ["chacha20_poly1305", "chacha20_poly1305", "CHACHA20_POLY1305_TAG_LENGTH", ["CHACHA20_POLY1305", "XCHACHA20_POLY1305"]],
    ["hpke", "hpke", "HPKE_AEAD_TAG_LEN", []],
  ]) {
    // All current backends and the bounded plaintext-release proofs use
    // full 128-bit tags. A new width needs its own backend and proof review.
    if (byteReader(modules, module)(tag) !== 16 || selectors.some(key => !algorithms.has(key))) {
      throw new TypeError("incompatible open record provider");
    }
    lines.push("", "/// Authenticate records for " + (selectors.length ? selectors.map(label).join(" / ") : "base or PSK HPKE") + ".",
      "/// The callback must verify the entire record before reporting success.",
      "pub fn " + name + "(record: &[u8],",
      "authenticate: impl FnOnce(&mut [u8], &[u8; crate::contract_constants::" + module + "::" + tag + "]) -> Result<(), CryptoError>,",
      ") -> Result<Zeroizing<Vec<u8>>, CryptoError> {",
      "crate::authenticate_record::authenticate_record(record, authenticate)", "}");
  }
  return format(lines);
}
