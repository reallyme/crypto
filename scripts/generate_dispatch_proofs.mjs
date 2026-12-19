// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { format, header } from "./generate_rust_views.mjs";

export function contract(document) {
  const schema = new Map(document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.messageType ?? []).map(type => [type.name, type]));
  return (name, signature) => {
    const message = schema.get("Crypto" + name);
    if (!message) throw new TypeError("missing dispatch message " + name);
    const fields = [...(message.field ?? [])].sort((a, b) => a.number - b.number);
    const shape = fields.map((field, i) => {
      if (field.number !== i + 1 || field.label !== "LABEL_OPTIONAL" ||
          field.oneofIndex !== undefined || field.proto3Optional) throw new TypeError("unexpected dispatch field");
      const kind = field.typeName?.replace(/^\.reallyme\.crypto\.v1\.Crypto/u, "") ?? field.type;
      return field.name + (kind === "TYPE_BYTES" ? "" : ":" + kind);
    });
    if (shape.join(" ") !== signature) throw new TypeError("changed dispatch message " + name);
    return fields;
  };
}

// The native API predates the wire field order. Validate each permutation
// explicitly. Function pointers check types, vectors check equal-typed slots.
function providerOrder(name, request) {
  const order = {
    sign: ["algorithm", "secret_key", "message"],
    verify: ["algorithm", "public_key", "message", "signature"],
    derive_shared_secret: ["algorithm", "secret_key", "public_key"],
  }[name] ?? request.map(field => field.name);
  if (order.length !== request.length || new Set(order).size !== order.length) {
    throw new TypeError("invalid dispatch permutation");
  }
  return order;
}

function binding(name, request, output, alias) {
  const args = providerOrder(name, request).map(key => {
    const field = request.find(item => item.name === key);
    if (!field) throw new TypeError("missing dispatch parameter");
    if (field.type === "TYPE_MESSAGE") return "Algorithm";
    return name === "validate_verification_method_multikey" ? "&str" : "&[u8]";
  });
  const result = "Result<" + output + ", AlgorithmError>";
  const definition = alias ? "type " + alias + " = " + result + ";\n" : "";
  return definition + "const _: fn(" + args.join(", ") + ") -> " + (alias ?? result) + " = self::" + name + ";";
}

function owned(field) {
  if (field.name === "public_key_multikey") return "String";
  return ["secret_key", "shared_secret", "plaintext"].includes(field.name) ? "Zeroizing<Vec<u8>>" : "Vec<u8>";
}

export function dispatchProofs(document) {
  const read = contract(document);
  const algorithm = "algorithm:AlgorithmIdentifier";
  const key = "algorithm:KeyAlgorithmIdentifier";
  const outputs = new Map();
  function emit(name, ...items) {
    const aliases = new Set();
    const lines = items.flatMap(item => item.split("\n")).filter(line => {
      if (!line.startsWith("type ")) return true;
      if (aliases.has(line)) return false;
      aliases.add(line);
      return true;
    });
    outputs.set(name + ".rs", format([...header, ...lines]));
  }
  const { pair, families } = keyPairContracts(read);
  const pairType = "(" + pair.map(owned).join(", ") + ")";
  const checks = new Set();
  for (const {generate, derive} of families) {
    checks.add(binding("generate_keypair", generate, pairType, "KeypairResult"));
    checks.add(binding("derive_keypair", derive, pairType, "KeypairResult"));
  }
  if (checks.size !== 2) throw new TypeError("incompatible keypair families");
  emit("key_management", ...checks);
  const { sign, verify, signature } = signatureContracts(read);
  // The provider type fixes the selector. Every registered provider must
  // implement reconstruction explicitly so a missing adapter fails to build.
  const keys = families.find(({family}) => family === "Signature");
  const methods = [];
  for (const [method, request, result] of [
    ["generate_keypair", keys.generate, pairType],
    ["derive_keypair", keys.derive, pairType],
    ["sign", sign, owned(signature)],
    ["verify", verify, "()"],
  ]) {
    const parameters = providerOrder(method, request).filter(name => name !== "algorithm")
      .map(name => name + ": &[u8]");
    methods.push("fn " + method + "(" + parameters.join(", ") + ") -> Result<" + result + ", AlgorithmError>;");
  }
  emit("signature_provider",
    "/// Detached-signature provider with a clearing secret-key owner.",
    "/// Reconstruction accepts the suite's existing seed or private scalar.",
    "pub(crate) trait SignatureAlgorithm {", ...methods, "}");
  emit("signature",
    binding("sign", sign, owned(signature), "SignatureResult"),
    binding("verify", verify, "()", "VerificationResult"));
  const exchange = read("KeyAgreementDeriveSharedSecretResult", algorithm + " shared_secret");
  const encapsulated = read("KemEncapsulation", algorithm + " ciphertext shared_secret");
  const decapsulated = read("KemDecapsulateResult", algorithm + " shared_secret");
  // The native tuple returns the clearing secret owner before public ciphertext.
  const encapsulation = "(" + owned(encapsulated[2]) + ", " + owned(encapsulated[1]) + ")";
  emit("key_exchange",
    binding("derive_shared_secret", read("KeyAgreementDeriveSharedSecretRequest", algorithm + " public_key secret_key"), owned(exchange[1]), "SharedSecretResult"),
    binding("kem_encapsulate", read("KemEncapsulateRequest", algorithm + " public_key"),
      encapsulation, "EncapsulationResult"),
    binding("kem_decapsulate", read("KemDecapsulateRequest", algorithm + " ciphertext secret_key"), owned(decapsulated[1]), "SharedSecretResult"));
  const generateRequest = read("GenerateMultikeyKeypairRequest", key);
  const bindingRequest = read("VerificationMethodMultikeyRequest", key + " binding_type public_key_multibase");
  const encodeRequest = read("PublicKeyToMultikeyRequest", key + " public_key");
  emit("generate_inputs", ...multikeyInputs("GenerateMultikeyKeypair", generateRequest, false, "generate"));
  emit("validation_inputs", ...multikeyInputs("VerificationMethodMultikey", bindingRequest, true, "validate"));
  emit("encode_inputs", ...multikeyInputs("PublicKeyToMultikey", encodeRequest, false, "encode"));
  const multikey = read("GenerateMultikeyKeypairResult", key + " public_key secret_key public_key_multikey");
  emit("keypair", "/// A generated keypair and the multikey representation of its public key.", "#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]", "pub struct GeneratedKeypair {",
    ...multikey.slice(1).flatMap(field => ["/// " + (field.name === "secret_key" ? "Secret material cleared on drop." : field.name.replaceAll("_", " ") + "."),
      "pub " + field.name + ": " + owned(field) + ","]), "}",
    binding("generate_multikey_keypair", generateRequest, "GeneratedKeypair"));
  read("VerificationMethodMultikeyResult", "");
  emit("validation", binding("validate_verification_method_multikey",
    bindingRequest, "()"));
  read("PublicKeyToMultikeyResult", "multikey");
  emit("multikey", binding("public_key_to_multikey", encodeRequest, "String"));
  return outputs;
}

// The dispatch API accepts an algorithm and either opaque key bytes or
// validated UTF-8. Keep independent clearing owners even during partial
// construction. Admission order and feature gates stay in TryFrom.
function multikeyInputs(name, fields, text, operation) {
  const [identity, ...payload] = fields;
  const type = name + "Inputs";
  const storage = text ? "String" : "Vec<u8>";
  const borrow = text ? "&str" : "&[u8]";
  const lines = ["/// Validated inputs for `Crypto" + name + "Request`."];
  if (!payload.length) lines.push("#[derive(Debug, Clone, Copy, PartialEq, Eq)]");
  lines.push("pub struct " + type + " {", identity.name + ": Algorithm,",
    ...payload.map(f => f.name + ": Zeroizing<" + storage + ">,"), "}",
    "impl " + type + " {", "/// Returns the exact native key identity.",
    "pub fn algorithm(&self) -> Algorithm { self." + identity.name + " }");
  for (const {name: key} of payload) {
    lines.push("/// Borrows the unchanged " + key.replaceAll("_", " ") + ".",
      "pub fn " + key + "(&self) -> " + borrow + " { &self." + key + " }");
  }
  const note = {
    generate: "Generate a software keypair and transfer its clearing storage into the result.",
    encode: "Encode the validated public key with its registered multicodec.",
    validate: "Validate structure only. This does not establish trust or authorize use.",
  }[operation];
  const args = ["self." + identity.name, ...payload.map(field => "&self." + field.name)];
  lines.push("/// " + note, "pub fn " + operation + "(&self) -> Result<Crypto" + name + "Result, AlgorithmError> {",
    operation + "_result(" + args.join(", ") + ") }");
  lines.push("}");
  if (payload.length) {
    lines.push("impl Zeroize for " + type + " { fn zeroize(&mut self) {",
      ...payload.map(f => "self." + f.name + ".zeroize();"), "} }",
      "impl ZeroizeOnDrop for " + type + " {}");
  }
  return lines;
}

function signatureContracts(read) {
  const algorithm = "algorithm:AlgorithmIdentifier";
  read("VerificationResult", algorithm + " status:VerificationStatus error:Error");
  return {
    sign: read("SignatureSignRequest", algorithm + " message secret_key"),
    verify: read("SignatureVerifyRequest", algorithm + " signature message public_key"),
    signature: read("SignatureSignResult", algorithm + " signature")[1],
  };
}

// Capture the key once. The remaining request fields are borrowed per call,
// in the same order as the dispatch provider, including verify's permutation.
export function signerViews(document) {
  const { sign, verify, signature } = signatureContracts(contract(document));
  const outputs = new Map();
  for (const [operation, role, fields, result] of [
    ["Sign", "Signer", sign, owned(signature)],
    ["Verify", "Verifier", verify, "()"],
  ]) {
    const key = fields.at(-1).name;
    const secret = key === "secret_key";
    const inputs = providerOrder(operation.toLowerCase(), fields).slice(2);
    const params = inputs.map(name => name + ": &[u8]").join(", ");
    const owner = "Dispatch" + role;
    const method = operation.toLowerCase();
    outputs.set(role.toLowerCase() + ".rs", format([...header,
      "/// Key-bound provider for the " + method + " operation.",
      "pub trait " + role + " {",
      "/// Algorithm bound to this key.",
      "fn alg(&self) -> Algorithm;",
      secret ? "/// Produce a detached signature." : "/// Return success only for a valid signature.",
      "fn " + method + "(&self, " + params + ") -> Result<" + result + ", CryptoError>;",
      "}",
      "/// Local dispatch provider. The selected primitive validates key material on use.",
      "pub struct " + owner + " { alg: Algorithm, " + key + ": " +
        (secret ? "SecretBox<Zeroizing<Vec<u8>>>" : "Zeroizing<Vec<u8>>") + ", }",
      "impl " + owner + " {",
      "/// Take ownership of the key and reject unavailable providers before retaining it.",
      "pub fn new(alg: Algorithm, key: impl Into<Zeroizing<Vec<u8>>>) -> Result<Self, CryptoError> {",
      "let key = key.into();",
      "if !crypto_dispatch::provider_decision(crypto_dispatch::ProviderOperation::" + operation + ", alg).is_selected() {",
      "return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM); }",
      "Ok(Self { alg, " + key + ": " + (secret ? "SecretBox::new(Box::new(key))" : "key") + " }) }",
      ...(secret ? [] : ["/// Borrow the bound public key.", "pub fn public_key(&self) -> &[u8] { &self.public_key }"]),
      "}",
    ]));
  }
  return outputs;
}

// Share the tuple shape with the dispatch proofs. Each operation family keeps
// its own nominal result and its own secret-material policy.
function keyPairContracts(read) {
  const algorithm = "algorithm:AlgorithmIdentifier";
  const pair = read("KeyPair", algorithm + " public_key secret_key").slice(1);
  const families = ["Signature", "Kem", "KeyAgreement"].map(family => ({
    family,
    generate: read(family + "GenerateKeyPairRequest", algorithm),
    derive: read(family + "DeriveKeyPairRequest", algorithm + " secret_key"),
  }));
  return { pair, families };
}

export function keyPairOperations(document) {
  const read = contract(document);
  const { pair, families } = keyPairContracts(read);
  const outputs = new Map();
  for (const {family, generate, derive} of families) {
    const result = family + "KeyPair";
    const id = family.replace(/([a-z])([A-Z])/gu, "$1_$2").toLowerCase();
    const guard = family === "Signature" ? "ensure_supported_signature_algorithm" : "ensure_" + id + "_algorithm";
    const lines = [...header, "/// Native keypair with a clearing owner for private material.",
      "pub struct " + result + " {"];
    for (const field of pair) {
      lines.push(field.name === "secret_key" ? "/// Secret key or seed, wiped on drop." : "/// Canonically encoded public key.",
        "pub " + field.name + ": " + owned(field) + ",");
    }
    lines.push("}");
    if (family === "Kem") {
      const fields = read("KemEncapsulation", "algorithm:AlgorithmIdentifier ciphertext shared_secret").slice(1);
      lines.push("/// Raw KEM encapsulation output.", "pub struct KemEncapsulation {");
      for (const field of fields) {
        lines.push(field.name === "ciphertext" ? "/// Ciphertext sent to the decapsulating party." :
          "/// Shared secret bytes. The buffer is wiped when dropped.",
          "pub " + field.name + ": " + owned(field) + ",");
      }
      lines.push("}");
    }
    for (const [verb, request, policy] of [["generate", generate, "Generation"], ["derive", derive, "Derivation"]]) {
      const params = request.map(field => field.name + (field.type === "TYPE_MESSAGE" ? ": Algorithm" : ": &[u8]"));
      const args = request.map(field => field.name).join(", ");
      lines.push(verb === "generate" ? "/// Generate a new keypair." : "/// Reconstruct a keypair from the algorithm's seed or private key.",
        "pub fn " + verb + "_key_pair(" + params.join(", ") + ") -> Result<" + result + ", OperationError> {",
        "let _policy = bind_operation_policy(SecretMaterialOperation::" + family + "Key" + policy + ");",
        guard + "(algorithm)?;",
        "let (public_key, secret_key) = crypto_dispatch::" + verb + "_keypair(" + args + ")?;",
        "Ok(" + result + " { public_key, secret_key }) }");
    }
    outputs.set(id + "_keypair.rs", format(lines));
  }
  return outputs;
}

// Explicit zeroization can invalidate a previously admitted input. Reuse each
// field's constructor check immediately before the provider consumes it.
export function boundedInputs(document, target) {
  const read = contract(document);
  const lines = [...header];
  function owner(field, type, prefix, error, selector = "") {
    if (field.type !== "TYPE_BYTES") throw new TypeError("invalid secret input");
    const suffix = field.name.toUpperCase() + "_LENGTH";
    lines.push("/// Clearing owner for the " + prefix + " " + field.name + ".",
      "#[derive(Zeroize, ZeroizeOnDrop)]", "pub struct " + type + " { bytes: Zeroizing<Vec<u8>> }",
      "impl " + type + " {",
      "fn validate(input: &[u8]) -> Result<(), CryptoError> {",
      "if !(" + prefix + "_MIN_" + suffix + "..=" + prefix + "_MAX_" + suffix + ").contains(&input.len()) {",
      "return Err(CryptoError::PRIMITIVE_INVALID_" + error + "); } Ok(()) }",
      "/// Validate the input before copying it into a clearing allocation.",
      "pub fn from_slice(input: &[u8]" + selector + ") -> Result<Self, CryptoError> {",
      "Self::validate(input)?; let mut bytes = Zeroizing::new(Vec::new());",
      "bytes.try_reserve_exact(input.len()).map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;",
      "bytes.extend_from_slice(input); Ok(Self { bytes }) }",
      "/// Borrow the stored bytes. Explicit zeroization clears the slice.",
      "pub fn as_bytes(&self) -> &[u8] { &self.bytes }",
      '#[cfg(any(feature = "native", feature = "wasm"))]',
      "pub(crate) fn checked_bytes(&self) -> Result<&[u8], CryptoError> {",
      "Self::validate(&self.bytes)?; Ok(&self.bytes) } }");
  }
  if (target === "pbkdf2") {
    const request = read("Pbkdf2StandardsDeriveRequest",
      "prf:Pbkdf2PrfIdentifier password salt iterations:TYPE_UINT32 output_length:TYPE_UINT32");
    owner(request[1], "Pbkdf2Password", "PBKDF2", "PASSWORD", ", _prf: Pbkdf2Prf");
    owner(request[2], "Pbkdf2Salt", "PBKDF2", "SALT", ", _prf: Pbkdf2Prf");
  } else if (target === "kmac") {
    const request = read("Kmac256DeriveRequest", "algorithm:AlgorithmIdentifier key context customization output_length:TYPE_UINT32");
    owner(request[1], "Kmac256Key", "KMAC256", "PASSWORD");
  } else if (target === "hmac") {
    read("MacVerifyRequest", "algorithm:AlgorithmIdentifier tag key message");
    const request = read("MacAuthenticateRequest", "algorithm:AlgorithmIdentifier key message");
    owner(request[1], "HmacKey", "HMAC", "KEY");
  } else throw new TypeError("unknown secret input family");
  return format(lines);
}

// Use the same admitted payloads as the C bindings. Secret outputs must retain
// their clearing owner across the operation boundary, even when a provider
// changes its concrete return type.
// The PKCS#1 route resolves a suite into its hash before entering the
// provider. PSS instead preserves independent MGF1 and salt parameters.
function verificationShapes(document) {
  const read = contract(document);
  read("NativeVerificationResult", "status:VerificationStatus");
  const ed448 = read("Ed448OrdinaryVerifyRequest", "public_key message signature");
  const der = "public_key_der public_key_encoding:.reallyme.crypto.v1.RsaPublicKeyDerEncoding";
  const pkcs = read("RsaVerifyRequest", "algorithm:AlgorithmIdentifier signature message " + der);
  const pss = read("RsaPssVerifyRequest", der + " params:RsaPssParams message signature");
  const digest = read("EcdsaDigestVerifyRequest", "algorithm:AlgorithmIdentifier public_key digest signature");
  function shape(fields, algorithm) {
    const types = fields.map(field => {
      if (field.type === "TYPE_BYTES") return "&[u8]";
      if (field.name === "algorithm" && algorithm) return algorithm;
      if (field.name === "public_key_encoding") return "crypto_rsa::RsaPublicKeyDerEncoding";
      if (field.name === "params") return "crypto_rsa::RsaPssParams";
      throw new TypeError("unknown verification selector");
    });
    return {types, names: fields.map(field => field.name), outputs: []};
  }
  // Both RSA providers take the DER key first, then suite parameters.
  const byName = new Map(pkcs.map(field => [field.name, field]));
  return {
    pkcs: shape(pss.map(field => byName.get(field.name === "params" ? "algorithm" : field.name)), "crypto_rsa::RsaHash"),
    pss: shape(pss),
    digest: shape(digest, "Algorithm"),
    ed448,
  };
}

export function operationProofs(views, document) {
  const verification = verificationShapes(document);
  const files = new Map();
  // The three borrowed slices have identical types. Generate the call as well
  // as the type proof so a field swap cannot silently change what is verified.
  const args = verification.ed448.map(field => "&request." + field.name);
  files.set("ed448_verify.rs", format([...header,
    "type Ed448Verifier = fn(" + args.map(() => "&[u8]").join(", ") + ") -> Result<(), CryptoError>;",
    "const _: Ed448Verifier = self::verify;",
  ]));
  files.set("ed448_verify_request.rs", format([...header,
    "/// Verify ordinary Ed448 with empty context, preserving typed provider failures.",
    "pub fn verify(request: &CryptoEd448OrdinaryVerifyRequest) -> Result<CryptoNativeVerificationResult, CryptoError> {",
    "super::verify(" + args.join(", ") + ")?; Ok(verified()) }",
  ]));
  function module(name, selector, ...methods) {
    const lines = [...header];
    for (const [method, shape, owner, { fixed = false, feature } = {}] of methods) {
      const args = shape.types ?? shape.inputs.map(() => "&[u8]");
      if (!fixed) args.unshift(selector);
      const result = owner ?? (shape.outputs.length === 0 ? "()" : owned({name: shape.outputs[0]}));
      if (!owner && shape.outputs.length > 1) throw new TypeError("unreviewed multi-field result");
      const alias = method.split("_").map(word => word[0].toUpperCase() + word.slice(1)).join("") + "Result";
      const guard = feature ? ['#[cfg(feature = "' + feature + '")]'] : [];
      lines.push(...guard, "type " + alias + " = Result<" + result + ", OperationError>;",
        ...guard, "const _: fn(" + args.join(", ") + ") -> " + alias + " = self::" + method + ";");
    }
    files.set(name + "_signatures.rs", format(lines));
  }
  // Retain the validated key owner across the facade. The raw byte route
  // constructs that owner exactly once at its own admission boundary.
  const hmac = [...header];
  for (const [method, shape] of [["authenticate", views.authenticate], ["verify", views.verifyMac]]) {
    const order = ["key", "message"];
    if (shape.inputs.includes("tag")) order.push("tag");
    if (shape.inputs.length !== order.length || order.some(field => !shape.inputs.includes(field))) {
      throw new TypeError("invalid HMAC key projection");
    }
    const args = order.map(field => field === "tag" ? "expected_tag" : field);
    const result = shape.outputs.length === 0 ? "()" : "HmacTag";
    hmac.push("/// " + (method === "authenticate" ? "Compute" : "Verify") + " a MAC using the borrowed key owner.",
      "pub fn " + method + "(algorithm: MacAlgorithm,",
      ...args.map(name => name + ": " + (name === "key" ? "&HmacKey" : "&[u8]") + ","),
      ") -> Result<" + result + ", CryptoError> {",
      "crate::operations::mac::" + method + "_tag(algorithm, " + args.join(", ") + ")", "}");
  }
  files.set("hmac_facade.rs", format(hmac));
  module("mac", "MacAlgorithm", ["authenticate", views.authenticate], ["verify", views.verifyMac]);
  module("key_wrap", "KeyWrapAlgorithm", ["wrap_key", views.wrap, "crypto_aes_kw::AesKwWrappedKey"],
    ["unwrap_key", views.unwrap, "crypto_aes_kw::AesKwKeyData"]);
  // Fixed-suite entry points consume the same validated payloads without a
  // runtime selector. BIP-340 signing additionally requires auxiliary entropy.
  const fixed = {fixed: true};
  const p256 = {fixed: true, feature: "p256"};
  const rsa = [...header];
  for (const [suffix, shape, suite] of [
    ["pkcs1v15", verification.pkcs, "RSASSA-PKCS1-v1_5"],
    ["pss", verification.pss, "RSASSA-PSS with independent message and MGF1 hashes"],
  ]) {
    const names = shape.names.map(name => name === "algorithm" ? "hash" : name === "public_key_encoding" ? "encoding" : name);
    const params = names.map((name, index) => name + ": " + shape.types[index]);
    const method = "verify_rsa_" + suffix;
    rsa.push("/// Verify " + suite + ".", '#[cfg(feature = "rsa")]',
      "pub fn " + method + "(" + params.join(", ") + ") -> Result<(), OperationError> {",
      "let _policy = bind_operation_policy(SecretMaterialOperation::SignatureVerify);",
      "crypto_rsa::" + method + "(" + names.join(", ") + ") }");
  }
  files.set("rsa_verification.rs", format(rsa));
  const derived = views.signature.generate_keypair_from_seed;
  module("signature", "Algorithm", ["sign", views.signature.sign], ["verify", views.signature.verify],
    ["generate_bip340_key_pair", views.signature.generate_keypair, "SignatureKeyPair", fixed],
    ["derive_bip340_key_pair", views.signature.generate_keypair_from_seed, "SignatureKeyPair", fixed],
    ["derive_bip340_public_key", {inputs: derived.inputs, outputs: derived.outputs.filter(name => name === "public_key")}, undefined, fixed],
    ["verify_ecdsa_digest_der", verification.digest, undefined, fixed],
    ["sign_bip340", {inputs: views.bipInputs, outputs: views.signature.sign.outputs}, undefined, fixed],
    ["verify_bip340", views.signature.verify, undefined, fixed],
    ["normalize_p256_ecdsa_der_low_s", views.normalize, "Vec<u8>", p256],
    ["normalize_p256_ecdsa_jose_low_s", views.normalize, "[u8; crypto_p256::P256_ECDSA_JOSE_SIGNATURE_LEN]", p256]);
  module("key_agreement", "Algorithm", ["derive_shared_secret", views.agreement]);
  module("kem", "Algorithm", ["encapsulate", views.kem.encapsulate, "KemEncapsulation"],
    ["encapsulate_derand", {inputs: views.kemConformanceInputs}, "KemEncapsulation", {feature: "test-vectors"}],
    ["decapsulate", views.kem.decapsulate]);
  return files;
}

// Empty salt or info can be intentional. Wiping an existing owner must
// invalidate it even when its resulting bytes are a legal empty input.
// Keep borrowed inputs grouped at the facade, then pass each field directly
// to the semantic owner. MAC verification puts tag first on the wire and last
// in the native operation, so slicing by position would silently swap bytes.
export function dispatchAdapters(views) {
  const lines = [...header];
  function parameters(name, fields) {
    lines.push("/// Borrowed inputs shared by both " + name + " operations.", "pub struct " + name + "Params<'a> {");
    for (const key of fields) lines.push("/// Borrowed `" + key + "` bytes.", "pub " + key + ": &'a [u8],");
    lines.push("}");
  }
  function emit(name, family, owner, shape, shared, order = shape.inputs) {
    if (order.length !== shape.inputs.length || new Set(order).size !== order.length ||
        order.some(key => !shape.inputs.includes(key)) || shape.outputs.length > 1) {
      throw new TypeError("invalid dispatch adapter");
    }
    const args = ["algorithm: " + family + "Algorithm"];
    if (shared.length) args.push("params: &" + family + "Params<'_>");
    const call = ["algorithm"];
    for (const key of order) {
      if (!shared.includes(key)) args.push(key + ": &[u8]");
      call.push(shared.includes(key) ? "params." + key : key);
    }
    const [result] = shape.outputs;
    const output = result === "digest" ? "Zeroizing<Vec<u8>>" : result ? owned({name: result}) : "()";
    lines.push("/// Dispatch to `" + owner + "` without copying borrowed inputs.",
      "pub fn " + name + "(" + args.join(", ") + ") -> Result<" + output + ", AlgorithmError> {",
      "crate::operations::" + owner + "(" + call.join(", ") + ")", "}");
  }
  const aead = views.seal.inputs.filter(key => views.open.inputs.includes(key));
  const mac = views.authenticate.inputs.filter(key => views.verifyMac.inputs.includes(key) && key !== "message");
  parameters("Aead", aead);
  parameters("Mac", mac);
  emit("hash_digest", "Hash", "hash::digest", views.hash, []);
  emit("aead_encrypt", "Aead", "aead::seal", views.seal, aead);
  emit("aead_decrypt", "Aead", "aead::open", views.open, aead);
  emit("mac_authenticate", "Mac", "mac::authenticate", views.authenticate, mac);
  emit("mac_verify", "Mac", "mac::verify", views.verifyMac, mac, [...views.authenticate.inputs, ...views.authenticate.outputs]);
  return format(lines);
}

// Resolve both halves against the published descriptor. A native key belongs
// to the provider context and must never be reconstructed from a byte field.
export function nativeSignatures(document, metadata) {
  const file = metadata.file.find(item => item.name === "reallyme/crypto/sdk/v1/native_operations.proto");
  const keys = new Map([["Ed448Service", "Ed448Key"], ["EcdsaService", "EcdsaKey"],
    ["EcdsaFormatService", "EcdsaKey"], ["EcdsaDigestService", null], ["PrimeGroupService", null]]);
  const messages = new Map(document.file.find(item => item.name === "reallyme/crypto/v1/crypto.proto")
    .messageType.map(type => [".reallyme.crypto.v1." + type.name, type.name]));
  const outputs = new Map();
  const snake = name => name.replace(/([a-z0-9])([A-Z])/gu, "$1_$2").toLowerCase();
  for (const service of file?.service ?? []) {
    if (!keys.has(service.name) || !service.method?.length) throw new TypeError("unknown native provider");
    const owner = keys.get(service.name);
    keys.delete(service.name);
    const lines = [...header, "// bindings: " + file.name];
    for (const method of service.method) {
      const input = messages.get(method.inputType);
      const output = messages.get(method.outputType);
      const borrow = method.options?.["[reallyme.crypto.sdk.v1.borrow_key]"];
      if (!input?.endsWith("Request") || !output || method.clientStreaming || method.serverStreaming ||
          (borrow && !owner)) throw new TypeError("invalid native provider boundary");
      const args = (borrow ? "&" + owner + ", " : "") + "&" + input;
      lines.push("const _: fn(" + args + ") -> Result<" + output + ", CryptoError> = self::" + snake(method.name) + ";");
    }
    outputs.set(snake(service.name.slice(0, -7)) + "_contract.rs", format(lines));
  }
  if (keys.size) throw new TypeError("missing native provider");
  return outputs;
}
