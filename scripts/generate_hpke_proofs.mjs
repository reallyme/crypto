// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { format, header } from "./generate_rust_views.mjs";
import { contract } from "./generate_dispatch_proofs.mjs";

// The sender and receiver return the same kind of secret. Keep every
// allocation guarded even while transferring it out of its typed owner.
function secretOwner(type, description) {
  return ["/// " + description,
    "#[derive(Zeroize, ZeroizeOnDrop)]",
    "pub struct " + type + " { bytes: Zeroizing<Vec<u8>> }",
    "impl " + type + " {",
    "/// Borrow the protected bytes.",
    "pub fn as_slice(&self) -> &[u8] { self.bytes.as_slice() } }",
    "impl From<" + type + "> for Zeroizing<Vec<u8>> {",
    "fn from(mut value: " + type + ") -> Self { core::mem::take(&mut value.bytes) } }"];
}

function secretOutputs(read, selector, outputs) {
  const pair = read("KeyPair", selector + " public_key secret_key");
  const keyFields = pair.slice(1).map(field => field.name === "secret_key"
    ? "private_key: HpkePrivateKeyBytes,"
    : "/// Encoded public key.\npub " + field.name + ": Vec<u8>,");
  outputs.set("keypair_owner.rs", [...header,
    ...secretOwner("HpkePrivateKeyBytes", "Encoded HPKE private key."),
    "/// HPKE KEM keypair with a clearing private-key owner.",
    "pub struct HpkeKeyPair {", ...keyFields, "}",
    "impl HpkeKeyPair {",
    "/// Borrow the encoded private key.", "pub fn private_key(&self) -> &[u8] { self.private_key.as_slice() }",
    "/// Transfer the original allocation into a private-key owner.",
    "pub fn into_private_key(self) -> HpkePrivateKeyBytes { self.private_key } }"]);

  const [, , secret] = read("HpkeSenderExportResult", selector + " encapsulated_key exporter_secret");
  read("HpkeReceiverExportResult", selector + " " + secret.name);
  outputs.set("exporter_owner.rs", [...header,
    ...secretOwner("HpkeExporterSecret", "HPKE exporter output."),
    "impl HpkeSenderExportOutput {",
    "/// Borrow the protected exporter output.",
    "pub fn " + secret.name + "(&self) -> &[u8] { self." + secret.name + ".as_slice() }",
    "/// Transfer the exporter allocation without copying its contents.",
    "pub fn into_" + secret.name + "(self) -> Zeroizing<Vec<u8>> { self." + secret.name + ".into() } }"]);
}

// Recipient generation has no wire parameters. A new modifier, private
// output or RNG field must be reviewed before any adapter can accept it.
function recipientCalls(read, outputs) {
  const [secret] = read("HpkeP256BaseRecipientImportRequest", "private_key");
  read("HpkeP256BaseRecipientGenerateRequest", "");
  const [association] = read("HpkeP256BasePublicKey", "public_key");
  const owner = "P256RecipientKey";
  const checks = ["Clone", "core::fmt::Debug"].flatMap(trait => [
    "///", "/// ```compile_fail", "/// fn require<T: " + trait + ">() {}",
    "/// require::<crypto_hpke::base_p256::" + owner + ">();", "/// ```",
  ]);
  outputs.set("p256_recipient.rs", [...header,
    "/// Validated recipient with a public association and non-exportable, clearing scalar storage.",
    ...checks,
    "///", "/// ```compile_fail",
    "/// fn serialize(key: &crypto_hpke::base_p256::P256RecipientKey) { let _ = serde_json::to_vec(key); }",
    "/// ```",
    "pub struct " + owner + " { private: SecretSlice<u8>, public: [u8; PUBLIC_KEY_LEN] }",
    "impl " + owner + " {",
    "/// Import a big-endian P-256 scalar. The caller retains responsibility for the source.",
    "pub fn import(" + secret.name + ": &[u8]) -> Result<Self, CryptoError> {",
    "Self::import_scalar(Self::scalar_bytes(" + secret.name + ")?) }",
    "/// Generate a fresh recipient with operating-system entropy.",
    "pub fn generate() -> Result<Self, CryptoError> { Self::generate_with_rng(&mut SystemRandom) }",
    "/// Derive a recipient from one fresh KEM seed supplied by the provider.",
    "pub fn generate_with_rng(rng: &mut impl P256BaseRng) -> Result<Self, CryptoError> {",
    "crypto_core::with_sensitive_stack(|| { let mut seed = Zeroizing::new([0; PRIVATE_KEY_LEN]);",
    "rng.fill(&mut seed)?; Self::derive(&seed) }) }",
    "/// RFC 9180 uncompressed public association for this recipient.",
    "pub fn " + association.name + "(&self) -> &[u8; PUBLIC_KEY_LEN] { &self.public }",
    "}"]);
  return [...header,
    "/// The non-exportable native owner and its public-only descriptor.",
    "pub type P256BaseRecipientOutput = (P256RecipientKey, CryptoHpkeP256BasePublicKey);",
    "impl TryFrom<&P256RecipientKey> for CryptoHpkeP256BasePublicKey {",
    "type Error = CryptoError;",
    "fn try_from(recipient: &P256RecipientKey) -> Result<Self, Self::Error> {",
    "let mut descriptor = Self::default();",
    "copy_into(&mut descriptor." + association.name + ", recipient." + association.name + "())?;",
    "Ok(descriptor) } }",
    "/// Exact-width scalar awaiting native range validation.",
    "#[derive(Zeroize, ZeroizeOnDrop)]",
    "pub struct P256BaseRecipientImportInputs { " + secret.name + ": Zeroizing<[u8; PRIVATE_KEY_LEN]> }",
    "impl P256BaseRecipientImportInputs {",
    "/// Import the scalar and expose only its public association.",
    "pub fn import(&self) -> Result<P256BaseRecipientOutput, CryptoError> {",
    "with_public_descriptor(P256RecipientKey::import_scalar(&self." + secret.name + ")?) } }",
    "/// Fresh fixed-profile generation with no serialized entropy source.",
    "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
    "pub struct P256BaseRecipientGenerateInputs;",
    "impl TryFrom<&CryptoHpkeP256BaseRecipientGenerateRequest> for P256BaseRecipientGenerateInputs {",
    "type Error = CryptoError;",
    "fn try_from(_: &CryptoHpkeP256BaseRecipientGenerateRequest) -> Result<Self, Self::Error> { Ok(Self) } }",
    "impl P256BaseRecipientGenerateInputs {",
    "/// Generate with operating-system entropy.",
    "pub fn generate(&self) -> Result<P256BaseRecipientOutput, CryptoError> {",
    "with_public_descriptor(P256RecipientKey::generate()?) }",
    "/// Borrow a caller-provided cryptographic entropy source.",
    "pub fn generate_with_rng(&self, rng: &mut impl P256BaseRng) -> Result<P256BaseRecipientOutput, CryptoError> {",
    "with_public_descriptor(P256RecipientKey::generate_with_rng(rng)?) } }"];
}

function baseCapabilities(read) {
  const fields = read("HpkeP256BaseCapabilities",
    "suite:.reallyme.crypto.v1.HpkeSuiteIdentifier info_max_length:TYPE_UINT32 plaintext_max_length:TYPE_UINT32 " +
    "public_key_length:TYPE_UINT32 authentication_tag_length:TYPE_UINT32 empty_aad_only:TYPE_BOOL private_key_exportable:TYPE_BOOL");
  const limits = fields.filter(field => field.type === "TYPE_UINT32").map(({name}) => {
    const symbol = name === "authentication_tag_length" ? "TAG_LEN" : name.toUpperCase().replace(/_LENGTH$/u, "_LEN");
    return name + ": u32::try_from(" + symbol + ").map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?,";
  });
  return ["/// Fixed-profile bounds shared with native admission.",
    "pub fn p256_base_capabilities() -> Result<CryptoHpkeP256BaseCapabilities, CryptoError> {",
    "Ok(CryptoHpkeP256BaseCapabilities {",
    "suite: MessageField::some(HpkeSuiteIdentifier::try_from(HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM)?),",
    ...limits, "empty_aad_only: true, private_key_exportable: false, }) }"];
}

// Both crates must preserve the ownership of an HPKE result. An open returns
// guarded plaintext, an export returns a secret owner and setup returns a
// live, non-serializable context. Check the native types at compile time.
export function hpkeProofs(document, target) {
  const schema = new Map(document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.messageType ?? []).map(record => [record.name, record.field ?? []]));
  const read = contract(document);
  const outputs = new Map();
  const facade = target === "crypto";
  if (facade) outputs.set("hpke_contexts.rs", contentCalls(read, outputs, true));
  function bind(module, fn, args, result, testOnly = false) {
    const path = (facade ? "hpke" : module) + "_signatures.rs";
    const lines = outputs.get(path) ?? [...header];
    if (testOnly) lines.push('#[cfg(feature = "test-vectors")]');
    lines.push("const _: fn(" + args + ") -> Result<" + result + ", CryptoError> = self::" + fn + ";");
    outputs.set(path, lines);
  }
  const selector = "algorithm:AlgorithmIdentifier";
  if (!facade) {
    // The split setup views must distinguish the secret and the identifier
    // even though both travel as bytes. Require the same pair in both roles.
    const fields = read("HpkePskSenderSetupRequest",
      "suite:.reallyme.crypto.v1.HpkeSuiteIdentifier recipient_public_key info psk psk_id");
    read("HpkePskReceiverSetupRequest",
      "suite:.reallyme.crypto.v1.HpkeSuiteIdentifier encapsulated_key recipient_private_key info psk psk_id");
    const refs = [...header];
    for (const {name} of fields.slice(-2)) {
      const secret = name === "psk";
      const type = secret ? "HpkePskRef" : "HpkePskIdRef";
      const invalid = secret ? "bytes.len() < HPKE_MIN_PSK_LEN" : "bytes.is_empty()";
      refs.push(secret ? "/// Borrowed high-entropy PSK. The caller retains responsibility for wiping the backing bytes." :
        "/// A nonempty identifier, distinct from the secret so setup cannot swap the two.",
        "pub struct " + type + "<'a> { bytes: &'a [u8] }",
        "impl<'a> " + type + "<'a> {",
        "/// Validate and borrow the " + name + " field without copying it.",
        "pub fn new(bytes: &'a [u8]) -> Result<Self, CryptoError> {",
        "if " + invalid + " { return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER); }",
        "Ok(Self { bytes }) }",
        "/// Borrow the validated bytes.",
        "pub fn as_slice(&self) -> &[u8] { self.bytes }", "}");
    }
    outputs.set("psk_views.rs", refs);
    secretOutputs(read, selector, outputs);

    const seal = read("HpkeP256BaseSealRequest", "recipient_public_key info plaintext");
    const open = read("HpkeP256BaseOpenRequest", "encapsulated_key info ciphertext");
    const sealed = read("HpkeP256BaseSealedResult", "encapsulated_key ciphertext");
    const [plaintext] = read("HpkeP256BaseOpenResult", "plaintext");
    outputs.set("p256_plaintext.rs", [...header,
      "/// Authenticated plaintext. The caller must guard any copies of the borrowed bytes.",
      "///", "/// ```compile_fail", "/// fn diagnostic<T: core::fmt::Debug>() {}",
      "/// diagnostic::<crypto_hpke::base_p256::P256BasePlaintext>();", "/// ```",
      "#[derive(Zeroize, ZeroizeOnDrop)]",
      "pub struct P256BasePlaintext { " + plaintext.name + ": Zeroizing<Vec<u8>> }",
      "impl P256BasePlaintext {",
      "pub(super) fn new(" + plaintext.name + ": Zeroizing<Vec<u8>>) -> Self { Self { " + plaintext.name + " } }",
      "/// Borrow authenticated bytes without transferring ownership.",
      "pub fn as_slice(&self) -> &[u8] { self." + plaintext.name + ".as_slice() }",
      "/// Number of authenticated plaintext bytes.",
      "pub fn len(&self) -> usize { self.as_slice().len() }",
      "/// Whether the authenticated record has no plaintext.",
      "pub fn is_empty(&self) -> bool { self.as_slice().is_empty() }",
      '#[cfg(feature = "proto")]',
      "pub(crate) fn into_guarded(mut self) -> Zeroizing<Vec<u8>> { core::mem::take(&mut self." + plaintext.name + ") }",
      "}"]);
    // Both fixed-profile generation and sealing consume exactly one KEM seed.
    // Neither protobuf request may acquire a caller-specified seed.
    outputs.set("p256_entropy.rs", [...header,
      "/// Supply fresh cryptographic entropy for one fixed-profile KEM operation.",
      "pub trait P256BaseRng {",
      "/// Fill the entire seed or return the original provider failure.",
      "fn fill(&mut self, output: &mut [u8; PRIVATE_KEY_LEN]) -> Result<(), CryptoError>;",
      "}"]);
    outputs.set("proto_protocol/base_calls.rs", [...baseCalls(seal, open), ...baseCapabilities(read)]);
    outputs.set("proto_protocol/recipient_calls.rs", recipientCalls(read, outputs));
    outputs.set("proto_protocol/content_calls.rs", contentCalls(read, outputs));
    const slices = fields => fields.map(() => "&[u8]").join(", ");
    const params = seal.map(field => field.name + ": &[u8]").join(", ");
    const values = seal.map(field => field.name).join(", ");
    outputs.set("p256_base.rs", [...header,
      "/// RFC 9180 encapsulated key and ciphertext with authentication tag.",
      "pub struct P256BaseSealed {",
      ...sealed.map(field => field.name === "encapsulated_key"
        ? "/// Uncompressed ephemeral P-256 public key.\npub enc: [u8; PUBLIC_KEY_LEN],"
        : "/// AES-128-GCM ciphertext followed by its tag.\npub " + field.name + ": Vec<u8>,"),
      "}",
      "type SealResult = Result<P256BaseSealed, CryptoError>;",
      "type OpenResult = Result<P256BasePlaintext, CryptoError>;",
      "/// Seal a fixed-profile record using fresh OS entropy.",
      "pub fn seal(" + params + ") -> SealResult { seal_with_rng(" + values + ", &mut SystemRandom) }",
      "/// Seal with injected entropy. Admission precedes any entropy request.",
      "pub fn seal_with_rng(" + params + ", rng: &mut impl P256BaseRng) -> SealResult {",
      "seal_record(" + values + ", rng) }",
      "const _: fn(&P256RecipientKey, " + slices(open) + ") -> OpenResult = self::open;",
    ]);
  }
  const resultTypes = new Map([
    ["CryptoHpkeSealedMessage", ["HpkeSealOutput", selector + " encapsulated_key ciphertext"]],
    ["CryptoHpkeOpenResult", ["HpkeOpenOutput", selector + " plaintext"]],
    ["CryptoHpkeSenderExportResult", ["HpkeSenderExportOutput", selector + " encapsulated_key exporter_secret"]],
    ["CryptoHpkeReceiverExportResult", ["HpkeExporterSecret", selector + " exporter_secret"]],
    ["CryptoKeyPair", ["HpkeKeyPair", selector + " public_key secret_key"]],
  ]);
  const routes = new Map([
    ["seal", ["seal", "seal_base", "CryptoHpkeSealedMessage"]],
    ["open", ["seal", "open_base", "CryptoHpkeOpenResult"]],
    ["psk_seal", ["seal", "seal_psk", "CryptoHpkeSealedMessage"]],
    ["psk_open", ["seal", "open_psk", "CryptoHpkeOpenResult"]],
    ["sender_export", ["sender", "sender_export", "CryptoHpkeSenderExportResult"]],
    ["receiver_export", ["receiver", "receiver_export", "CryptoHpkeReceiverExportResult"]],
    ["generate_key_pair", ["keypair", "keygen", "CryptoKeyPair"]],
    ["derive_key_pair", ["keypair", "derive_keypair_from_ikm", "CryptoKeyPair"]],
  ]);
  function branches(name) {
    const fields = schema.get("CryptoOperation" + name).filter(field => field.name.startsWith("hpke_"));
    if (fields.length !== routes.size || fields.some(field => field.type !== "TYPE_MESSAGE" || field.oneofIndex === undefined)) {
      throw new TypeError("review HPKE operations");
    }
    return new Map(fields.map(field => [field.name.slice(5), field]));
  }
  const requests = branches("Request");
  const results = branches("Result");
  for (const [route, [module, fn, expected]] of routes) {
    const request = requests.get(route);
    const result = results.get(route);
    const name = "Hpke" + route.split("_").map(word => word[0].toUpperCase() + word.slice(1)).join("") + "Request";
    if (request.typeName !== ".reallyme.crypto.v1.Crypto" + name || request.number !== result.number ||
        result.typeName !== ".reallyme.crypto.v1." + expected) throw new TypeError("incompatible HPKE operation " + route);
    const [owner, shape] = resultTypes.get(expected);
    read(expected.slice(6), shape);
    if (module === "keypair") {
      const fields = read(name, fn === "keygen" ? selector : selector + " input_key_material");
      bind(module, fn, fields.map(f => f.name === "algorithm" ? "HpkeSuite" : "&[u8]").join(", "), owner);
    } else {
      bind(module, fn, "&" + name + "<'_>", owner);
    }
  }
  read("HpkeExactWidthDeriveKeyPairRequest", "suite:.reallyme.crypto.v1.HpkeSuiteIdentifier input_key_material");
  if (!facade) {
    read("HpkePublicKeyDescriptor", "suite:.reallyme.crypto.v1.HpkeSuiteIdentifier public_key");
    const pair = "(HpkeKeyPair, CryptoHpkePublicKeyDescriptor)";
    bind("proto_key_material", "derive_keypair_from_ikm", "&CryptoHpkeDeriveKeyPairRequest", pair);
    bind("proto_key_material", "derive_keypair_exact", "&CryptoHpkeExactWidthDeriveKeyPairRequest", pair);
  }
  bind("keypair", "derive_keypair", "HpkeSuite, &[u8]", "HpkeKeyPair");
  const qualify = facade ? "crypto_hpke::" : "";
  for (const [role, result] of [["Sender", "HpkePskSenderSetupOutput"], ["Receiver", "HpkeReceiverContext"]]) {
    const module = "setup_" + role.toLowerCase();
    const operation = "HpkePsk" + role + "Setup";
    read(operation + "Result", role === "Sender" ? "encapsulated_key" : "");
    bind(module, module + "_psk", "&" + qualify + operation + "Request<'_>", result);
  }
  for (const [operation, module, fn, result] of [
    ["Seal", "seal", "seal_base", "HpkeSealOutput"],
    ["SenderExport", "sender", "sender_export", "HpkeSenderExportOutput"],
    ["PskSenderSetup", "setup_sender", "setup_sender_psk", "HpkePskSenderSetupOutput"],
  ]) {
    if (facade && operation === "PskSenderSetup") continue;
    const input = "CryptoHpke" + (operation === "Seal" ? "BaseSeal" : operation) + "ConformanceRequest";
    const projection = conformanceProjection(read, operation, input);
    if (!facade) {
      const wire = {
        Seal: "CryptoHpkeSealedMessage",
        SenderExport: "CryptoHpkeSenderExportResult",
        PskSenderSetup: "(HpkeSenderContext, CryptoHpkePskSenderSetupResult)",
      }[operation];
      bind("proto_conformance", fn, "&" + input, wire);
      outputs.get("proto_conformance_signatures.rs").push(...projection);
    }
    bind(module, fn + "_derand", "&" + qualify + "HpkeDerand" + operation + "Request<'_>", result, true);
  }
  return new Map([...outputs].map(([file, lines]) => [file, format(lines)]));
}

// Keep shape and length validation in TryFrom. Both entropy paths must borrow
// exactly the same plaintext and info, and neither accepts a serialized RNG.
function baseCalls(seal, open) {
  const args = fields => fields.map(field => "&self.0." + field.name).join(", ");
  return [...header,
    "/// Checked fixed-profile input with empty AAD.",
    "pub struct P256BaseSealInputs<'a>(&'a CryptoHpkeP256BaseSealRequest);",
    "impl P256BaseSealInputs<'_> {",
    "/// Seal with the native entropy source.",
    "pub fn seal(&self) -> Result<P256BaseSealed, CryptoError> { base_p256::seal(" + args(seal) + ") }",
    "/// Borrow the caller's entropy source without serializing its state.",
    "pub fn seal_with_rng(&self, rng: &mut impl base_p256::P256BaseRng) -> Result<P256BaseSealed, CryptoError> {",
    "base_p256::seal_with_rng(" + args(seal) + ", rng) } }",
    "/// Checked fixed-profile input without recipient private material.",
    "pub struct P256BaseOpenInputs<'a>(&'a CryptoHpkeP256BaseOpenRequest);",
    "impl P256BaseOpenInputs<'_> {",
    "/// Keep the private key in its native owner throughout authentication.",
    "pub fn open(&self, recipient: &P256RecipientKey) -> Result<P256BasePlaintext, CryptoError> {",
    "base_p256::open(recipient, " + args(open) + ") } }",
  ];
}

// A live context advances in place. Only descriptor fields may be copied back
// into a message, never the context or its sequence counter.
function contentCalls(read, outputs, facade = false) {
  const lines = [...header];
  for (const [role, method, input, output, owner] of [
    ["Sender", "seal", "plaintext", "ciphertext", "Vec<u8>"],
    ["Receiver", "open", "ciphertext", "plaintext", "HpkeOpenOutput"],
  ]) {
    const name = "Hpke" + role + method[0].toUpperCase() + method.slice(1);
    const fields = read(name + "Request", "aad " + input).map(field => field.name);
    const [result] = read(name + "Result", output);
    const native = name + "Request";
    const wire = "Crypto" + native;
    const context = "Hpke" + role + "Context";
    const sender = role === "Sender";
    const signature = fields.map(field => field + ": &[u8]").join(", ");
    if (facade) {
      const operation = "Hpke" + method[0].toUpperCase() + method.slice(1);
      lines.push("/// Live " + role.toLowerCase() + " context. Sequence state moves with its single owner.",
        ...["Sync", "Clone"].flatMap(bound => ["/// ```compile_fail", "/// fn require<T: " + bound + ">() {}",
          "/// require::<reallyme_crypto::hpke::" + context + ">();", "/// ```"]),
        "pub struct " + context + " { inner: crypto_hpke::" + context + ", }",
        "impl ZeroizeOnDrop for " + context + " {}", "impl " + context + " {",
        sender ? "/// Encrypt one record and advance the sequence." :
          "/// Authenticate one record before releasing guarded plaintext.",
        "pub fn " + method + "(&mut self, " + signature + ") -> Result<" + owner + ", CryptoError> {",
        "let _policy = bind_operation_policy(SecretMaterialOperation::" + operation + ");",
        "self.inner." + method + "(" + fields.join(", ") + ") } }");
      continue;
    }
    const backend = role + "ContextBackend";
    const protectedOutput = sender ? owner : "Zeroizing<Vec<u8>>";
    const outputName = result.name;
    // The mutable borrow keeps sequence ownership exclusive. The context
    // never appears in a wire message, including the empty receiver result.
    outputs.set("setup_" + role.toLowerCase() + "_context.rs", [...header,
      "trait " + backend + ": Send {",
      "fn " + method + "(&mut self, " + signature + ") -> Result<" + protectedOutput + ", CryptoError>; }",
      "/// Opaque HPKE " + role.toLowerCase() + " state. The backend clears traffic keys,",
      "/// nonce, exporter secret and sequence state on destruction.",
      ...["Sync", "Clone"].flatMap(trait => [
        "///", "/// ```compile_fail", "/// fn require<T: " + trait + ">() {}",
        "/// require::<crypto_hpke::" + context + ">();", "/// ```"]),
      "pub struct " + context + " { backend: Box<dyn " + backend + ">, authentication_tag_len: usize }",
      "impl " + context + " {",
      "/// " + (sender ? "Seal one record with the AAD selected after setup." :
        "Authenticate one record before releasing guarded plaintext."),
      "pub fn " + method + "(&mut self, " + signature + ") -> Result<" + owner + ", CryptoError> {",
      "let expected = " + input + ".len().checked_" + (sender ? "add" : "sub") + "(self.authentication_tag_len)",
      ".ok_or(CryptoError::" + (sender ? "PRIMITIVE_INVALID_LENGTH" : "PRIMITIVE_MALFORMED_CIPHERTEXT") + ")?;",
      "let " + outputName + " = self.backend." + method + "(" + fields.join(", ") + ")?;",
      "if " + outputName + ".len() != expected { return Err(CryptoError::" +
        (sender ? "BACKEND_INTERNAL" : "PRIMITIVE_AUTHENTICATION_FAILED") + "); }",
      sender ? "Ok(" + outputName + ")" : "Ok(" + owner + " { " + outputName + " })", "} }"]);
    const pair = "(&'a " + wire + ", &'a mut " + context + ")";
    lines.push("impl " + native + "<'_> {",
      "/// Advance the exclusively borrowed context through its native " + method + " operation.",
      "pub fn " + method + "(self) -> Result<" + owner + ", CryptoError> {",
      "self.context." + method + "(" + fields.map(f => "self." + f).join(", ") + ") } }",
      "impl<'a> TryFrom<" + pair + "> for " + native + "<'a> { type Error = CryptoError;",
      "fn try_from((content, context): " + pair + ") -> Result<Self, Self::Error> {",
      ...fields.map(f => "check_length(&content." + f + ")?;"),
      "Ok(Self { context, " + fields.map(f => f + ": &content." + f).join(", ") + " }) } }",
      "impl TryFrom<&" + native + "<'_>> for " + wire + " { type Error = CryptoError;",
      "fn try_from(value: &" + native + "<'_>) -> Result<Self, Self::Error> {",
      ...fields.map(f => "check_length(value." + f + ")?;"), "let mut output = Self::default();",
      ...fields.map(f => "copy_into(&mut output." + f + ", value." + f + ")?;"), "Ok(output) } }");
    const message = "Crypto" + name + "Result";
    if (sender) {
      lines.push("/// Transfer ciphertext without exposing the live sender state.",
        "pub fn sender_seal_public_result(value: Vec<u8>) -> Result<" + message + ", CryptoError> {",
        "check_length(&value)?; Ok(" + message + " { " + outputName + ": value.into() }) }");
    } else {
      lines.push("impl TryFrom<" + owner + "> for " + message + " { type Error = CryptoError;",
        "fn try_from(value: " + owner + ") -> Result<Self, Self::Error> {",
        "check_length(&value." + outputName + ")?; Ok(Self { " + outputName + ": value." + outputName + ".into() }) } }");
    }
  }
  return lines;
}

// Test-only adapters borrow the same fields as their native projections.
// Refuse new inputs instead of dropping a modifier from a deterministic test.
function conformanceProjection(read, operation, input) {
  const tail = {
    Seal: "aad plaintext",
    SenderExport: "exporter_context output_length:TYPE_UINT32",
    PskSenderSetup: "psk psk_id",
  }[operation];
  const fields = read(input.slice(6), "suite:.reallyme.crypto.v1.HpkeSuiteIdentifier " +
    "recipient_public_key encapsulation_randomness info " + tail);
  const native = "HpkeDerand" + operation + "Request";
  return ["impl<'a> TryFrom<&'a " + input + "> for " + native + "<'a> {",
    "type Error = CryptoError;",
    "fn try_from(value: &'a " + input + ") -> Result<Self, Self::Error> { Ok(Self {",
    ...fields.map(({name}) => {
      const expression = {
        suite: "suite(value.suite.as_option())?",
        output_length: "usize::try_from(value.output_length).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?",
        psk: "HpkePskRef::new(&value.psk)?",
        psk_id: "HpkePskIdRef::new(&value.psk_id)?",
      }[name] ?? "&value." + name;
      return name + ": " + expression + ",";
    }), "}) } }"];
}
