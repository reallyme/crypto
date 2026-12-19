// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ecdsaSigningInput } from "./generate_curve_widths.mjs";
import { message } from "./generate_argon_views.mjs";
import { format, header } from "./generate_rust_views.mjs";

// A software key is the result of validating the input and deriving the
// associated public key. The input bytes are never a serializable result.
export function signingOwner(document, service, owner, outputs) {
  const ed = service.name === "Ed448Service";
  if (!ed && service.name !== "EcdsaService") return;
  const family = ed ? "Ed448" : "Ecdsa";
  const id = family.toLowerCase();
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const fields = (name, shape) => message(files, "Crypto" + name, shape);
  const generate = ed ? "NativeKeyGenerateRequest" : "EcdsaKeyGenerateRequest";
  const curve = "curve:CryptoEcdsaCurveIdentifier";
  fields(generate, ed ? "" : curve);
  const imported = fields(family + "KeyImportRequest", ed ? "seed:BYTES" : curve + " scalar:BYTES");
  const secret = imported.at(-1).name;
  const publicKey = fields(family + "PublicKey", ed ? "public_key:BYTES" : curve + " sec1:BYTES");
  const request = family + (ed ? "Ordinary" : "") + "SignRequest";
  const signing = fields(request, ed ? "message:BYTES" : "input:CryptoEcdsaInput options:CryptoEcdsaSignOptions");
  fields("NativeSignatureResult", "signature:BYTES");
  if (ed) fields("Ed448SupportRequest", "operation:Ed448Operation");
  else {
    fields("EcdsaAgreementRequest", "peer_sec1:BYTES");
    fields("NativeAgreementResult", "shared_secret:BYTES");
  }
  const schema = ".reallyme.crypto.v1.Crypto";
  for (const [name, input, output] of [["Sign", request, "NativeSignatureResult"],
    ["PublicKey", "NativePublicKeyRequest", family + "PublicKey"]]) {
    const matches = service.method.filter(item => item.name === name);
    const [method] = matches;
    if (matches.length !== 1 || method.inputType !== schema + input || method.outputType !== schema + output ||
        method.clientStreaming || method.serverStreaming || method.options?.["[reallyme.crypto.sdk.v1.borrow_key]"] !== true) {
      throw new TypeError("unexpected signing owner");
    }
  }
  fields("NativePublicKeyRequest", "");
  const callback = ed ? signing : ecdsaSigningInput(document);
  const argumentsList = ed ? signing[0].name + ": &[u8]" : signing[0].name + ": EcdsaInput<'_>, " + callback.at(-1).name + ": EcdsaEncoding";
  const result = ed ? "[u8; SIGNATURE_LEN]" : "Vec<u8>";
  const signature = argumentsList + ") -> Result<" + result + ", CryptoError>";
  outputs.set(id + "_provider.rs", opaqueSigner(family, publicKey, callback, argumentsList, result));
  const args = ed ? "" : "curve: EcdsaCurve";
  const prefix = ed ? "" : args + ", ";
  const key = ed ? "" : "curve, ";
  const lines = [...header, "/// Non-exporting software key with a public association fixed at import.",
    ...(ed ? [] : ["/// Import, signing and agreement also require stack headroom for retired-stack clearing."]),
    "/// The caller must clear the borrowed input after use.",
    "///", "/// ```compile_fail", "/// use reallyme_crypto::" + (ed ? id : "ecdsa_explicit") + "::" + owner + ";",
    '/// fn disclose(key: ' + owner + ') { let _ = format!("{key:?}"); }', "/// ```",
    "pub struct " + owner + " {",
    ...(ed ? ["seed: SecretSlice<u8>, public: [u8; PUBLIC_KEY_LEN], destroyed: bool,"] :
      ["destroyed: bool, curve: EcdsaCurve, private: SecretSlice<u8>, public: Vec<u8>,"]),
    "}", "impl " + owner + " {",
    "/// Bind an exact-width " + secret + " to the corresponding public key.",
    "pub fn import(" + prefix + secret + ": &[u8]) -> Result<Self, CryptoError> {",
    "if " + secret + ".len() != " + (ed ? "SEED_LEN" : "curve.scalar_len()?") + " {",
    "return Err(CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY); }",
    ...(ed ? [] : ["crypto_core::with_sensitive_large_stack(|| {"]),
    "let public = Self::derive_public(" + key + secret + ")?;",
    "Ok(Self { " + key + (ed ? "destroyed: false, seed" : "destroyed: false, private") +
      ": secret_copy(" + secret + ")?, public })" + (ed ? "" : " })") + " }",
    "/// Generate with operating-system entropy and the same validation as imported keys.",
    "pub fn generate(" + args + ") -> Result<Self, CryptoError> { Self::generate_with_rng(" + key + "&mut OsSecureRandom) }",
    "/// A partially filled candidate remains in clearing storage on failure.",
    "pub fn generate_with_rng(" + prefix + "rng: &mut impl SecureRandom) -> Result<Self, CryptoError> {"];
  if (ed) lines.push("let mut seed = Zeroizing::new([0; SEED_LEN]); rng.fill_secure(seed.as_mut(), crypto_core::RngOutputKind::Generic)?; Self::import(seed.as_ref()) }");
  else lines.push("Self::sample(curve, rng) }", "/// Domain selected by the validated scalar.",
    "pub fn curve(&self) -> EcdsaCurve { self.curve }");
  lines.push(ed ? "/// RFC 8032 compressed public key." : "/// Uncompressed SEC1 point.",
    "pub fn public_key(&self) -> &[u8" + (ed ? "; PUBLIC_KEY_LEN" : "") + "] { &self.public }");
  if (ed) lines.push("/// Sign exact message bytes with empty context.",
    "pub fn sign(&self, " + signature + " {",
    "if self.destroyed { return Err(CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY); } self.sign_live(message) }");
  else lines.push("/// Sign an explicit message or prehash with the requested representation.",
    "pub fn sign(&self, " + signature + " {",
    "self.require_live()?; self.sign_input(input, encoding) }",
    "/// Return the fixed-width raw ECDH x-coordinate in a clearing owner. No KDF is applied.",
    "pub fn agree(&self, peer_sec1: &[u8]) -> Result<SecretSlice<u8>, CryptoError> { self.require_live()?; self.agree_sec1(peer_sec1) }");
  lines.push("}");
  outputs.set(id + "_key.rs", format(lines));

  const adapter = [...header, "/// Generate a non-exporting owner from operating-system entropy.",
    "pub fn generate(request: &Crypto" + generate + ") -> Result<" + owner + ", CryptoError> {",
    "generate_with_rng(request, &mut crate::key_random::OsSecureRandom) }",
    "/// Use the same admission path for injected entropy.",
    "pub fn generate_with_rng(" + (ed ? "_" : "request") + ": &Crypto" + generate +
      ", rng: &mut impl crate::key_random::SecureRandom) -> Result<" + owner + ", CryptoError> {",
    ed ? "super::require_support(Ed448Operation::SoftwareKeyGeneration)?;" :
      "let curve = EcdsaCurve::try_from(request.curve.as_option().ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?)?;",
    owner + "::generate_with_rng(" + key + "rng) }"];
  if (ed) adapter.push("/// Resolve support against the selected backend.",
    "pub fn require_support(request: &CryptoEd448SupportRequest) -> Result<(), CryptoError> {",
    "super::require_support(Ed448Operation::try_from(request.operation)?) }");
  for (const opaque of [false, true]) {
    adapter.push(opaque ? "/// Verify the opaque signature against the declared key and input." :
      "/// Sign using a protected software owner.",
      "pub fn " + (opaque ? "sign_opaque(provider: &impl Opaque" + family + "Signer" : "sign(key: &" + owner) +
      ", request: &Crypto" + request + ") -> Result<CryptoNativeSignatureResult, CryptoError> {");
    if (!ed) adapter.push("let (input, encoding) = parameters(" +
      signing.map(field => "request." + field.name + ".as_option()").join(", ") + ")?;");
    const call = (opaque ? "super::sign_with_provider(provider, " : "key.sign(") +
      (ed ? "&request." + signing[0].name : "input, encoding") + ")?";
    adapter.push(ed ? "signature_result(Zeroizing::new(" + call + ")) }" :
      "Ok(CryptoNativeSignatureResult { signature: " + call + ".into() }) }");
  }
  outputs.set(id + "_signing.rs", format(adapter));
}

// Only the prehash branch reaches an ECDSA device. Both callers use the
// same public input as the software owner, including the encoding decision.
function opaqueSigner(family, publicKey, callback, args, result) {
  const ed = family === "Ed448";
  const provider = "Opaque" + family + "Signer";
  const lines = [...header,
    "/// Non-exporting signer. The provider owns private storage and its cleanup.",
    "pub trait " + provider + " {"];
  for (const field of publicKey) {
    if (field.name === "curve") lines.push("/// Curve of the associated private key.", "fn curve(&self) -> EcdsaCurve;");
    else lines.push("/// Associated " + (ed ? "RFC 8032" : "SEC1") + " public key.",
      "fn public_key(&self) -> &[u8" + (ed ? "; PUBLIC_KEY_LEN" : "") + "];");
  }
  const types = new Map([["hash", "EcdsaHash"], ["encoding", "EcdsaEncoding"]]);
  const parameters = callback.map(field => field.name + ": " + (field.type === "TYPE_BYTES" ? "&[u8]" : types.get(field.name)));
  lines.push(ed ? "/// Sign the exact ordinary Ed448 message with empty context." :
    "/// Sign this digest without rehashing it and return the requested encoding.",
    "fn sign_" + (ed ? "message" : "prehash") + "(&self, " + parameters.join(", ") + ") -> Result<" + result + ", CryptoError>;",
    "}", "/// Verify the returned signature against the exact input and the provider's public key.",
    "pub fn sign_with_provider(provider: &impl " + provider + ", " + args + ") -> Result<" + result + ", CryptoError> {",
    ...(ed ? ["require_support(Ed448Operation::OpaqueSign)?;"] : []),
    "verified_signature(provider, " + (ed ? "message" : "input, encoding") + ") }");
  if (ed) lines.push("const _: fn(Ed448Operation) -> Result<(), CryptoError> = self::require_support;");
  return format(lines);
}

// Project the same import and signing surface in the standalone crate and
// policy facade. The backend never yields private components to the caller.
export function rsaSigningOwner(read, facade) {
  const [key] = read("RsaSigningKeyImportRequest", "secret_key");
  read("RsaSigningKeyImportResult", "public_key_spki_der modulus exponent");
  const [, input] = read("RsaPkcs1v15Sha256SignRequest", key.name + " message");
  read("RsaPkcs1v15Sha256SignResult", "signature");
  const enabled = 'any(feature = "native", feature = "wasm")';
  const lines = ["/// Imported PKCS#8 signing key. Private components are cleared on drop.",
    "/// Construct through validated import even when no provider is enabled.",
    "/// ```compile_fail",
    "/// let _ = " + (facade ? "reallyme_crypto::rsa" : "crypto_rsa") + "::RsaSigningKey {};",
    "/// ```"];
  if (facade) lines.push("pub struct RsaSigningKey(crypto_rsa::RsaSigningKey);");
  else lines.push("pub struct RsaSigningKey {", "#[cfg(" + enabled + ")] key: SecretBox<PrivateRsaKey>,",
    "#[cfg(not(" + enabled + "))] _unavailable: core::convert::Infallible, }");
  lines.push("impl zeroize::ZeroizeOnDrop for RsaSigningKey {}", "impl RsaSigningKey {");
  function method(doc, signature, policy, call, provider, argument) {
    lines.push("/// " + doc, "pub fn " + signature + " {");
    if (facade) {
      if (policy) lines.push("let _policy = crate::secret_material::bind_operation_policy(" +
        "crate::secret_material::SecretMaterialOperation::" + policy + ");");
      lines.push(call);
    } else {
      lines.push("#[cfg(" + enabled + ")] { " + provider + " }",
        "#[cfg(not(" + enabled + "))] {", ...(argument ? ["let _ = " + argument + ";"] : []),
        "Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM) }");
    }
    lines.push("}");
  }
  method("Validate a complete PKCS#8 key and its private/public consistency.",
    "from_pkcs8_der(der: &[u8]) -> Result<Self, CryptoError>", "SignatureKeyDerivation",
    "crypto_rsa::RsaSigningKey::from_pkcs8_der(der).map(Self)", "Self::import_pkcs8(der)", "der");
  method("Export only the public components for SPKI and JWK publication.",
    "public_key(&self) -> Result<RsaSigningPublicKey, CryptoError>", null,
    "self.0.public_key()", "self.public_components()");
  method("Sign the exact message using RS256. OS entropy failure aborts without an unblinded retry.",
    "sign_rs256(&self, " + input.name + ": &[u8]) -> Result<Vec<u8>, CryptoError>", "SignatureSign",
    "self.0.sign_rs256(" + input.name + ")", "self.sign_with_rng(" + input.name + ", &mut getrandom::SysRng)", input.name);
  return [...lines, "}"];
}
