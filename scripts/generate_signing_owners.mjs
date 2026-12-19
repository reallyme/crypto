// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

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
  fields(family + "PublicKey", ed ? "public_key:BYTES" : curve + " sec1:BYTES");
  const request = family + (ed ? "Ordinary" : "") + "SignRequest";
  const signing = fields(request, ed ? "message:BYTES" : "input:CryptoEcdsaInput options:CryptoEcdsaSignOptions");
  fields("NativeSignatureResult", "signature:BYTES");
  if (ed) fields("Ed448SupportRequest", "operation:Ed448Operation");
  else {
    fields("EcdsaAgreementRequest", "peer_sec1:BYTES");
    fields("NativeAgreementResult", "shared_secret:BYTES");
  }
  const method = service.method.find(item => item.name === "Sign");
  if (method?.inputType !== ".reallyme.crypto.v1.Crypto" + request ||
      !method.options?.["[reallyme.crypto.sdk.v1.borrow_key]"]) throw new TypeError("unexpected signing owner");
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
    "pub fn generate(" + args + ") -> Result<Self, CryptoError> { Self::generate_with_rng(" + key + "&mut SystemKeyRng) }",
    "/// A partially filled candidate remains in clearing storage on failure.",
    "pub fn generate_with_rng(" + prefix + "rng: &mut impl KeyRng) -> Result<Self, CryptoError> {"];
  if (ed) lines.push("let mut seed = Zeroizing::new([0; SEED_LEN]); rng.fill(seed.as_mut())?; Self::import(seed.as_ref()) }");
  else lines.push("Self::sample(curve, rng) }", "/// Domain selected by the validated scalar.",
    "pub fn curve(&self) -> EcdsaCurve { self.curve }");
  lines.push(ed ? "/// RFC 8032 compressed public key." : "/// Uncompressed SEC1 point.",
    "pub fn public_key(&self) -> &[u8" + (ed ? "; PUBLIC_KEY_LEN" : "") + "] { &self.public }");
  if (ed) lines.push("/// Sign exact message bytes with empty context.",
    "pub fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN], CryptoError> {",
    "if self.destroyed { return Err(CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY); } self.sign_live(message) }");
  else lines.push("/// Sign an explicit message or prehash with the requested representation.",
    "pub fn sign(&self, input: EcdsaInput<'_>, encoding: EcdsaEncoding) -> Result<Vec<u8>, CryptoError> {",
    "self.require_live()?; self.sign_input(input, encoding) }",
    "/// Return the fixed-width raw ECDH x-coordinate in a clearing owner. No KDF is applied.",
    "pub fn agree(&self, peer_sec1: &[u8]) -> Result<SecretSlice<u8>, CryptoError> { self.require_live()?; self.agree_sec1(peer_sec1) }");
  lines.push("}");
  outputs.set(id + "_key.rs", format(lines));

  const adapter = [...header, "/// Generate a non-exporting owner from operating-system entropy.",
    "pub fn generate(request: &Crypto" + generate + ") -> Result<" + owner + ", CryptoError> {",
    "generate_with_rng(request, &mut crate::key_random::SystemKeyRng) }",
    "/// Use the same admission path for injected entropy.",
    "pub fn generate_with_rng(" + (ed ? "_" : "request") + ": &Crypto" + generate +
      ", rng: &mut impl crate::key_random::KeyRng) -> Result<" + owner + ", CryptoError> {",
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
