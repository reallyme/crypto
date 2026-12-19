// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { values } from "./generate_algorithm_views.mjs";
import { bufferProjections, hashProfiles, primeSignatureProfiles } from "./generate_buffer_bindings.mjs";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { contract } from "./generate_dispatch_proofs.mjs";
import { format, header } from "./generate_rust_views.mjs";
import { byteReader } from "./generate_sdk_widths.mjs";

// All four providers expose a compressed SEC1 point and the original raw
// scalar. Only the backend and retired-stack budgets differ between curves.
const providers = new Map([["p256", "p256"], ["p384", "p384"], ["p521", "p521"], ["secp256k1", "k256"]]);
const stackSource = "reallyme/crypto/sdk/v1/native_operations.proto";

// This budget belongs to the compiler and backend, never to a wire caller.
// The optimized machine-code checks independently verify actual coverage.
export function stackProfiles(metadata) {
  const options = metadata.file.find(file => file.name === stackSource)?.options;
  const standard = options?.["[reallyme.crypto.sdk.v1.standard_stack]"];
  const large = options?.["[reallyme.crypto.sdk.v1.large_stack]"];
  const methods = new Map();
  for (const [profile, method] of [[standard, "with_sensitive_stack"], [large, "with_sensitive_large_stack"]]) {
    if (!profile?.curves?.length || ![profile.nativeBytes, profile.wasmBytes].every(size =>
      Number.isSafeInteger(size) && size > 0 && size % 1024 === 0)) throw new TypeError("invalid retired stack profile");
    for (const curve of profile.curves) {
      if (methods.has(curve)) throw new TypeError("duplicate retired stack curve");
      methods.set(curve, method);
    }
  }
  if (standard.nativeBytes >= large.nativeBytes || standard.wasmBytes !== large.wasmBytes ||
      large.nativeBytes !== large.wasmBytes || methods.size !== 3 ||
      methods.get("KEY_ALGORITHM_P256") !== "with_sensitive_stack" ||
      ["P384", "P521"].some(key => methods.get("KEY_ALGORITHM_" + key) !== "with_sensitive_large_stack")) {
    throw new TypeError("unreviewed retired stack profile");
  }
  return { standard, large, methods };
}

export function stackBindings(metadata) {
  const { standard, large } = stackProfiles(metadata);
  return format([...header, "// source: " + stackSource,
    '#[cfg(not(target_arch = "wasm32"))]', "const SENSITIVE_STACK_BYTES: usize = " + standard.nativeBytes + ";",
    '#[cfg(target_arch = "wasm32")]', "const SENSITIVE_STACK_BYTES: usize = " + standard.wasmBytes + ";",
    "const SENSITIVE_LARGE_STACK_BYTES: usize = " + large.nativeBytes + ";", "",
    "/// Execute a bounded synchronous backend operation, then clear retired stack.",
    "///",
    "/// Inputs should be borrowed and secret outputs must retain their clearing",
    "/// owners. This supplements owner-based cleanup; it does not clear live caller",
    "/// frames, heap allocations, other threads, or aborted computations. On x86,",
    "/// x86-64, AArch64, and ARM Linux and Android, it also clears volatile",
    "/// general-purpose and vector registers; ABI-preserved registers, WebAssembly",
    "/// host registers, and registers on other ARM operating systems remain outside",
    "/// that boundary. Stack coverage requires optimized-code and stack-depth",
    "/// verification for the target, compiler, profile, and backend being shipped.",
    "/// Unwinding runs the same cleanup. Runtime exception state and arbitrary panic",
    "/// payloads remain owned by the runtime or caller and need their own policy.",
    "/// Clearing reserves " + standard.nativeBytes / 1024 + " KiB on native targets and " + large.wasmBytes / 1024 + " KiB on WASM below this",
    "/// frame after the backend returns. Callers must provision additional space",
    "/// for their live frames and backend work.",
    "#[inline(never)]",
    "pub fn with_sensitive_stack<R>(operation: impl FnOnce() -> R) -> R {",
    "    with_stack::<SENSITIVE_STACK_BYTES, R>(operation)",
    "}",
    "",
    "/// Execute a bounded synchronous operation with larger backend frames,",
    "/// then clear retired stack. The coverage limits of [`with_sensitive_stack`] apply here as well.",
    "/// Clearing reserves " + large.wasmBytes / 1024 + " KiB below this frame after the backend returns.",
    "#[inline(never)]",
    "pub fn with_sensitive_large_stack<R>(operation: impl FnOnce() -> R) -> R {",
    "    with_stack::<SENSITIVE_LARGE_STACK_BYTES, R>(operation)",
    "}"]);
}

export function curveKeypairs(document, metadata, provider) {
  const key = provider.toUpperCase();
  if (!providers.has(provider) || !values(document, "KeyAlgorithm").has(key)) {
    throw new TypeError("unregistered SEC1 keypair provider");
  }
  const backend = providers.get(provider);
  const stack = stackProfiles(metadata).methods.get("KEY_ALGORITHM_" + key);
  const read = byteReader(parseContractConstantsDescriptor(metadata).modules, key);
  const scalar = key + "_SECRET_KEY_LEN";
  const point = key + "_PUBLIC_KEY_COMPRESSED_LEN";
  const size = read(scalar);
  if (size + 1 !== read(point) || size * 2 + 1 !== read(provider === "secp256k1"
    ? "SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LEN" : key + "_PUBLIC_KEY_UNCOMPRESSED_LEN")) {
    throw new TypeError("inconsistent SEC1 keypair sizes");
  }
  const {signature, deriveAgreement} = bufferProjections(document);
  const generate = signature.generate_keypair;
  const derive = signature.generate_keypair_from_seed;
  if (generate.inputs.length || derive.inputs.join() !== "secret_key" ||
      [generate, derive, deriveAgreement].some(shape => shape.outputs.join() !== "public_key,secret_key")) {
    throw new TypeError("invalid SEC1 keypair contract");
  }
  const [input] = derive.inputs;
  const name = "generate_" + provider + "_keypair";
  const owner = "Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>";
  const protect = lines => stack ? ["crypto_core::" + stack + "(|| {", ...lines, "})"] : lines;
  return format([...header, "",
    "use crypto_core::{CryptoError, contract_constants::" + provider + "::{" + scalar + ", " + point + "}};",
    "use " + backend + "::{SecretKey, elliptic_curve::{Generate, sec1::ToSec1Point}};",
    "use zeroize::Zeroizing;", "",
    "/// Generate a compressed SEC1 public key and a wipe-owned private scalar.",
    "pub fn " + (backend === "k256" ? "try_" : "") + name + "() -> " + owner + " {",
    ...protect(["let secret = SecretKey::try_generate().map_err(|_| CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)?;",
      "let bytes = Zeroizing::new(secret.to_bytes());", "export_pair(&secret, bytes.as_ref())"]), "}", "",
    "/// Validate a raw private scalar and return its compressed SEC1 keypair.",
    "pub fn " + name + "_from_secret_key(" + input + ": &[u8; " + scalar + "]) -> " + owner + " {",
    ...protect(["let secret = SecretKey::from_slice(" + input + ").map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
      "export_pair(&secret, " + input + ")"]), "}", "",
    "// Borrow the admitted scalar directly. No second serialization or signing key is needed.",
    "fn export_pair(secret: &SecretKey, scalar: &[u8; " + scalar + "]) -> " + owner + " {",
    "let encoded = secret.public_key().to_sec1_point(true);",
    "if encoded.as_bytes().len() != " + point + " { return Err(CryptoError::BACKEND_INTERNAL); }",
    "let mut public_key = Vec::new();", "let mut secret_key = Zeroizing::new(Vec::new());",
    "public_key.try_reserve_exact(" + point + ").map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    "secret_key.try_reserve_exact(" + scalar + ").map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    "public_key.extend_from_slice(encoded.as_bytes());", "secret_key.extend_from_slice(scalar);",
    "Ok((" + derive.outputs.join(", ") + "))", "}"]);
}

// NIST providers accept the same SEC1 encodings as their signature parsers.
// The standalone secp256k1 contract has a different peer-key policy.
export function nistAgreement(document, metadata, provider) {
  const key = provider.toUpperCase();
  const stack = stackProfiles(metadata).methods.get("KEY_ALGORITHM_" + key);
  if (!stack || !values(document, "KeyAgreementAlgorithm").has(key + "_ECDH")) {
    throw new TypeError("unregistered NIST agreement provider");
  }
  const {agreement} = bufferProjections(document);
  const [peer, secret] = agreement.inputs;
  const [result] = agreement.outputs;
  const read = byteReader(parseContractConstantsDescriptor(metadata).modules, key);
  const width = key + "_SHARED_SECRET_LEN";
  const scalar = key + "_SECRET_KEY_LEN";
  if (read(width) !== read(scalar)) throw new TypeError("inconsistent ECDH output width");
  return format([...header, "",
    "use crypto_core::{CryptoError, contract_constants::" + provider + "::{" + scalar + ", " + width + "}};",
    "use " + provider + "::{SecretKey, elliptic_curve::subtle::ConstantTimeEq};",
    "use zeroize::Zeroizing;", "",
    "/// Derive the raw P-" + key.slice(1) + " ECDH x-coordinate from a validated SEC1 peer key.",
    "/// Apply the protocol's context-bound KDF before using it as symmetric key material.",
    "pub fn derive_" + provider + "_shared_secret(" + secret + ": &[u8], " + peer + ": &[u8])",
    "-> Result<Zeroizing<Vec<u8>>, CryptoError> {", "crypto_core::" + stack + "(|| {",
    "let scalar: &[u8; " + scalar + "] = " + secret + ".try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
    "let secret = SecretKey::from_slice(scalar).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
    "let peer = super::encoding::parse_public_key(" + peer + ")?;",
    "let shared = secret.diffie_hellman(&peer);",
    "let bytes: &[u8; " + width + "] = shared.raw_secret_bytes().as_ref();",
    "// Check the entire secret before releasing any bytes.",
    "if bool::from(bytes.ct_eq(&[0u8; " + width + "])) { return Err(CryptoError::PRIMITIVE_INVALID_SHARED_SECRET); }",
    "let mut " + result + " = Zeroizing::new(Vec::new());",
    result + ".try_reserve_exact(" + width + ").map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    result + ".extend_from_slice(bytes);", "Ok(" + result + ")", "})", "}"]);
}

// This standalone agreement requires an uncompressed peer. Bind its private
// scalar and output to separate constants even though their sizes coincide.
export function secpAgreement(document, metadata) {
  const fields = contract(document);
  const request = "Secp256k1AgreementRequest";
  const result = "NativeAgreementResult";
  const [scalar, peer] = fields(request, "private_key peer_public_key_sec1");
  const [secret] = fields(result, "shared_secret");
  const read = byteReader(parseContractConstantsDescriptor(metadata).modules, "SECP256K1");
  if (read("SECP256K1_SECRET_KEY_LEN") !== 32 || read("SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LEN") !== 65 ||
      read("SECP256K1_SHARED_SECRET_LEN") !== 32) throw new TypeError("invalid standalone ECDH widths");
  const owner = "Secp256k1SharedSecret";
  const derive = "derive_secp256k1_" + secret.name;
  const native = [...header, "",
    "use crypto_core::contract_constants::secp256k1::{SECP256K1_SECRET_KEY_LEN,",
    "SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LEN, SECP256K1_SHARED_SECRET_LEN};",
    "/// Raw secp256k1 ECDH x-coordinate in fixed-size clearing storage.",
    "pub struct " + owner + "([u8; SECP256K1_SHARED_SECRET_LEN]);",
    "impl " + owner + " {",
    "/// Borrow the shared secret without copying it.",
    "pub const fn as_bytes(&self) -> &[u8; SECP256K1_SHARED_SECRET_LEN] { &self.0 } }",
    "/// Derive a raw shared secret from a scalar and an uncompressed SEC1 peer.",
    "/// Bind the result to the protocol context with a KDF before use.",
    "pub fn " + derive + "(" + scalar.name + ": &[u8], " + peer.name + ": &[u8]) -> Result<" + owner + ", CryptoError> {",
    "let scalar: &[u8; SECP256K1_SECRET_KEY_LEN] = " + scalar.name + ".try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
    "let peer: &[u8; SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LEN] = " + peer.name + ".try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
    "agree_shared_secret(scalar, peer) }"];
  const proto = [...header, "",
    "use crypto_core::CryptoError;",
    "use crypto_proto::generated::proto::reallyme::crypto::v1::{Crypto" + request + ", Crypto" + result + "};",
    "/// Return the raw x-coordinate in an independent clearing protobuf owner.",
    "pub fn derive_" + secret.name + "(request: &Crypto" + request + ") -> Result<Crypto" + result + ", CryptoError> {",
    "let secret = crate::" + derive + "(&request." + scalar.name + ", &request." + peer.name + ")?;",
    "Ok(Crypto" + result + " { " + secret.name + ": crypto_proto::SecretBytes::try_from_slice(secret.as_bytes())? }) }"];
  return new Map([["agreement.rs", format(native)], ["proto_agreement.rs", format(proto)]]);
}

// The two native JOSE profiles share the same fixed-width layout. Keep
// subgroup admission in each provider and let Codec enforce DER canonicality.
export function signatureTranscode(document, metadata, provider) {
  const key = provider.toUpperCase();
  const fields = contract(document);
  const encodings = values(document, "EcdsaEncoding");
  if (!encodings.has("DER") || !encodings.has("FIXED_WIDTH") ||
      !["p256", "secp256k1"].includes(provider) || !values(document, "KeyAlgorithm").has(key)) {
    throw new TypeError("invalid JOSE profile");
  }
  const shape = "source_encoding:.reallyme.crypto.v1.EcdsaEncoding target_encoding:.reallyme.crypto.v1.EcdsaEncoding signature";
  if (provider === "p256") fields("EcdsaSignatureTranscodeRequest", "curve:EcdsaCurveIdentifier " + shape);
  else fields("Secp256k1SignatureTranscodeRequest", shape);
  const read = byteReader(parseContractConstantsDescriptor(metadata).modules, key);
  const width = key + "_ECDSA_JOSE_SIGNATURE_LEN";
  const size = read(width);
  // Each unsigned scalar can require one sign octet. Both INTEGERs and
  // their enclosing SEQUENCE use single-octet tags and short-form lengths.
  const max = size + 2 + 3 * 2;
  if (size !== 2 * read(key + "_SECRET_KEY_LEN") || max >= 128 ||
      (provider === "p256" && max !== read("P256_SIGNATURE_DER_MAX_LEN"))) {
    throw new TypeError("inconsistent JOSE width");
  }
  return format([...header, ...`
use crypto_core::contract_constants::${provider === "p256" ? "p256" : "ecdsa_explicit"}::{DER_PAIR_DEPTH, DER_PAIR_ELEMENTS};
use der_core::{asn1::UintRef, Encode};

const MAX_SIGNATURE_DER_LEN: usize = ${max};

/// Decode canonical DER into two fixed-width, nonzero scalars below the subgroup order.
pub fn ${provider}_ecdsa_der_to_jose_signature(der: &[u8]) -> Result<[u8; ${width}], CryptoError> {
    let limits = codec_der::der::DerLimits::new(MAX_SIGNATURE_DER_LEN, DER_PAIR_DEPTH, DER_PAIR_ELEMENTS, SCALAR_LEN)
        .map_err(|_| signature_encoding_error())?;
    let pair = codec_der::der::decode_unsigned_integer_pair(der, limits)
        .map_err(|_| signature_encoding_error())?;
    let mut output = [0u8; ${width}];
    let (r, s) = output.split_at_mut_checked(SCALAR_LEN).ok_or_else(signature_encoding_error)?;
    for (slot, magnitude) in [(r, pair.first()), (s, pair.second())] {
        let start = slot.len().checked_sub(magnitude.len()).ok_or_else(signature_encoding_error)?;
        slot.get_mut(start..).ok_or_else(signature_encoding_error)?.copy_from_slice(magnitude);
        validate_scalar(slot)?;
    }
    Ok(output)
}

/// Encode two fixed-width JOSE scalars as a canonical DER sequence.
pub fn ${provider}_ecdsa_jose_signature_to_der(raw: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let raw = <&[u8; ${width}]>::try_from(raw).map_err(|_| signature_encoding_error())?;
    let (r, s) = raw.split_at_checked(SCALAR_LEN).ok_or_else(signature_encoding_error)?;
    validate_scalar(r)?;
    validate_scalar(s)?;
    let pair = [
        UintRef::new(r).map_err(|_| signature_encoding_error())?,
        UintRef::new(s).map_err(|_| signature_encoding_error())?,
    ];
    let mut buffer = [0u8; MAX_SIGNATURE_DER_LEN];
    let encoded = pair.encode_to_slice(&mut buffer).map_err(|_| signature_encoding_error())?;
    let mut output = Vec::new();
    output.try_reserve_exact(encoded.len()).map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    output.extend_from_slice(encoded);
    Ok(output)
}`.split("\n")]);
}

// Both 25519 providers return the original seed. Expanding or reserializing
// the signing key or agreement scalar would add a second secret-bearing copy.
export function seedKeypairs(document, metadata, provider) {
  const signing = provider === "ed25519";
  const key = provider.toUpperCase();
  if ((!signing && provider !== "x25519") || !values(document, "KeyAlgorithm").has(key) ||
      !values(document, signing ? "SignatureAlgorithm" : "KeyAgreementAlgorithm").has(key)) {
    throw new TypeError("unregistered 25519 keypair provider");
  }
  const read = byteReader(parseContractConstantsDescriptor(metadata).modules, key);
  const seed = signing ? "ED25519_SEED_LENGTH" : "X25519_PRIVATE_KEY_LEN";
  const point = signing ? "PUBLIC_KEY_LENGTH" : "X25519_PUBLIC_KEY_LEN";
  if (read(seed) !== 32 || read(point) !== read(seed) || (signing && read("ED25519_SECRET_KEY_LEN") !== read(seed))) {
    throw new TypeError("inconsistent 25519 keypair widths");
  }
  const {signature, generateAgreement, deriveAgreement} = bufferProjections(document);
  const fresh = signing ? signature.generate_keypair : generateAgreement;
  const derive = signing ? signature.generate_keypair_from_seed : deriveAgreement;
  if (fresh.inputs.length || derive.inputs.join() !== "secret_key" ||
      [fresh, derive].some(view => view.outputs.join() !== "public_key,secret_key")) {
    throw new TypeError("incompatible 25519 keypair operation");
  }
  const name = "generate_" + provider + "_keypair";
  const result = "Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>";
  return format([...header, "use crypto_core::contract_constants::" + provider + "::{" + seed + ", " + point + "};",
    "/// Generate a fresh keypair, returning the seed in a clearing owner.",
    "pub fn " + (signing ? "" : "try_") + name + "() -> " + result + " {",
    signing ? "generate_ed25519_keypair_with_rng(&mut OsSecureRandom)" :
      "let mut seed = Zeroizing::new([0; " + seed + "]); getrandom::fill(seed.as_mut_slice())" +
      ".map_err(|_| CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)?; " + name + "_from_seed(&seed)", "}",
    "/// Derive the public key and return a protected copy of the original seed.",
    "/// The caller remains responsible for clearing the borrowed input.",
    "pub fn " + name + "_from_seed(seed: &[u8; " + seed + "]) -> " + result + " {",
    "let mut public_key = Vec::new(); let mut secret_key = Zeroizing::new(Vec::new());",
    "public_key.try_reserve_exact(" + point + ").map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    "secret_key.try_reserve_exact(" + seed + ").map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    "public_key.extend_from_slice(&public_from_seed(seed));",
    "secret_key.extend_from_slice(seed); Ok((" + derive.outputs.join(", ") + ")) }"]);
}

// The Rust providers take the secret first. Keep the wire order in the
// projection, then adapt it explicitly at this one boundary.
export function compactOperations(document, metadata, provider) {
  const key = provider.toUpperCase();
  const {signature, agreement} = bufferProjections(document);
  const read = byteReader(parseContractConstantsDescriptor(metadata).modules, key);
  const lines = [...header];
  if (provider === "x25519") {
    if (!values(document, "KeyAgreementAlgorithm").has(key) ||
        read("X25519_SHARED_SECRET_LEN") !== read("X25519_PRIVATE_KEY_LEN") ||
        read("X25519_PUBLIC_KEY_LEN") !== 32 || read("X25519_PRIVATE_KEY_LEN") !== 32) {
      throw new TypeError("inconsistent X25519 agreement profile");
    }
    const args = agreement.inputs.toReversed().map(name => name + ": &[u8]");
    lines.push("/// Derive a protected shared secret, rejecting non-contributory peers.",
      "pub fn derive_x25519_shared_secret(" + args.join(", ") + ") -> Result<Zeroizing<Vec<u8>>, CryptoError> {",
      "let public_key: &[u8; X25519_PUBLIC_KEY_LEN] = public_key.try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
      "let mut secret_key: [u8; X25519_PRIVATE_KEY_LEN] = secret_key.try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
      "agree_shared_secret(&mut secret_key, public_key) }");
    return new Map([["derive.rs", format(lines)]]);
  }
  const ed = provider === "ed25519";
  const algorithm = ed ? "ED25519" : "ECDSA_SECP256K1_SHA256";
  const secret = key + "_SECRET_KEY_LEN";
  const width = ed ? "ED25519_SIGNATURE_LENGTH" : "SECP256K1_ECDSA_JOSE_SIGNATURE_LEN";
  if ((!ed && provider !== "secp256k1") || !values(document, "SignatureAlgorithm").has(algorithm) ||
      read(secret) !== 32 || read(width) !== 64) throw new TypeError("inconsistent compact signature profile");
  const args = signature.sign.inputs.toReversed().map(name => name + ": &[u8]");
  lines.push("use crypto_core::contract_constants::" + provider + "::{" + secret + ", " + width + "};",
    ed ? "/// Sign a message using an Ed25519 seed." : "/// Sign the original message with SHA-256 and return compact low-S ECDSA.",
    "pub fn sign_" + provider + "(" + args.join(", ") + ") -> Result<Vec<u8>, CryptoError> {",
    "let key: &[u8; " + secret + "] = secret_key.try_into().map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;",
    "let mut output = Vec::new(); output.try_reserve_exact(" + width + ").map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    "let signature: [u8; " + width + "] = sign_message(key, message)" + (ed ? "" : "?") + ";",
    "output.extend_from_slice(&signature); Ok(output) }");
  const verify = signature.verify.inputs.map(() => "&[u8]");
  return new Map([["sign.rs", format(lines)], ["verify.rs", format([...header,
    "type VerificationResult = Result<(), CryptoError>;",
    "const _: fn(" + verify.join(", ") + ") -> VerificationResult = self::verify_" + provider + ";"])]]);
}

// Message signing and externally computed digest verification are distinct
// boundaries. The latter accepts all reviewed SHA-2 widths for PKI.
export function primeDerBindings(document, metadata, provider) {
  const key = provider.toUpperCase();
  const hash = new Map(primeSignatureProfiles(document)).get(key);
  if (!hash || !values(document, "EcdsaEncoding").has("DER")) throw new TypeError("unknown DER signature profile");
  const {signature} = bufferProjections(document);
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const maximum = key + "_SIGNATURE_DER_MAX_LEN";
  const width = byteReader(modules, key);
  if (width(maximum) < 2 * width(key + "_SECRET_KEY_LEN") + 6) throw new TypeError("inconsistent DER signature limit");
  const name = provider + "_" + hash.toLowerCase();
  const p256 = provider === "p256";
  const files = new Map();
  const proof = (fn, inputs, result, typed = false) => {
    const args = inputs.map(input => typed && input === "message" ? "&P256Sha256Digest" : "&[u8]");
    return "const _: fn(" + args.join(", ") + ") -> " + result + " = self::" + fn + ";";
  };
  const sign = signature.sign.inputs.toReversed();
  const verify = signature.verify.inputs;
  const signing = [...header, "type SignatureResult = Result<Vec<u8>, CryptoError>;",
    proof("sign_" + name + "_message_der", sign, "SignatureResult")];
  if (p256) {
    signing.push(proof("sign_" + name + "_message_low_s_der", sign, "SignatureResult"));
    files.set("sign_digest.rs", format([...header,
      proof("sign_" + name + "_digest_low_s_der", sign, "Result<Vec<u8>, CryptoError>", true)]));
    files.set("verify_digest.rs", format([...header,
      "type VerificationResult = Result<(), CryptoError>;",
      proof("verify_" + name + "_digest_low_s_der", verify, "VerificationResult", true)]));
  }
  signing.push("// Only transfer bounded backend output after a successful allocation.",
    (p256 ? "pub(super) " : "") + "fn copy_der(signature: &Signature) -> Result<Vec<u8>, CryptoError> {",
    "let encoded = signature.to_der(); let bytes = encoded.as_bytes();",
    "if bytes.len() > crate::" + maximum + " { return Err(CryptoError::BACKEND_INTERNAL); }",
    "let mut output = Vec::new();",
    "output.try_reserve_exact(bytes.len()).map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    "output.extend_from_slice(bytes); Ok(output) }");
  files.set("sign.rs", format(signing));
  files.set("verify.rs", format([...header, "type VerificationResult = Result<(), CryptoError>;",
    proof("verify_" + name + "_message_der" + (p256 ? "_interoperable" : ""), verify, "VerificationResult")]));
  if (provider !== "p521") {
    const fields = contract(document)("EcdsaDigestVerifyRequest", "algorithm:AlgorithmIdentifier public_key digest signature");
    const widths = hashProfiles(document).filter(item => item.family === "sha2").map(({key, module}) => {
      const symbol = key + "_DIGEST_LENGTH";
      if (byteReader(modules, module)(symbol) * 8 !== Number(key.split("_")[1])) throw new TypeError("invalid SHA-2 digest width");
      return "crypto_core::contract_constants::" + module + "::" + symbol;
    });
    files.set("verify_digest_interoperable.rs", format([...header,
      "type VerificationResult = Result<(), CryptoError>;",
      proof("verify_" + provider + "_digest_der_interoperable", fields.slice(1), "VerificationResult"),
      "fn validate_digest_width(digest: &[u8]) -> Result<(), CryptoError> {",
      "match digest.len() { " + widths.join(" | ") + " => Ok(()), _ => Err(CryptoError::PRIMITIVE_INVALID_LENGTH) } }"]));
  }
  return files;
}
