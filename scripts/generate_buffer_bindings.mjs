// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { bip340Operations } from "./generate_bip340_bindings.mjs";
import { swiftBufferBindings, transportBindings } from "./generate_transport_bindings.mjs";
import { compareAbi } from "./generate_compare_views.mjs";
import { randomBindings } from "./generate_random_views.mjs";
import { abiWidths, rustStatus } from "./generate_sdk_widths.mjs";
import { sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { jniBindings } from "./generate_jni_bindings.mjs";
import { aeadBindings } from "./generate_aead_bindings.mjs";
import { label, nativeName, values } from "./generate_algorithm_views.mjs";
import { format, header, origin, verifyMessage } from "./generate_rust_views.mjs";

// The C ABI orders borrowed inputs before writable outputs. Resolve both
// halves of each operation before assigning any native pointer positions.
export function bufferProjections(document) {
  const schema = document.file.find(file => file.name === origin);
  const messages = new Map(schema.messageType.map(type => [type.name, type.field]));
  const fields = name => [...messages.get(name)].sort((a, b) => a.number - b.number);
  const branch = (name, key) => {
    const field = fields(name).find(item => item.name === key);
    if (field?.type !== "TYPE_MESSAGE" || field.oneofIndex === undefined ||
        !field.typeName.startsWith(".reallyme.crypto.v1.")) throw new TypeError("missing native branch " + key);
    return field;
  };
  function payload(field) {
    const [id, ...data] = fields(field.typeName.split(".").at(-1));
    if (id.name !== "algorithm" || id.number !== 1 || id.typeName !== ".reallyme.crypto.v1.CryptoAlgorithmIdentifier" ||
        [id, ...data].some(item => item.proto3Optional || item.oneofIndex !== undefined || item.label !== "LABEL_OPTIONAL")) {
      throw new TypeError("invalid native algorithm selector");
    }
    return data;
  }
  function operation(key, inputs, outputs) {
    const request = branch("CryptoOperationRequest", key);
    const result = branch("CryptoOperationResult", key);
    const args = payload(request);
    const returned = payload(result);
    if (request.number !== result.number || args.map(f => f.name).join(" ") !== inputs ||
        args.some(f => f.type !== "TYPE_BYTES")) throw new TypeError("invalid native request " + key);
    if (outputs === null) {
      if (result.typeName !== ".reallyme.crypto.v1.CryptoVerificationResult" || returned.length !== 2 ||
          returned[0].name !== "status" || returned[0].typeName !== ".reallyme.crypto.v1.CryptoVerificationStatus" ||
          returned[1].name !== "error" || returned[1].typeName !== ".reallyme.crypto.v1.CryptoError") {
        throw new TypeError("invalid native verification result");
      }
    } else if (returned.map(f => f.name).join(" ") !== outputs || returned.some(f => f.type !== "TYPE_BYTES")) {
      throw new TypeError("invalid native result " + key);
    }
    return {inputs: args.map(f => f.name), outputs: outputs === null ? [] : returned.map(f => f.name)};
  }
  const conformance = "CryptoKemConformanceEncapsulateRequest";
  verifyMessage(schema, conformance, ["public_key", "encapsulation_randomness"]);
  function derivation(key, names) {
    const request = branch("CryptoOperationRequest", key);
    const result = branch("CryptoOperationResult", key);
    const args = payload(request);
    const outputs = payload(result);
    if (request.number !== result.number || args.map(field => field.name).join(" ") !== names ||
        args.some((field, index) => field.number !== index + 2 ||
          field.type !== (["iterations", "output_length"].includes(field.name) ? "TYPE_UINT32" : "TYPE_BYTES")) ||
        outputs.length !== 1 || outputs[0].name !== "derived_key" || outputs[0].type !== "TYPE_BYTES" ||
        outputs[0].number !== 2) throw new TypeError("invalid native derivation shape");
    // The output buffer length is the requested number of derived bytes.
    return {inputs: args.slice(0, -1).map(field => field.name), outputs: [key === "kdf_derive_key" ? "output_out" : "output"], derived: true};
  }
  const random = randomBindings(document);
  const formatRequest = fields("CryptoPublicKeyFormatRequest");
  const encoded = branch("CryptoPublicKeyFormatResult", "encoded");
  const bytes = fields("CryptoPublicKeyBytes");
  const operations = values(document, "PublicKeyFormatOperation");
  if (!operations.has("ENCODE") || !operations.has("DECODE") ||
      formatRequest.map(f => f.name).join(" ") !== "algorithm operation public_key" ||
      formatRequest[0].typeName !== ".reallyme.crypto.v1.CryptoKeyAlgorithmIdentifier" ||
      formatRequest[1].typeName !== ".reallyme.crypto.v1.PublicKeyFormatOperation" ||
      formatRequest[2].type !== "TYPE_BYTES" || encoded.typeName !== ".reallyme.crypto.v1.CryptoPublicKeyBytes" ||
      bytes.length !== 1 || bytes[0].name !== "value" || bytes[0].type !== "TYPE_BYTES") {
    throw new TypeError("incompatible native public key format");
  }
  const normalize = fields("CryptoP256SignatureNormalizeRequest");
  const encodings = values(document, "EcdsaEncoding");
  if (!operations.has("COMPRESS") || !operations.has("DECOMPRESS") ||
      !encodings.has("DER") || !encodings.has("FIXED_WIDTH") ||
      normalize.map(f => f.name).join(" ") !== "encoding signature" ||
      normalize[0].typeName !== ".reallyme.crypto.v1.EcdsaEncoding" || normalize[1].type !== "TYPE_BYTES") {
    throw new TypeError("incompatible native curve encoding");
  }
  const affine = branch("CryptoPublicKeyFormatResult", "affine");
  const coordinates = fields("CryptoPublicKeyAffineCoordinates");
  if (affine.typeName !== ".reallyme.crypto.v1.CryptoPublicKeyAffineCoordinates" ||
      coordinates.map(field => field.name).join(" ") !== "x y" ||
      coordinates.some(field => field.type !== "TYPE_BYTES" || field.proto3Optional || field.oneofIndex !== undefined)) {
    throw new TypeError("incompatible native public key coordinates");
  }
  verifyMessage(schema, "CryptoKeyAgreementGenerateKeyPairRequest", []);
  const bipRequest = branch("CryptoOperationRequest", "bip340_schnorr_sign");
  const bipResult = branch("CryptoOperationResult", "bip340_schnorr_sign");
  const bipFields = fields("CryptoBip340SchnorrSignRequest");
  if (bipRequest.typeName !== ".reallyme.crypto.v1.CryptoBip340SchnorrSignRequest" ||
      bipRequest.number !== bipResult.number || bipResult.typeName !== branch("CryptoOperationResult", "signature_sign").typeName ||
      bipFields.map(f => f.name).join(" ") !== "message32 secret_key aux_rand32" ||
      bipFields.some((f, i) => f.number !== i + 1 || f.type !== "TYPE_BYTES" || f.proto3Optional ||
        f.oneofIndex !== undefined || f.label !== "LABEL_OPTIONAL") ||
      !operations.has("BIP340_ENCODE") || !operations.has("BIP340_DECODE") ||
      !values(document, "SignatureAlgorithm").has("BIP340_SCHNORR_SECP256K1_SHA256")) {
    throw new TypeError("incompatible native BIP-340 operation");
  }
  const pair = "public_key secret_key";
  // Standalone key generation has only the selector checked above and returns
  // the same CryptoKeyPair as reconstruction. It has no root envelope branch.
  const deriveAgreement = operation("key_agreement_derive_key_pair", "secret_key", pair);
  const encapsulation = "ciphertext shared_secret";
  return {
    random,
    bipInputs: bipFields.map(f => f.name),
    kemConformanceInputs: fields(conformance).slice(1).map(field => field.name),
    kem: {
      generate_keypair: operation("kem_generate_key_pair", "", pair),
      generate_keypair_from_seed: operation("kem_derive_key_pair", "secret_key", pair),
      encapsulate: operation("kem_encapsulate", "public_key", encapsulation),
      decapsulate: operation("kem_decapsulate", "ciphertext secret_key", "shared_secret"),
    },
    signature: {
      generate_keypair: operation("signature_generate_key_pair", "", pair),
      generate_keypair_from_seed: operation("signature_derive_key_pair", "secret_key", pair),
      sign: operation("signature_sign", "message secret_key", "signature"),
      verify: operation("signature_verify", "signature message public_key", null),
    },
    wrap: operation("key_wrap", "wrapping_key key_to_wrap", "wrapped_key"),
    unwrap: operation("key_unwrap", "wrapping_key wrapped_key", "key"),
    seal: operation("aead_seal", "key nonce aad plaintext", "ciphertext_with_tag"),
    open: operation("aead_open", "key nonce aad ciphertext_with_tag", "plaintext"),
    authenticate: operation("mac_authenticate", "key message", "tag"),
    verifyMac: operation("mac_verify", "tag key message", null),
    pbkdf2: derivation("kdf_derive_key", "password salt iterations output_length"),
    kmac: derivation("kmac256_derive", "key context customization output_length"),
    hash: operation("hash", "input", "digest"),
    affine: {inputs: [formatRequest[2].name], outputs: coordinates.map(field => field.name)},
    generateAgreement: { inputs: [], outputs: deriveAgreement.outputs },
    deriveAgreement,
    agreement: operation("key_agreement_derive_shared_secret", "public_key secret_key", "shared_secret"),
    normalize: {inputs: [normalize[1].name], outputs: ["normalized"]},
    formatKey: {inputs: [formatRequest[2].name], outputs: [bytes[0].name]},
  };
}

function emitter(key, lines, swift, id = key.toLowerCase()) {
  return function emit(action, shape, helper, extra, linked = true) {
    const dsa = key.startsWith("ML_DSA_");
    const testOnly = action === "encapsulate_derand";
    const symbol = "rm_crypto_" + id + "_" + action;
    const params = [];
    const args = [...extra];
    const pointers = [];
    if (shape.ffiSuite) {
      params.push("suite: u32");
      args.push("suite");
      pointers.push(["UInt32"]);
    } else if (shape.suite) {
      params.push("suite: i32");
      args.push("suite");
      pointers.push(["Int32"]);
    }
    function buffer(name, output) {
      params.push(name + ": " + (output ? "*mut" : "*const") + " u8", name + "_len: usize");
      const length = output && shape.groupOutput ? ", " + shape.lengthOut : "";
      args.push("(" + name + ", " + name + "_len" + length + ")");
      pointers.push(["Unsafe" + (output ? "Mutable" : "") + "Pointer<UInt8>?", "Int"]);
    }
    for (const field of shape.inputs) {
      if (shape.derived && field === "iterations") {
        params.push("iterations: u32");
        args.push("iterations");
        pointers.push(["UInt32"]);
        continue;
      }
      buffer(dsa && field === "secret_key" ? "secret_seed" : field, false);
    }
    for (const field of shape.outputs) {
      const name = field === "public_key" && key !== "BIP340_SCHNORR" ? "public" : field === "secret_key" && !shape.suite ? (dsa ? "secret_seed" : "secret") : field;
      buffer(shape.derived ? name : name === "value" ? "out" : name + "_out", true);
    }
    if (shape.lengthOut) {
      params.push(shape.lengthOut + ": *mut usize");
      if (!shape.groupOutput) args.push(shape.lengthOut);
      pointers.push(["UnsafeMutablePointer<" + (shape.swiftLength ?? "UInt") + ">?"]);
    }
    if (linked) {
      const name = nativeName(key) + (shape.suite ? "Suite" : "") + nativeName(action.toUpperCase());
      swift.push({symbol, name, slots: pointers});
    }
    lines.push("/// " + label(key) + " " + action.replaceAll("_", " ") + (testOnly ? " for conformance tests." : "."),
      ...(shape.derived ? ["/// The output length is both the writable capacity and the requested key length."] : []),
      ...(shape.ffiSuite ? ["/// Select HMAC-SHA-256 or HMAC-SHA-512 with its HMAC_SUITE constant.",
        "/// The tag buffer must hold the selected digest (32 or 64 bytes)."] : []),
      ...(shape.suite ? ["/// Select the parameter set with its protobuf SignatureAlgorithm value."] : []),
      "///", "/// # Safety", "/// Inputs must remain readable and initialized for their stated lengths.",
      "/// Outputs must be writable and disjoint from inputs and each other for the entire call.",
      ...(shape.lengthOut ? ["/// The length output must also be aligned, non-null and disjoint from all buffers."] : []),
      "/// The caller retains ownership and must wipe secret buffers after use.",
      "#[no_mangle]", ...(testOnly ? ['#[cfg(feature = "test-vectors")]'] : []), 'pub unsafe extern "C" fn ' + symbol + "(" + params.join(", ") + ") -> crate::status::CryptoStatus {",
      "crate::guard::ffi_guard(|| {",
      "// SAFETY: The caller guarantees valid disjoint buffers for this call.",
      "// Each pointer travels with its byte length and ownership stays with the caller.",
      "unsafe { crate::" + helper + "(" + args.join(", ") + ") }", "})", "}");
  };
}

function macBindings(document, views, files) {
  const macs = values(document, "MacAlgorithm");
  const lines = [...header];
  // These ABI selectors predate the wire identifiers. Resolve them by name,
  // never by the position or numeric value of a MacAlgorithm variant.
  const selectors = [];
  for (const digest of ["SHA256", "SHA512"]) {
    if (!macs.has("HMAC_" + digest)) throw new TypeError("missing ABI MAC algorithm");
    const key = "HMAC_" + digest;
    selectors.push("HMAC_SUITE_" + digest + " => Ok(MacAlgorithm::" + nativeName(key) + "),");
    lines.push("/// Native selector for " + label(key) + ".",
      "pub use crypto_core::contract_constants::ffi_suite::HMAC_SUITE_" + digest + ";");
  }
  lines.push("fn suite_from_u32(value: u32) -> Result<MacAlgorithm, CryptoStatus> {",
    "match value {", ...selectors, "_ => Err(CRYPTO_INVALID_ARGUMENT),", "}", "}");
  const emit = emitter("HMAC", lines, []);
  emit("authenticate", {...views.authenticate, ffiSuite: true}, "hmac::authenticate", [], false);
  const [tag, ...inputs] = views.verifyMac.inputs;
  emit("verify", {...views.verifyMac, inputs: [...inputs, tag], ffiSuite: true}, "hmac::verify_tag", [], false);
  files.set("hmac.rs", format(lines));
}

export function hashProfiles(document) {
  const algorithms = values(document, "HashAlgorithm");
  if (algorithms.size !== 7) throw new TypeError("incomplete native hash family");
  const profiles = [];
  for (const key of algorithms.keys()) {
    if (!/^(SHA2_(256|384|512)|SHA3_(224|256|384|512))$/u.test(key)) {
      throw new TypeError("unreviewed native hash");
    }
    const id = key.toLowerCase();
    const family = id.split("_")[0];
    const module = id.endsWith("_256") ? id : family;
    profiles.push({key, id, family, module, variant: nativeName(key),
      operation: id.endsWith("_256") ? "digest" : "digest_" + id});
  }
  return profiles;
}

function hashBindings(document, views, files) {
  const groups = new Map();
  for (const {key, module, id, family} of hashProfiles(document)) {
    const lines = groups.get(module) ?? [...header];
    const width = key + "_DIGEST_LEN";
    lines.push("/// " + label(key) + " digest length in bytes.",
      "pub use reallyme_crypto::" + family + "::" + key + "_DIGEST_LENGTH as " + width + ";");
    const emit = emitter(key, lines, []);
    emit("digest", {...views.hash, inputs: ["message"]}, "hash_buffers::digest::<_, " + width + ">",
      ["reallyme_crypto::operations::hash::" + id, "|value| value.as_bytes()"], false);
    groups.set(module, lines);
  }
  for (const [module, lines] of groups) files.set(module + ".rs", format(lines));
}

export function* slhOperations(views) {
  const signature = views.signature;
  for (const [action, shape] of Object.entries(signature)) {
    const derive = action === "generate_keypair_from_seed";
    const method = derive ? "derive_keypair" : action;
    // FIPS 205 supplies the protobuf secret_key as SK.seed || SK.prf || PK.seed.
    const inputs = derive ? ["sk_seed", "sk_prf", "pk_seed"] : shape.inputs.toReversed();
    yield {method, inputs, outputs: shape.outputs};
  }
}

function slhBindings(document, views, swift, files, lane) {
  const suites = values(document, "SignatureAlgorithm");
  if (!suites.has("SLH_DSA_SHA2_128S")) throw new TypeError("missing SLH-DSA suite");
  const lines = [...header];
  const emit = emitter("SLH_DSA", lines, swift);
  for (const {method, inputs, outputs} of slhOperations(views)) {
    emit(method, {suite: true, inputs, outputs}, "slh_dsa::slh_dsa_" + method, []);
  }
  for (const action of ["encode", "decode"]) {
    emit(action + "_public_key", {...views.formatKey, suite: true}, "slh_dsa::copy_public_key", [], false);
  }
  if (lane === "ffi") files.set("slh_dsa.rs", format(lines));
}

function compactCurveBindings(document, views, keys, swift, files, lane) {
  const signatures = values(document, "SignatureAlgorithm");
  const agreements = values(document, "KeyAgreementAlgorithm");
  if (!signatures.has("ED25519") || !signatures.has("ECDSA_SECP256K1_SHA256") || !agreements.has("X25519")) {
    throw new TypeError("incomplete native curves");
  }
  const signature = views.signature;
  for (const key of ["ED25519", "SECP256K1", "X25519"]) {
    if (!keys.has(key)) throw new TypeError("missing native key " + key);
    const id = key.toLowerCase();
    const lines = [...header];
    const emit = emitter(key, lines, swift);
    const ed = key === "ED25519";
    const algorithm = "crypto_core::Algorithm::" + nativeName(key);
    if (key === "X25519") {
      const pair = views.deriveAgreement;
      emit("generate_keypair", views.generateAgreement, "x25519::generate", [], false);
      emit("generate_keypair_from_seed", {...pair, inputs: ["seed"]}, "x25519::derive_keypair", [], false);
      emit("derive_shared_secret", {...views.agreement, inputs: views.agreement.inputs.toReversed()},
        "curve_buffers::derive_shared_secret", [algorithm], false);
    } else {
      emit("generate_keypair", signature.generate_keypair, "signature_buffers::generate_signing_keypair", [algorithm], ed);
      emit(ed ? "generate_keypair_from_seed" : "generate_keypair_from_secret_key",
        {...signature.generate_keypair_from_seed, inputs: [ed ? "seed" : "secret_key"]},
        "signature_buffers::generate_keypair_from_secret::<" + key + "_SECRET_KEY_LEN>", [algorithm], ed);
      emit("sign", {...signature.sign, inputs: [ed ? "secret" : "secret_key", "message"]},
        "signature_buffers::sign_message", [algorithm, key + "_SECRET_KEY_LEN"], ed);
      if (ed) {
        emit("verify", {...signature.verify, inputs: signature.verify.inputs.toReversed()},
          "signature_buffers::verify_signature", [algorithm, key + "_PUBLIC_KEY_LEN", key + "_SIGNATURE_LEN"]);
      } else {
        // Compact ECDSA checks signature length before accepting either SEC1 encoding.
        emit("verify", signature.verify, "secp256k1::verify_signature", [], false);
        emit("decompress_public_key", views.affine, "secp256k1::decompress", [], false);
      }
    }
    for (const action of ["encode", "decode"]) {
      emit(action + "_public_key", views.formatKey, "curve_buffers::convert_public_key",
        ["reallyme_crypto::operations::key_encoding::" + action + "_" + id + "_public_key"], ed && action === "decode");
    }
    if (lane === "ffi") files.set(id + ".rs", format(lines));
  }
}

// The C ABI and SDK adapters must agree on the reviewed pairing. P-521
// uses SHA-512, so the digest cannot be inferred from the scalar width.
export function primeSignatureProfiles(document) {
  const keys = values(document, "KeyAlgorithm");
  const signatures = values(document, "SignatureAlgorithm");
  const profiles = [["P256", "SHA256"], ["P384", "SHA384"], ["P521", "SHA512"]];
  for (const [key, hash] of profiles) {
    if (!keys.has(key) || !signatures.has("ECDSA_" + key + "_" + hash)) {
      throw new TypeError("incomplete native curve suite");
    }
  }
  return profiles;
}

function curveBindings(document, views, swift, files, lane) {
  const agreements = values(document, "KeyAgreementAlgorithm");
  for (const [key] of primeSignatureProfiles(document)) {
    if (!agreements.has(key + "_ECDH")) throw new TypeError("incomplete native curve suite");
    const module = key.toLowerCase();
    const lines = [...header];
    const emit = emitter(key, lines, swift);
    const algorithm = "crypto_core::Algorithm::" + key;
    for (const width of ["SECRET_KEY", "PUBLIC_KEY_COMPRESSED", "PUBLIC_KEY_UNCOMPRESSED", "SHARED_SECRET", "SIGNATURE_DER_MAX"]) {
      lines.push("/// " + label(key) + " " + width.toLowerCase().replaceAll("_", " ") + " length in bytes.",
        "pub use crypto_core::contract_constants::" + module + "::" + key + "_" + width + "_LEN;");
    }
    const signature = views.signature;
    emit("generate_keypair", signature.generate_keypair, "signature_buffers::generate_signing_keypair", [algorithm]);
    emit("generate_keypair_from_secret_key", signature.generate_keypair_from_seed,
      "signature_buffers::generate_keypair_from_secret::<" + key + "_SECRET_KEY_LEN>", [algorithm]);
    emit("sign_der_prehash", {...signature.sign, inputs: signature.sign.inputs.toReversed(), lengthOut: "signature_len_out"},
      "curve_buffers::sign_der_prehash", [algorithm, key + "_SECRET_KEY_LEN"]);
    emit("verify_der_prehash", signature.verify, "curve_buffers::verify_der_prehash",
      [algorithm, key + "_PUBLIC_KEY_COMPRESSED_LEN", key + "_PUBLIC_KEY_UNCOMPRESSED_LEN"]);
    emit("derive_shared_secret", {...views.agreement, inputs: views.agreement.inputs.toReversed()},
      "curve_buffers::derive_shared_secret", [algorithm], false);
    for (const action of ["compress", "decompress"]) {
      const input = views.formatKey.inputs[0] + (action === "compress" ? "_uncompressed" : "_compressed");
      emit(action + "_public_key", {...views.formatKey, inputs: [input]}, "curve_buffers::convert_public_key",
        ["reallyme_crypto::operations::key_encoding::" + action + "_" + module + "_public_key"], false);
    }
    if (key === "P256") {
      lines.push("/// Fixed-width P-256 JOSE signature length in bytes.",
        "pub use crypto_core::contract_constants::p256::P256_ECDSA_JOSE_SIGNATURE_LEN as P256_SIGNATURE_JOSE_LEN;");
      emit("normalize_ecdsa_der_low_s", {...views.normalize, lengthOut: "normalized_len_out"}, "curve_buffers::normalize_der", []);
      emit("normalize_ecdsa_jose_low_s", views.normalize, "curve_buffers::normalize_jose", []);
    }
    if (lane === "ffi") files.set(module + ".rs", format(lines));
  }
}
export function nativeBufferBindings(document, lane, registry = []) {
  if (lane !== "ffi" && lane !== "swift") throw new TypeError("unsupported native lane");
  const views = bufferProjections(document);
  const keys = values(document, "KeyAlgorithm");
  const files = new Map();
  const swift = [];
  for (const family of ["kem", "signature"]) {
    const suites = values(document, family === "kem" ? "KemAlgorithm" : "SignatureAlgorithm");
    const registered = [...suites.keys()].filter(key => /^(ML_KEM_|ML_DSA_|X_WING_)/u.test(key));
    if (registered.length !== (family === "kem" ? 4 : 3)) throw new TypeError("incomplete native lattice family");
    for (const key of registered) {
      const wing = key === "X_WING_768";
      const dsa = family === "signature";
      const supported = dsa ? /^ML_DSA_(44|65|87)$/u : /^(ML_KEM_(512|768|1024)|X_WING_768)$/u;
      if (!keys.has(key) || !supported.test(key)) {
        throw new TypeError("unreviewed native lattice suite");
      }
      const lines = [...header];
      const id = key.toLowerCase();
      const module = wing ? "x_wing" : id;
      const widths = dsa ? ["PUBLIC_KEY", "SECRET_SEED", "SIGNATURE"] :
        ["PUBLIC_KEY", "CIPHERTEXT", "SECRET_KEY", "SHARED_SECRET", wing ? "ENCAPS_SEED" : "ENCAPS_RANDOMNESS"];
      for (const width of widths) {
        const prefix = wing && !["PUBLIC_KEY", "CIPHERTEXT"].includes(width) ? "X_WING" : key;
        lines.push("/// " + label(key) + " " + width.toLowerCase().replaceAll("_", " ") + " length in bytes.",
          "pub use crypto_core::contract_constants::" + module + "::" + prefix + "_" + width + "_LEN;");
      }
      const emit = emitter(key, lines, swift);
      const algorithm = "crypto_core::Algorithm::" + nativeName(key);
      for (const [action, shape] of Object.entries(views[family])) {
        if (wing && action === "generate_keypair_from_seed") {
          // X-Wing derives just the public key. The caller already holds the seed.
          emit("generate_keypair_derand", {...shape, outputs: shape.outputs.slice(0, 1)}, "kem_buffers::derive_public", [algorithm]);
          continue;
        }
        const args = [algorithm];
        if (dsa && action === "sign") args.push(key + "_SECRET_SEED_LEN");
        if (dsa && action === "verify") args.push(key + "_PUBLIC_KEY_LEN", key + "_SIGNATURE_LEN");
        const generic = dsa && action === "generate_keypair_from_seed" ? "::<" + key + "_SECRET_SEED_LEN>" : "";
        // The C signing ABI takes the key before the message. Verification takes the signature last.
        const inputs = action === "sign" || action === "verify" ? shape.inputs.toReversed() : shape.inputs;
        const helper = generic ? "generate_keypair_from_secret" :
          dsa && action === "generate_keypair" ? "generate_signing_keypair" :
          dsa && action === "sign" ? "sign_message" :
          dsa && action === "verify" ? "verify_signature" :
          !dsa && action === "generate_keypair" ? "generate_kem_keypair" :
          !dsa && action === "encapsulate" ? "encapsulate_kem" : action;
        emit(action, {...shape, inputs}, family + "_buffers::" + helper + generic, args);
        if (action === "encapsulate") {
          emit("encapsulate_derand", {...shape, inputs: [...inputs, wing ? "seed" : "randomness"]},
            "kem_buffers::encapsulate_derand", args, false);
        }
      }
      for (const action of ["encode", "decode"]) {
        emit(action + "_public_key", views.formatKey, "key_buffers::copy_public_key",
          ["reallyme_crypto::operations::key_encoding::validate_" + id + "_public_key"], false);
      }
      if (lane === "ffi") files.set(module + ".rs", format(lines));
    }
  }
  const kdfs = values(document, "KdfAlgorithm");
  const pbkdf = [...header], kmac = [...header];
  for (const key of ["PBKDF2_HMAC_SHA256", "PBKDF2_HMAC_SHA512"]) {
    if (!kdfs.has(key)) throw new TypeError("missing PBKDF2 selector");
    const prf = nativeName(key.slice("PBKDF2_".length));
    emitter(key, pbkdf, swift)("derive_key", views.pbkdf2, "pbkdf2::derive_pbkdf2",
      ["reallyme_crypto::pbkdf2::Pbkdf2Prf::" + prf], false);
  }
  if (!kdfs.has("KMAC_256")) throw new TypeError("missing KMAC selector");
  emitter("KMAC256", kmac, swift)("derive", views.kmac, "kmac::derive_kmac", []);
  if (lane === "ffi") {
    for (const [path, source] of transportBindings(document).rust) files.set(path, source);
    files.set("pbkdf2.rs", format(pbkdf));
    files.set("kmac.rs", format(kmac));
  }
  const bip = [...header];
  const emit = emitter("BIP340_SCHNORR", bip, swift);
  const derive = views.signature.generate_keypair_from_seed;
  emit("derive_public_key", {...derive, outputs: derive.outputs.slice(0, 1)}, "bip340_schnorr::derive_public_key", []);
  const operations = bip340Operations(views);
  emit("sign", operations.sign, "bip340_schnorr::sign_message", []);
  emit("verify", operations.verify, "bip340_schnorr::verify_signature", []);
  const xOnly = operations.verify.inputs[2];
  for (const action of ["encode", "decode"]) {
    emit(action + "_public_key", {...views.formatKey, inputs: [xOnly]}, "curve_buffers::convert_public_key",
      ["reallyme_crypto::operations::key_encoding::" + action + "_bip340_schnorr_public_key"], false);
  }
  curveBindings(document, views, swift, files, lane);
  compactCurveBindings(document, views, keys, swift, files, lane);
  aeadBindings(document, views, swift, files, lane, emitter);
  slhBindings(document, views, swift, files, lane);
  if (lane === "ffi") {
    files.set("bip340_schnorr.rs", format(bip));
    const metadata = sdkDescriptor();
    files.set("status.rs", rustStatus(metadata));
    for (const [module, fields] of abiWidths(metadata)) {
      const lines = [...header];
      for (const {symbol, source} of fields) {
        lines.push("/// C ABI " + (source.endsWith("_ITERATIONS") ? "iteration limit." : "size in bytes."),
          "pub use crypto_core::contract_constants::" + module + "::" + source +
            (source === symbol ? "" : " as " + symbol) + ";");
      }
      files.set(module + "_widths.rs", format(lines));
    }
    files.set("constant_time.rs", compareAbi(document));
    jniBindings(document, views, files);
    const rng = [...header];
    const generate = emitter("CSPRNG", rng, swift);
    for (const key of views.random) {
      const fixed = key !== "GENERIC";
      const action = "generate_" + (fixed ? key.toLowerCase() : "bytes");
      const width = "CSPRNG_" + key + "_LEN";
      if (fixed) rng.push("/// Output size in bytes.", "pub use reallyme_crypto::csprng::" + key + "_LENGTH as " + width + ";");
      generate(action, {inputs: [], outputs: ["output"]}, fixed ? "csprng::generate_fixed::<_, " + width + ">" : "csprng::generate_bytes",
        fixed ? ["reallyme_crypto::operations::random::" + action, "|value| value.as_bytes()"] : [], false);
    }
    files.set("csprng.rs", format(rng));
    hashBindings(document, views, files);
    macBindings(document, views, files);
  }
  if (lane === "swift") return swiftBufferBindings(swift, registry);
  return files;
}
