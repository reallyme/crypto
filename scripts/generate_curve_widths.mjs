// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { bip340Facade } from "./generate_bip340_bindings.mjs";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { contract } from "./generate_dispatch_proofs.mjs";
import { bufferProjections } from "./generate_buffer_bindings.mjs";
import { nativeName, slhParameterSets, values } from "./generate_algorithm_views.mjs";
import { format, header } from "./generate_rust_views.mjs";
import { byteReader, renderWidths } from "./generate_sdk_widths.mjs";

function primeWidths(modules, curve) {
  const read = byteReader(modules, curve);
  const scalar = read(curve + "_SECRET_KEY_LEN");
  const compressed = read(curve + "_PUBLIC_KEY_COMPRESSED_LEN");
  const uncompressed = read(curve + "_PUBLIC_KEY_UNCOMPRESSED_LEN");
  const shared = read(curve + "_SHARED_SECRET_LEN");
  const capacity = read(curve + "_SIGNATURE_DER_MAX_LEN");
  // Compact signatures contain two fixed-width scalars. In DER each positive
  // INTEGER can need a sign byte, except P-521 has seven spare high bits.
  // Only its outer SEQUENCE needs a long-form length.
  const compact = 2 * scalar;
  const integer = scalar + (curve === "P521" ? 0 : 1);
  const sequence = 2 * (2 + integer);
  const canonical = sequence + (sequence < 128 ? 2 : 3);
  if (compressed !== scalar + 1 || uncompressed !== compact + 1 || shared !== scalar ||
      sequence > 255 || capacity < canonical ||
      (curve === "P256" && read("P256_ECDSA_JOSE_SIGNATURE_LEN") !== compact)) {
    throw new TypeError("inconsistent SEC1 or signature widths: " + curve);
  }
  return { scalar, compressed, uncompressed, shared, compact, canonical, capacity };
}

export function curveWidths(metadata, lane) {
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const widths = new Map();
  for (const curve of ["P256", "P384", "P521"]) {
    const size = primeWidths(modules, curve);
    for (const operation of ["ECDSA", "ECDH"]) {
      const prefix = curve + "_" + operation + "_";
      widths.set(prefix + "SECRET_KEY_LENGTH", size.scalar);
      widths.set(prefix + "COMPRESSED_PUBLIC_KEY_LENGTH", size.compressed);
    }
    widths.set(curve + "_ECDH_SHARED_SECRET_LENGTH", size.shared);
    widths.set(curve + "_ECDSA_UNCOMPRESSED_PUBLIC_KEY_LENGTH", size.uncompressed);
    widths.set(curve + "_ECDSA_COMPACT_SIGNATURE_LENGTH", size.compact);
    // Native adapters allocate the ABI capacity. The TS parser checks canonical DER.
    widths.set(curve + "_ECDSA_DER_SIGNATURE_MAX_LENGTH", lane === "typescript" ? size.canonical : size.capacity);
  }
  const ed = byteReader(modules, "ED25519");
  widths.set("ED25519_SECRET_KEY_LENGTH", ed("ED25519_SECRET_KEY_LEN"));
  widths.set("ED25519_PUBLIC_KEY_LENGTH", ed("PUBLIC_KEY_LENGTH"));
  widths.set("ED25519_SIGNATURE_LENGTH", ed("ED25519_SIGNATURE_LENGTH"));
  const x = byteReader(modules, "X25519");
  widths.set("X25519_SECRET_KEY_LENGTH", x("X25519_PRIVATE_KEY_LEN"));
  widths.set("X25519_PUBLIC_KEY_LENGTH", x("X25519_PUBLIC_KEY_LEN"));
  widths.set("X25519_SHARED_SECRET_LENGTH", x("X25519_SHARED_SECRET_LEN"));
  const k = byteReader(modules, "SECP256K1");
  widths.set("SECP256K1_SECRET_KEY_LENGTH", k("SECP256K1_SECRET_KEY_LEN"));
  widths.set("SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH", k("SECP256K1_PUBLIC_KEY_COMPRESSED_LEN"));
  widths.set("SECP256K1_SIGNATURE_LENGTH", k("SECP256K1_ECDSA_JOSE_SIGNATURE_LEN"));
  // libsecp256k1 reads scalars and writes compact signatures without
  // accepting buffer lengths. A mismatched descriptor is unsafe here.
  const uncompressed = k("SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LEN");
  if (widths.get("SECP256K1_SECRET_KEY_LENGTH") !== 32 ||
      widths.get("SECP256K1_SIGNATURE_LENGTH") !== 64 ||
      widths.get("SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH") !== 33 || uncompressed !== 65) {
    throw new TypeError("incompatible libsecp256k1 buffer widths");
  }
  if (lane === "swift") widths.set("SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LENGTH", uncompressed);
  return renderWidths("Curve", widths, lane);
}

export function secureEnclaveHandles(metadata) {
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const fields = modules.find(module => module.name === "p256")?.constants;
  const read = byteReader(modules, "P256");
  const prefix = name => {
    const field = fields?.find(item => item.name === name);
    if (field?.type !== "&[u8]" || field.unit !== "UNIT_BYTES" || !field.value) {
      throw new TypeError("missing Secure Enclave handle prefix");
    }
    return Buffer.from(field.value, "base64");
  };
  const agreement = prefix("SE_HANDLE_PREFIX");
  const signing = prefix("SE_SIGNING_HANDLE_PREFIX");
  // Prefix matching must not allow a signing handle to select an ECDH key.
  if (agreement.indexOf(signing) === 0 || signing.indexOf(agreement) === 0) {
    throw new TypeError("ambiguous Secure Enclave handle prefixes");
  }
  const namespace = prefix("SE_STORAGE_NAMESPACE");
  const agreementSuffix = prefix("SE_AGREEMENT_STORAGE_SUFFIX");
  const signingSuffix = prefix("SE_SIGNING_STORAGE_SUFFIX");
  if (agreementSuffix.indexOf(signingSuffix) === 0 || signingSuffix.indexOf(agreementSuffix) === 0) {
    throw new TypeError("ambiguous Secure Enclave storage purposes");
  }
  const minimum = read("SE_APPLICATION_TAG_MIN_LEN");
  const maximum = read("SE_APPLICATION_TAG_MAX_LEN");
  const referenceMax = read("SE_REFERENCE_TAG_MAX_LEN");
  if (referenceMax < minimum) throw new TypeError("invalid Secure Enclave reference range");
  const wrappedNamespace = [];
  let row = "    ";
  for (const byte of namespace) {
    const piece = byte + ",";
    if (row.length > 4 && row.length + 1 + piece.length > 100) {
      wrappedNamespace.push(row);
      row = "    " + piece;
    } else {
      row += (row.length > 4 ? " " : "") + piece;
    }
  }
  if (row.length > 4) wrappedNamespace.push(row);
  const lines = [...header, "", "extension ReallyMeP256SecureEnclaveEcdhKeyReference {",
    "  public static let minimumApplicationTagLength = " + minimum,
    "  public static let maximumApplicationTagLength = " + referenceMax,
    "  static let reservedStoragePrefix: [UInt8] = [", ...wrappedNamespace, "  ]", "}", ""];
  for (const [operation, handle, suffix, output] of [
    ["Ecdh", agreement, agreementSuffix, "sharedSecretLength = CurveWidths.p256EcdhSharedSecretLength"],
    ["Ecdsa", signing, signingSuffix, "signatureDerMaxLength = CurveWidths.p256EcdsaDerSignatureMaxLength"],
  ]) {
    lines.push("extension ReallyMeP256SecureEnclave" + operation + " {",
      "  public static let handlePrefix: [UInt8] = [" + handle.join(", ") + "]",
      "  public static let minTagLength = " + minimum, "  public static let maxTagLength = " + maximum,
      "  public static let compressedPublicKeyLength = CurveWidths.p256" + operation + "CompressedPublicKeyLength",
      "  public static let " + output,
      "  static let storageTagPrefix =",
      "    ReallyMeP256SecureEnclaveEcdhKeyReference.reservedStoragePrefix",
      "    + [" + suffix.join(", ") + "]", "}", "");
  }
  return lines.join("\n");
}

// Generate only the registered profile pairs. Combining the two selectors
// independently would permit biometric ECDH without passcode-bound storage.
export function secureEnclavePolicies(metadata) {
  const options = metadata.file.find(file => file.name === "reallyme/crypto/sdk/v1/selectors.proto")?.options;
  const message = metadata.file.find(file => file.name === "reallyme/crypto/v1/crypto.proto")
    ?.messageType.find(type => type.name === "ApplePlatformKeyPolicy");
  if (message?.field.length !== 2 || message.field.some((field, index) =>
    field.number !== index + 1 || field.type !== "TYPE_ENUM" || field.proto3Optional ||
    field.oneofIndex !== undefined || field.label !== "LABEL_OPTIONAL" ||
    field.name !== ["access_policy", "accessibility"][index] ||
    field.typeName !== ".reallyme.crypto.v1." + ["AppleSecureEnclaveAccessPolicy", "AppleKeychainAccessibility"][index])) {
    throw new TypeError("incompatible Apple key policy");
  }
  const lines = [...header, "// profiles: reallyme/crypto/sdk/v1/selectors.proto", "", "import Foundation", "import Security"];
  const descriptions = new Map([
    ["privateKeyUsage", "Allow private-key use while the device is unlocked."],
    ["userPresence", "Require user presence through biometrics or device passcode."],
    ["biometryAny", "Require any enrolled biometric."],
    ["biometryCurrentSet", "Invalidate the key when biometric enrollment changes."],
    ["backgroundWhenUnlocked", "Allow background key use while the device is unlocked."],
    ["biometryCurrentSetWhenPasscodeSet", "Require a passcode and the current biometric enrollment for every key use."],
  ]);
  const unlocked = "APPLE_KEYCHAIN_ACCESSIBILITY_WHEN_UNLOCKED_THIS_DEVICE_ONLY";
  const passcode = "APPLE_KEYCHAIN_ACCESSIBILITY_WHEN_PASSCODE_SET_THIS_DEVICE_ONLY";
  const controls = new Map([
    ["APPLE_SECURE_ENCLAVE_ACCESS_POLICY_PRIVATE_KEY_USAGE", "privateKeyUsage"],
    ["APPLE_SECURE_ENCLAVE_ACCESS_POLICY_USER_PRESENCE", "userPresence"],
    ["APPLE_SECURE_ENCLAVE_ACCESS_POLICY_BIOMETRY_ANY", "biometryAny"],
    ["APPLE_SECURE_ENCLAVE_ACCESS_POLICY_BIOMETRY_CURRENT_SET", "biometryCurrentSet"],
  ]);
  for (const operation of ["ecdsa", "ecdh"]) {
    const signing = operation === "ecdsa";
    const name = signing ? "ReallyMeSecureEnclaveAccessControl" : "ReallyMeSecureEnclaveEcdhAccessPolicy";
    const policies = options?.["[reallyme.crypto.sdk.v1.apple_" + operation + "_policy]"];
    const seen = new Set();
    const flags = [], storage = [];
    lines.push("", "/// Secure Enclave protection for non-exportable " + (operation === "ecdsa" ? "signing" : "key agreement") + " keys.",
      "public enum " + name + ": Sendable {");
    for (const {accessPolicy, accessibility} of policies ?? []) {
      const flag = controls.get(accessPolicy);
      const bound = !signing && flag === "biometryCurrentSet";
      if (!flag || seen.has(flag) || accessibility !== (bound ? passcode : unlocked) ||
          (!signing && !bound && flag !== "privateKeyUsage")) throw new TypeError("invalid Apple key profile");
      seen.add(flag);
      const variant = signing ? flag : bound ? "biometryCurrentSetWhenPasscodeSet" : "backgroundWhenUnlocked";
      const protection = bound ? "WhenPasscodeSet" : "WhenUnlocked";
      const mask = flag === "privateKeyUsage" ? "[.privateKeyUsage]" : "[.privateKeyUsage, ." + flag + "]";
      lines.push("  /// " + descriptions.get(variant), "  case " + variant);
      storage.push("    case ." + variant + ":", "      return kSecAttrAccessible" + protection + "ThisDeviceOnly");
      flags.push("    case ." + variant + ":", "      return " + mask);
    }
    if (seen.size !== (signing ? controls.size : 2)) throw new TypeError("incomplete Apple key profiles");
    lines.push("", "  var accessibility: CFString {", "    switch self {", ...storage, "    }", "  }",
      "", "  var accessControlFlags: SecAccessControlCreateFlags {", "    switch self {", ...flags, "    }", "  }", "}");
  }
  return [...lines, ""].join("\n");
}

export function sec1Bindings(document, metadata) {
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const algorithms = values(document, "KeyAlgorithm");
  const formats = values(document, "PublicKeyFormatOperation");
  if (!formats.has("COMPRESS") || !formats.has("DECOMPRESS")) {
    throw new TypeError("missing SEC1 conversion");
  }
  const lines = [...header, "", "use crate::contract_constants;"];
  for (const curve of ["P256", "P384", "P521", "SECP256K1"]) {
    if (!algorithms.has(curve)) throw new TypeError("missing SEC1 curve");
    const name = curve.toLowerCase();
    const compressed = curve + "_PUBLIC_KEY_COMPRESSED_LEN";
    const uncompressed = curve === "SECP256K1"
      ? "SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LEN" : curve + "_PUBLIC_KEY_UNCOMPRESSED_LEN";
    if (curve === "SECP256K1") {
      const read = byteReader(modules, curve);
      const scalar = read("SECP256K1_SECRET_KEY_LEN");
      if (read(compressed) !== scalar + 1 || read(uncompressed) !== 2 * scalar + 1) {
        throw new TypeError("inconsistent SEC1 widths: " + curve);
      }
    } else {
      primeWidths(modules, curve);
    }
    const path = "contract_constants::" + name + "::";
    lines.push("", "/// Check " + curve + " SEC1 shape only. The backend must still validate the point.",
      "pub fn " + name + "(encoded: &[u8]) -> bool {",
      "crate::sec1::has_standard_sec1_encoding(encoded, " + path + compressed + ", " + path + uncompressed + ",)", "}");
  }
  return format(lines);
}

// Both directions must retain the backend's point validation. The operation
// chooses the source and destination widths, never an untrusted SEC1 prefix.
export function sec1Provider(document, metadata, curve) {
  const key = curve.toUpperCase();
  if (!values(document, "KeyAlgorithm").has(key)) throw new TypeError("missing SEC1 provider");
  primeWidths(parseContractConstantsDescriptor(metadata).modules, key);
  const formats = values(document, "PublicKeyFormatOperation");
  const {formatKey} = bufferProjections(document);
  const [input] = formatKey.inputs;
  const lines = [...header];
  for (const operation of ["COMPRESS", "DECOMPRESS"]) {
    if (!formats.has(operation)) throw new TypeError("missing SEC1 conversion");
    const compress = operation === "COMPRESS";
    const width = compressed => key + "_PUBLIC_KEY_" + (compressed ? "COMPRESSED" : "UNCOMPRESSED") + "_LEN";
    const action = operation.toLowerCase();
    lines.push("/// Validate and " + action + " a P-" + key.slice(1) + " SEC1 public key.",
      "pub fn " + action + "_public_key(" + input + ": &[u8]) -> Result<Vec<u8>, CryptoError> {",
      "if " + input + ".len() != " + width(!compress) + " { return Err(CryptoError::PRIMITIVE_INVALID_KEY); }",
      "let point = parse_public_key(" + input + ")?.to_sec1_point(" + compress + ");",
      "export_point(point.as_bytes(), " + width(compress) + ")", "}");
  }
  lines.push("fn export_point(bytes: &[u8], width: usize) -> Result<Vec<u8>, CryptoError> {",
    "if bytes.len() != width { return Err(CryptoError::BACKEND_INTERNAL); }",
    "let mut output = Vec::new();",
    "output.try_reserve_exact(width).map_err(|_| CryptoError::BACKEND_INTERNAL)?;",
    "output.extend_from_slice(bytes); Ok(output) }");
  return format(lines);
}

// Pair each wire representation with its native parser. A borrowed projection
// lets the C ABI validate in place before publishing any bytes to the caller.
export function keyEncodingBindings(document) {
  const {formatKey, affine} = bufferProjections(document);
  const keys = values(document, "KeyAlgorithm");
  const lines = [...header];
  const input = formatKey.inputs[0];
  function bind(key, name, backend, description, result = "Vec<u8>") {
    if (!keys.has(key)) throw new TypeError("unregistered public key: " + key);
    const feature = key === "X_WING_768" ? "x-wing" : key.toLowerCase().replaceAll("_", "-");
    lines.push("", '#[cfg(feature = "' + feature + '")]', "/// " + description,
      "pub fn " + name + "(" + input + ": &[u8]) -> Result<" + result + ", CryptoError> {",
      (result === "&[u8]" ? "with_key_policy" : "convert_public_key") + "(|| " + backend + "(" + input + "))", "}");
  }
  for (const key of ["P256", "P384", "P521"]) {
    const id = key.toLowerCase();
    for (const action of ["compress", "decompress"]) {
      const operation = action + "_" + id;
      bind(key, operation + "_public_key", "crypto_" + id + "::" + action + "_public_key",
        "Validate and " + action + " a P-" + key.slice(1) + " SEC1 public key.");
    }
  }
  for (const key of ["ED25519", "X25519", "SECP256K1"]) {
    const id = key.toLowerCase();
    for (const action of ["encode", "decode"]) {
      const name = action + "_" + id + "_public_key";
      bind(key, name, "crypto_" + id + "::" + (key === "SECP256K1" ? name : action + "_public_key"),
        "Validate and " + action + " a " + id + " public key in canonical form.");
    }
  }
  for (const action of ["encode", "decode"]) {
    const name = action + "_bip340_schnorr_public_key";
    bind("SECP256K1", name, "crypto_secp256k1::" + name, "Validate and " + action + " a BIP-340 x-only key.");
  }
  bind("SECP256K1", "decompress_secp256k1_public_key", "crypto_secp256k1::decompress_secp256k1_public_key",
    "Return the validated secp256k1 point's affine coordinates.", "(" + affine.outputs.map(() => "Vec<u8>").join(", ") + ")");
  const lattice = [...keys.keys()].filter(key => /^ML_(KEM|DSA)_/u.test(key));
  if (lattice.length !== 6) throw new TypeError("unreviewed lattice key format");
  for (const key of lattice) {
    const id = key.toLowerCase();
    bind(key, "validate_" + id + "_public_key", "crypto_" + id + "::assert_public_key",
      "Borrow a " + key.replaceAll("_", "-") + " public key after provider validation.", "&[u8]");
  }
  bind("X_WING_768", "validate_x_wing_768_public_key", "x_wing_bytes",
    "Check X-Wing public key width only. Encapsulation performs its own key validation.", "&[u8]");
  slhParameterSets([...keys.keys()]);
  lines.push("", '#[cfg(feature = "slh-dsa")]', "/// Borrow a FIPS 205 public key at the selected suite width.",
    "pub fn validate_slh_dsa_public_key(algorithm: crypto_core::Algorithm, public_key: &[u8]) -> Result<&[u8], CryptoError> {",
    "with_key_policy(|| slh_dsa_bytes(algorithm, public_key))", "}");
  return new Map([["key_encoding.rs", format(lines)]]);
}

// The keypair, signing and agreement routes must select the same curve.
// Keep DER verification's native parameter order explicit because all
// three byte slices have identical Rust types.
export function primeFacades(document, metadata) {
  const {signature, agreement, generateAgreement, deriveAgreement} = bufferProjections(document);
  const keys = values(document, "KeyAlgorithm");
  const ecdh = values(document, "KeyAgreementAlgorithm");
  const signatures = values(document, "SignatureAlgorithm");
  const modules = parseContractConstantsDescriptor(metadata).modules;
  const files = new Map();
  const curves = [
    ["ED25519", "Ed25519", "ED25519", null, "ED25519_SEED_LENGTH"],
    ["X25519", "X25519", null, "X25519", "X25519_PRIVATE_KEY_LEN"],
    ["SECP256K1", "Secp256k1", "ECDSA_SECP256K1_SHA256", null, "SECP256K1_SECRET_KEY_LEN"],
  ];
  for (const [key, hash] of [["P256", "SHA256"], ["P384", "SHA384"], ["P521", "SHA512"]]) {
    curves.push([key, key, "ECDSA_" + key + "_" + hash, key + "_ECDH", key + "_SECRET_KEY_LEN"]);
  }
  for (const [key, variant, signing, exchange, width] of curves) {
    const nist = /^P[0-9]+$/u.test(key);
    const seeded = key === "ED25519" || key === "X25519";
    if (!keys.has(key) || (signing && !signatures.has(signing)) || (exchange && !ecdh.has(exchange)) ||
        (nist && [...signatures.keys()].filter(name => name.startsWith("ECDSA_" + key + "_")).length !== 1)) {
      throw new TypeError("incompatible ECDSA or ECDH selection or missing curve selector " + key);
    }
    const id = key.toLowerCase();
    const algorithm = "Algorithm::" + variant;
    const name = nist ? "P-" + key.slice(1) : variant;
    const owner = signing ? "signature" : "key_agreement";
    const lines = [...header];
    if (seeded) {
      const size = byteReader(modules, key)(width);
      if (size !== 32) throw new TypeError("invalid fixed seed width for " + key);
      lines.push("const " + width + ": usize = " + size + ";");
    }
    const shapes = signing ? [signature.generate_keypair, signature.generate_keypair_from_seed] :
      [generateAgreement, deriveAgreement];
    for (const [index, shape] of shapes.entries()) {
      const derive = index === 1;
      const fields = shape.inputs.map(field => seeded && field === "secret_key" ? "seed" : field);
      const inputs = fields.map(field => field + ": &[u8; " + width + "]");
      const method = derive ? "derive_key_pair" : "generate_key_pair";
      const suffix = seeded ? "_from_seed" : "_from_secret_key";
      lines.push("/// " + (derive ? "Reconstruct" : "Generate") + (seeded ? " an " : " a ") + name + (nist ? " ECDSA" : "") + " keypair.",
        "pub fn generate_" + id + "_keypair" + (derive ? suffix : "") +
          "(" + inputs.join(", ") + ") -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {",
        "crate::operations::" + owner + "::" + method + "(" + [algorithm, ...fields].join(", ") + ")",
        ".map(|pair| (" + shape.outputs.map(field => "pair." + field).join(", ") + ")) }");
    }
    function route(method, shape, parameters, args, result, description) {
      for (const order of [parameters, args]) {
        if ([...order].sort().join() !== [...shape.inputs].sort().join()) throw new TypeError("invalid " + method + " parameters");
      }
      const shared = method === "derive_shared_secret";
      const owner = shared ? "key_agreement" : "signature";
      const suffix = nist && !shared ? "_" + signing.split("_").at(-1).toLowerCase() + "_message_der" : "";
      const policy = key === "P256" && method === "verify" ? "_interoperable" : "";
      const fn = shared ? "derive_" + id + "_shared_secret" : key === "P384" ? method : method + "_" + id + suffix + policy;
      lines.push("/// " + description,
        "pub fn " + fn + "(" + parameters.map(field => field + ": &[u8]").join(", ") + ") -> Result<" + result + ", CryptoError> {",
        "crate::operations::" + owner + "::" + method + "(" + [algorithm, ...args].join(", ") + ") }");
    }
    const sign = ["secret_key", "message"];
    const verify = ["public_key", "message", "signature"];
    const agree = ["secret_key", "public_key"];
    if (signing) {
      const hash = signing.split("_").at(-1);
      const profile = nist ? name + " ECDSA/SHA-" + hash.slice(3) : name;
      const encoding = nist ? "DER" : key === "ED25519" ? "detached" : "compact ECDSA";
      route("sign", signature.sign, sign, sign, "Vec<u8>",
        "Sign the original message using " + profile + (nist ? " and return DER. The provider hashes once." : " and return a " + encoding + " signature."));
      const order = key === "P384" || key === "ED25519" ? verify : signature.verify.inputs;
      route("verify", signature.verify, order, verify, "()",
        "Verify a " + encoding + " " + profile + " signature over the original message.");
    }
    if (exchange) {
      route("derive_shared_secret", agreement, agree, agree, "Zeroizing<Vec<u8>>",
        "Derive the raw " + name + " ECDH shared secret in a clearing owner.");
    }
    if (key === "SECP256K1") lines.push(...bip340Facade(signature));
    files.set(id + "_facade.rs", format(lines));
  }
  return files;
}

// Code bytes are separate from protobuf ordinals. Restrict the hardware set
// even if the portable schema gains software or other platforms' providers.
function androidHandleEnum(document, type, rows, field, allowed) {
  const symbols = values(document, type);
  const remaining = new Map(allowed.map(name => [symbols.get(name), name]));
  const codes = new Set();
  const entries = [];
  for (const row of rows) {
    const name = remaining.get(row[field]);
    if (!name || !row[field] || !Number.isInteger(row.code) || row.code < 1 || row.code > 127 || codes.has(row.code)) {
      throw new TypeError("invalid Android handle member");
    }
    remaining.delete(row[field]);
    codes.add(row.code);
    entries.push([name.replace("TRUSTED_EXECUTION_ENVIRONMENT", "TRUSTED_ENVIRONMENT"), row.code]);
  }
  if (remaining.size) throw new TypeError("missing Android handle member");
  const model = "ReallyMeAndroid" + type;
  return ["public enum class " + model + "(internal val handleCode: Byte) {",
    ...entries.map(([name, code]) => "    " + name + "(" + code + "),"), "}", "",
    "internal fun " + (field === "purpose" ? "purpose" : "securityLevel") + "FromCode(code: Byte): " + model + " =",
    "    " + model + ".entries.firstOrNull { it.handleCode == code }",
    "        ?: throw ReallyMeCryptoException.InvalidInput()", ""];
}

export function androidKeystore(document, metadata) {
  const file = metadata.file.find(item => item.name === "reallyme/crypto/sdk/v1/android.proto");
  const profile = file.options["[reallyme.crypto.sdk.v1.android_keystore]"];
  const size = primeWidths(parseContractConstantsDescriptor(metadata).modules, "P256");
  const limits = {
    MIN_APPLICATION_TAG_LENGTH: profile.minApplicationTagLength,
    MAX_APPLICATION_TAG_LENGTH: profile.maxApplicationTagLength,
    MIN_ATTESTATION_CHALLENGE_LENGTH: profile.minAttestationChallengeLength,
    MAX_ATTESTATION_CHALLENGE_LENGTH: profile.maxAttestationChallengeLength,
    MAX_AUTHENTICATION_TIMEOUT_SECONDS: profile.maxAuthenticationTimeoutSeconds,
    COMPRESSED_PUBLIC_KEY_LENGTH: size.compressed,
    SHARED_SECRET_LENGTH: size.shared,
    SIGNATURE_DER_MAX_LENGTH: size.canonical,
  };
  if (Object.values(limits).some(value => !Number.isSafeInteger(value) || value <= 0 || value > 0x7fffffff) ||
      profile.minApplicationTagLength > profile.maxApplicationTagLength ||
      profile.minAttestationChallengeLength > profile.maxAttestationChallengeLength) {
    throw new TypeError("invalid Android key limits");
  }
  return [...header, "// profiles: reallyme/crypto/sdk/v1/android.proto", "", "package me.really.crypto", "",
    ...androidHandleEnum(document, "PlatformKeyPurpose", profile.purposes, "purpose", ["SIGNING", "KEY_AGREEMENT"]),
    ...androidHandleEnum(document, "PlatformKeySecurityLevel", profile.levels, "level",
      ["TRUSTED_EXECUTION_ENVIRONMENT", "STRONGBOX"]),
    "public object ReallyMeAndroidKeyLimits {",
    ...Object.entries(limits).map(([key, value]) => "    public const val " + key + ": Int = " + value),
    "}", ""].join("\n");
}

// The raw verifier flattens the public key, but keeps the message/prehash
// oneof intact. A digest must never be routed through the message hash path.
export function ecdsaSigningInput(document) {
  const read = contract(document);
  read("EcdsaMessageInput", "hash:.reallyme.crypto.v1.HashAlgorithm message");
  const prehash = read("EcdsaPrehashInput", "hash:.reallyme.crypto.v1.HashAlgorithm digest");
  const [encoding] = read("EcdsaSignOptions", "encoding:.reallyme.crypto.v1.EcdsaEncoding");
  const input = document.file.filter(f => f.package === "reallyme.crypto.v1")
    .flatMap(f => f.messageType ?? []).find(m => m.name === "CryptoEcdsaInput");
  if (input?.oneofDecl?.length !== 1 || input.oneofDecl[0].name !== "input" || input.field?.length !== 2 ||
      !["message", "prehash"].every((name, i) => input.field.some(f => f.name === name && f.number === i + 1 &&
        f.type === "TYPE_MESSAGE" && f.oneofIndex === 0 && !f.proto3Optional && f.label === "LABEL_OPTIONAL" &&
        f.typeName === ".reallyme.crypto.v1.CryptoEcdsa" + nativeName(name.toUpperCase()) + "Input"))) {
    throw new TypeError("invalid ECDSA input selector");
  }
  return [...prehash, encoding];
}

export function ecdsaVerification(document) {
  ecdsaSigningInput(document);
  const read = contract(document);
  const key = read("EcdsaPublicKey", "curve:EcdsaCurveIdentifier sec1");
  const validation = read("EcdsaPublicKeyValidationRequest", "curve:EcdsaCurveIdentifier public_key_sec1");
  const verify = read("EcdsaVerifyRequest", "public_key:EcdsaPublicKey input:EcdsaInput signature options:EcdsaSignOptions");
  read("NativeVerificationResult", "status:VerificationStatus");
  const types = {curve: "EcdsaCurve", input: "EcdsaInput<'_>", options: "EcdsaEncoding"};
  const parameters = fields => fields.map(f => f.type === "TYPE_BYTES" ? "&[u8]" : types[f.name]).join(", ");
  return format([...header,
    "type VerificationResult = Result<(), CryptoError>;",
    "const _: fn(" + parameters(validation) + ") -> VerificationResult = self::validate_public_key;",
    "const _: fn(" + parameters([...key, ...verify.slice(1)]) + ") -> VerificationResult = self::verify;",
  ]);
}

// Private curve marker types satisfy RustCrypto's `scalar_impls!` macro
// visibility constraint while staying unexported behind a private module.
export function curveMarkerTypes(document) {
  const curves = values(document, "EcdsaCurve");
  const groups = values(document, "PrimeGroup");
  const lines = [...header];
  for (const [id, name, legacyOnly] of [
    ["BRAINPOOL_P320R1", "BrainpoolP320r1", false],
    ["BRAINPOOL_P512R1", "BrainpoolP512r1", false],
    ["BRAINPOOL_P192R1", "BrainpoolP192r1", true],
    ["BRAINPOOL_P224R1", "BrainpoolP224r1", true],
    ["NIST_P192", "NistP192", true],
  ]) {
    if (!groups.has(id) || (!legacyOnly && !curves.has(id))) {
      throw new TypeError("missing curve marker selector " + id);
    }
    if (legacyOnly) lines.push('#[cfg(feature = "prime-groups")]');
    lines.push("#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]",
      "pub struct " + name + ";");
  }
  return format(lines);
}
