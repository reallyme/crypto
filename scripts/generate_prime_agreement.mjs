// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { bufferProjections, primeSignatureProfiles } from "./generate_buffer_bindings.mjs";
import { values } from "./generate_algorithm_views.mjs";
import { kotlinMethod } from "./generate_value_adapters.mjs";
import { format, header } from "./generate_rust_views.mjs";
import { message } from "./generate_argon_views.mjs";

// Only curves with both a key selector and a reviewed native provider may
// project compressed SEC1 operations. bufferProjections checks field order.
export function primeAgreementBindings(document, lane) {
  const { agreement, deriveAgreement } = bufferProjections(document);
  const fields = agreement.inputs.map(name => name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
  const keys = values(document, "KeyAlgorithm");
  const selectors = values(document, "KeyAgreementAlgorithm");
  const swift = lane === "swift";
  const parameters = fields.map(name => name + (swift ? ": [UInt8]" : ": ByteArray")).join(", ");
  const argumentsList = fields.join(", ");
  const files = new Map();
  const curves = ["P256", "P384", "P521"];
  const names = curves.flatMap(curve => ["SECRET_KEY", "COMPRESSED_PUBLIC_KEY", "SHARED_SECRET"]
    .map(kind => "  " + curve + "_ECDH_" + kind + "_LENGTH,"));
  const ts = [...header, "", 'import { ' + curves.join(", ").toLowerCase() + ' } from "@noble/curves/nist.js";',
    'import { bindPrimeAgreement } from "../primeAgreement.js";', "import {", ...names, '} from "./curveWidths.js";',
    'import type { ReallyMeKeyAgreementKeyPair } from "./sdk-models.js";', "",
    "type PrimeAgreement = Readonly<{", "  generateKeyPair: () => ReallyMeKeyAgreementKeyPair;",
    "  deriveKeyPair: (" + deriveAgreement.inputs.map(field => field.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()) +
      ": Uint8Array").join(", ") + ") => ReallyMeKeyAgreementKeyPair;",
    "  derivePublicKey: (secretKey: Uint8Array) => Uint8Array;",
    "  deriveSharedSecret: (" + fields.map(field => field + ": Uint8Array").join(", ") + ") => Uint8Array;", "}>;"];
  for (const curve of swift ? [...curves, "X25519"] : curves) {
    const montgomery = curve === "X25519";
    const selector = montgomery ? curve : curve + "_ECDH";
    if (!keys.has(curve) || !selectors.has(selector)) {
      throw new TypeError("missing prime key agreement selector: " + curve);
    }
    if (lane === "typescript") {
      const prefix = curve + "_ECDH_";
      const provider = curve.toLowerCase() + "Agreement";
      ts.push("", "const " + provider + " = bindPrimeAgreement(" + curve.toLowerCase() + ", {",
        "  secret: " + prefix + "SECRET_KEY_LENGTH,", "  compressed: " + prefix + "COMPRESSED_PUBLIC_KEY_LENGTH,",
        "  shared: " + prefix + "SHARED_SECRET_LENGTH,", "});", "",
        "/** Raw ECDH x-coordinate. Apply a protocol-specific KDF before use. */",
        "export const ReallyMe" + curve + "Ecdh: PrimeAgreement = {",
        ...projectMethods(provider, ["generateKeyPair", "deriveKeyPair", "derivePublicKey", "deriveSharedSecret"]), "};");
      continue;
    }
    const owner = montgomery ? curve : curve + "Ecdh";
    const width = montgomery ? "x25519" : curve.toLowerCase() + "Ecdh";
    const publicLength = montgomery ? "publicKeyLength" : "compressedPublicKeyLength";
    const representation = montgomery ? "rawRepresentation" : "compressedRepresentation";
    const suite = montgomery ? "Curve25519" : curve;
    const description = montgomery ? "X25519 over raw keys." : "P-" + curve.slice(1) + " ECDH over compressed SEC1 keys.";
    const source = swift ? `import CryptoKit

/// ${description} Bind the raw agreement bytes
/// to the protocol and party context with a labelled KDF before use.
public enum ReallyMe${owner} {
  public static let secretKeyLength = CurveWidths.${width}SecretKeyLength
  public static let ${publicLength} = CurveWidths.${width}${montgomery ? "Public" : "CompressedPublic"}KeyLength
  public static let sharedSecretLength = CurveWidths.${width}SharedSecretLength

  public static func generateKeyPair() throws(ReallyMeCryptoError) -> (
    publicKey: [UInt8], secretKey: [UInt8]
  ) {
    let privateKey = ${suite}.KeyAgreement.PrivateKey()
    return (
      publicKey: Array(privateKey.publicKey.${representation}),
      secretKey: Array(privateKey.rawRepresentation)
    )
  }

  public static func deriveKeyPair(secretKey: [UInt8]) throws(ReallyMeCryptoError) -> (
    publicKey: [UInt8], secretKey: [UInt8]
  ) {
    (
      publicKey: try derivePublicKey(secretKey: secretKey),
      secretKey: secretKey
    )
  }

  public static func derivePublicKey(secretKey: [UInt8]) throws(ReallyMeCryptoError) -> [UInt8] {
    guard secretKey.count == secretKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    do {
      let privateKey = try ${suite}.KeyAgreement.PrivateKey(rawRepresentation: secretKey)
      return Array(privateKey.publicKey.${representation})
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  public static func deriveSharedSecret(${parameters})
    throws(ReallyMeCryptoError) -> [UInt8]
  {
    guard publicKey.count == ${publicLength},
      secretKey.count == secretKeyLength
    else {
      throw ReallyMeCryptoError.invalidInput
    }
    return try PrimeAgreement.${montgomery ? "x25519SharedSecret" : "sharedSecret"}(length: sharedSecretLength) {
      let privateKey = try ${suite}.KeyAgreement.PrivateKey(rawRepresentation: secretKey)
      let peer = try ${suite}.KeyAgreement.PublicKey(${representation}: publicKey)
      return try privateKey.sharedSecretFromKeyAgreement(with: peer)
    }
  }
}
` : `package me.really.crypto

/**
 * Raw P-${curve.slice(1)} ECDH through the Rust operation owner.
 *
 * The boundary accepts compressed SEC1 peer keys and returns the fixed-width
 * x-coordinate. Protocols must bind their own context through a labelled KDF.
 * Missing Rust providers fail closed; scalar arithmetic never runs in the JVM.
 */
public object ReallyMe${curve}Ecdh {
    public const val SECRET_KEY_LENGTH: Int = CurveWidths.${curve}_ECDH_SECRET_KEY_LENGTH
    public const val COMPRESSED_PUBLIC_KEY_LENGTH: Int = CurveWidths.${curve}_ECDH_COMPRESSED_PUBLIC_KEY_LENGTH
    public const val SHARED_SECRET_LENGTH: Int = CurveWidths.${curve}_ECDH_SHARED_SECRET_LENGTH
    private val ALGORITHM: ReallyMeKeyAgreementAlgorithm = ReallyMeKeyAgreementAlgorithm.${curve}_ECDH

    public fun generateKeyPair(): Pair<ByteArray, ByteArray> = ReallyMeRustKeyAgreement.generateKeyPair(ALGORITHM)

    public fun deriveKeyPair(secretKey: ByteArray): Pair<ByteArray, ByteArray> =
        deriveOwnedKeyPair(secretKey, SECRET_KEY_LENGTH, ::derivePublicKey)

    public fun derivePublicKey(secretKey: ByteArray): ByteArray =
        ReallyMeRustKeyAgreement.derivePublicKey(ALGORITHM, secretKey)

    public fun deriveSharedSecret(${parameters}): ByteArray =
        ReallyMeRustKeyAgreement.deriveSharedSecret(ALGORITHM, ${argumentsList})
}
`;
    files.set(owner + (swift ? ".swift" : ".kt"), header.join("\n") + "\n\n" + source);
  }
  if (lane === "typescript") return new Map([["primeAgreement.ts", ts.join("\n") + "\n"]]);
  if (!swift) {
    if (!keys.has("X25519") || !selectors.has("X25519")) throw new TypeError("missing X25519 selector");
    files.set("X25519Api.kt", [...header, "", "package me.really.crypto", "",
      "/** X25519 returns raw agreement bytes. Bind the protocol transcript in a KDF before use. */",
      "public object ReallyMeX25519 {",
      ...["SECRET_KEY", "PUBLIC_KEY", "SHARED_SECRET"].map(kind =>
        "    public const val " + kind + "_LENGTH: Int = CurveWidths.X25519_" + kind + "_LENGTH"),
      "", ...kotlinMethod("generateKeyPair", [], "Pair<ByteArray, ByteArray>", ["X25519Provider.generateKeyPair()"]),
      "", ...kotlinMethod("deriveKeyPair", ["secretKey: ByteArray"], "Pair<ByteArray, ByteArray>",
        ["deriveOwnedKeyPair(secretKey, SECRET_KEY_LENGTH, ::derivePublicKey)"]),
      "", ...kotlinMethod("derivePublicKey", ["secretKey: ByteArray"], "ByteArray", ["X25519Provider.derivePublicKey(secretKey)"]),
      "", ...kotlinMethod("deriveSharedSecret", fields.map(name => name + ": ByteArray"), "ByteArray",
        ["X25519Provider.deriveSharedSecret(" + argumentsList + ")"]), "}", ""].join("\n"));
    const branches = curves.map(curve => `        ReallyMeKeyAgreementAlgorithm.${curve}_ECDH ->
            PrimeAgreementSizes(
                ReallyMe${curve}Ecdh.COMPRESSED_PUBLIC_KEY_LENGTH,
                ReallyMe${curve}Ecdh.SECRET_KEY_LENGTH,
                ReallyMe${curve}Ecdh.SHARED_SECRET_LENGTH,
            )`);
    files.set("PrimeAgreementSizes.kt", [...header, "", "package me.really.crypto", "",
      "internal class PrimeAgreementSizes(val publicLength: Int, val secretLength: Int, val sharedLength: Int)", "",
      "internal fun ReallyMeKeyAgreementAlgorithm.primeAgreementSizes(): PrimeAgreementSizes =",
      "    when (this) {", ...branches,
      "        ReallyMeKeyAgreementAlgorithm.X25519 -> throw ReallyMeCryptoException.UnsupportedAlgorithm()",
      "    }", ""].join("\n"));
  }
  return files;
}

// All three providers share the operation shape. Pair each message hash
// with its RFC 6979 digest directly from the reviewed signature selector.
// JOSE is the P-256 fixed-width representation. A new wire encoding needs a
// reviewed normalization implementation before any SDK can advertise it.
function normalizationFormats(document) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  message(files, "CryptoP256SignatureNormalizeRequest", "encoding:EcdsaEncoding signature:BYTES");
  message(files, "CryptoNativeSignatureResult", "signature:BYTES");
  const encodings = values(document, "EcdsaEncoding");
  if (encodings.size !== 2 || !encodings.has("DER") || !encodings.has("FIXED_WIDTH")) {
    throw new TypeError("unreviewed P-256 normalization encoding");
  }
  return [...encodings.keys()].map(key => key === "DER" ? "Der" : "Jose");
}

export function primeSignatureBindings(document, lane) {
  const formats = normalizationFormats(document);
  const {signature, normalize} = bufferProjections(document);
  if (lane === "typescript") return typescriptSignature(document, signature, normalize, formats);
  const files = new Map();
  const pair = "Pair<ByteArray, ByteArray>";
  const method = (name, view, result) => {
    const args = view.inputs.map(field => field.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
    const params = args.map(key => key + ": ByteArray");
    const call = "provider." + name + "(" + args.join(", ") + ")";
    return result ? kotlinMethod(name, params, result, [call]) :
      ["    public fun " + name + "(" + params.join(", ") + ") {", "        " + call, "    }"];
  };
  for (const [curve, hash] of primeSignatureProfiles(document)) {
    if (lane === "swift") {
      files.set(curve + "Ecdsa.swift", swiftSignature(curve, hash, signature, normalize, formats));
      continue;
    }
    const widths = ["SECRET_KEY_LENGTH", "COMPRESSED_PUBLIC_KEY_LENGTH", "UNCOMPRESSED_PUBLIC_KEY_LENGTH"];
    const extra = [];
    if (curve === "P256") {
      widths.push("DER_SIGNATURE_MAX_LENGTH");
      extra.push("    public const val JOSE_SIGNATURE_LENGTH: Int = CurveWidths.P256_ECDSA_COMPACT_SIGNATURE_LENGTH");
    }
    const bits = curve.slice(1);
    const lines = [...header, "", "package me.really.crypto", "", "import org.bouncycastle.crypto.digests." + hash + "Digest", "",
      "/** Deterministic P-" + bits + " ECDSA with SHA-" + hash.slice(3) + " and canonical DER signatures. */",
      "public object ReallyMe" + curve + "Ecdsa {",
      ...widths.map(id => "    public const val " + id + ": Int = CurveWidths." + curve + "_ECDSA_" + id),
      ...extra, "", "    private val provider =", "        PrimeEcdsa(",
      '            curveName = "secp' + bits + 'r1",',
      "            secretLength = SECRET_KEY_LENGTH,", "            compressedLength = COMPRESSED_PUBLIC_KEY_LENGTH,",
      "            uncompressedLength = UNCOMPRESSED_PUBLIC_KEY_LENGTH,",
      "            maxDerLength = CurveWidths." + curve + "_ECDSA_DER_SIGNATURE_MAX_LENGTH,",
      "            hash = ReallyMeDigest::" + hash.toLowerCase() + ",",
      "            nonceDigest = ::" + hash + "Digest,", "        )", "",
      ...method("generateKeyPair", signature.generate_keypair, pair), "",
      "    internal fun generateKeyPair(random: java.security.SecureRandom): Pair<ByteArray, ByteArray> =",
      "        provider.generateKeyPair(random)", "",
      ...method("deriveKeyPair", signature.generate_keypair_from_seed, pair), "",
      ...method("derivePublicKey", signature.generate_keypair_from_seed, "ByteArray"), "",
      ...method("sign", signature.sign, "ByteArray"), "",
      ...method("verify", signature.verify)];
    if (curve === "P256") {
      for (const encoding of formats) {
        lines.push("", "    /** Normalize a canonical " + encoding.toUpperCase() + " signature without verifying authenticity. */",
          ...method("normalize" + encoding + "SignatureLowS", normalize, "ByteArray"));
      }
    }
    files.set(curve + "Ecdsa.kt", [...lines, "}", ""].join("\n"));
  }
  return files;
}


function swiftSignature(curve, hash, signature, normalize, formats) {
  const width = "CurveWidths." + curve.toLowerCase() + "Ecdsa";
  const load = "try library.load" + curve;
  const lines = [...header, "", "/// Deterministic DER signatures over SHA-" + hash.slice(3) + " through the Rust C ABI.",
    "public struct ReallyMeRustCAbi" + curve + "Ecdsa: Sendable {", "  private let provider: PrimeSignatureProvider"];
  if (curve === "P256") lines.push("  private let normalization: P256SignatureNormalization");
  lines.push("", "  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {",
    "    provider = PrimeSignatureProvider(",
    "      secretLength: " + width + "SecretKeyLength,",
    "      compressedLength: " + width + "CompressedPublicKeyLength,",
    "      uncompressedLength: " + width + "UncompressedPublicKeyLength,",
    "      maximumDerLength: " + width + "DerSignatureMaxLength,",
    "      generateKeyPairFunction: " + load + "GenerateKeyPair(),",
    "      generateKeyPairFromSecretKeyFunction: " + load + "GenerateKeyPairFromSecretKey(),",
    "      signFunction: " + load + "SignDerPrehash(),",
    "      verifyFunction: " + load + "VerifyDerPrehash()", "    )");
  if (curve === "P256") lines.push("    normalization = P256SignatureNormalization(",
    "      normalizeFunction: " + load + "NormalizeEcdsaDerLowS(),",
    "      normalizeJoseFunction: " + load + "NormalizeEcdsaJoseLowS()", "    )");
  lines.push("  }");
  function bind(name, projection, result, normalizing = false) {
    const args = projection.inputs.map(field => field.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
    const params = args.map(arg => (normalizing ? "_ " : "") + arg + ": [UInt8]").join(", ");
    const values = args.map(arg => normalizing ? arg : arg + ": " + arg).join(", ");
    const owner = normalizing ? "normalization" : "provider";
    lines.push("");
    if (normalizing) lines.push("  /// Normalize a canonical signature without verifying authenticity.");
    lines.push("  public func " + name + "(" + params + ")",
      "    throws(ReallyMeCryptoError)" + (result ? " -> " + result : ""), "  {",
      "    try " + owner + "." + name + "(" + values + ")", "  }");
  }
  bind("generateKeyPair", signature.generate_keypair, "ReallyMeSignatureKeyPair");
  bind("deriveKeyPair", signature.generate_keypair_from_seed, "ReallyMeSignatureKeyPair");
  bind("sign", signature.sign, "[UInt8]");
  bind("verify", signature.verify);
  if (curve === "P256") {
    for (const format of formats) bind("normalize" + format + "SignatureLowS", normalize, "[UInt8]", true);
    const [input] = normalize.inputs;
    lines.push("}", "", "/// Canonicalize platform or HSM signatures before use.",
      "/// This does not authenticate the signature. Verify it against the original message.",
      "public enum ReallyMeP256EcdsaSignature {");
    for (const format of formats) {
      const description = format === "Der" ? "canonical DER" : "fixed-width JOSE `r || s`";
      lines.push("  /// Return the low-S representation of a " + description + " signature.",
        "  public static func normalize" + format + "LowS(_ " + input + ": [UInt8])",
        "    throws(ReallyMeCryptoError) -> [UInt8]", "  {",
        "    try SwiftP256SignatureNormalization.normalize" + format + "LowS(" + input + ")", "  }", "");
    }
    lines.pop();
  }
  return [...lines, "}", ""].join("\n");
}


// A structural type alone does not remove extra runtime properties.
// Project only named operations, even when a provider gains new methods.
function projectMethods(provider, names) {
  return names.map(name => "  " + name + ": " + provider + "." + name + ",");
}

function typescriptSignature(document, signature, normalize, formats) {
  const profiles = primeSignatureProfiles(document);
  const imports = column => profiles.map(pair => pair[column].toLowerCase()).join(", ");
  const sizes = ["SECRET_KEY", "COMPRESSED_PUBLIC_KEY", "UNCOMPRESSED_PUBLIC_KEY", "DER_SIGNATURE_MAX"];
  const parameters = view => view.inputs.map(name =>
    name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()) + ": Uint8Array").join(", ");
  const lines = [...header, "",
    'import { ' + imports(0) + ' } from "@noble/curves/nist.js";',
    'import { ' + imports(1) + ' } from "@noble/hashes/sha2.js";',
    'import { bindPrimeSignature } from "../primeSignature.js";',
    'import { p256Normalization } from "../p256Normalization.js";',
    'import type { ReallyMeSignatureKeyPair } from "./sdk-models.js";',
    "import {", ...profiles.flatMap(([curve]) => sizes.map(name => "  " + curve + "_ECDSA_" + name + "_LENGTH,")),
    '} from "./curveWidths.js";', "",
    "type PrimeSignature = Readonly<{",
    "  generateKeyPair: (" + parameters(signature.generate_keypair) + ") => ReallyMeSignatureKeyPair;",
    "  deriveKeyPair: (" + parameters(signature.generate_keypair_from_seed) + ") => ReallyMeSignatureKeyPair;",
    "  derivePublicKey: (secretKey: Uint8Array) => Uint8Array;",
    "  sign: (" + parameters(signature.sign) + ") => Uint8Array;",
    "  verify: (" + parameters(signature.verify) + ") => void;", "}>;", "",
    "type P256Normalization = Readonly<{",
    ...formats.map(format => "  normalize" + format + "SignatureLowS: (" + parameters(normalize) + ") => Uint8Array;"),
    "}>;"];
  for (const [curve, digest] of profiles) {
    const prefix = curve + "_ECDSA_";
    const factory = "bindPrimeSignature(" + curve.toLowerCase() + ", " + digest.toLowerCase() + ", {";
    const normalizeP256 = curve === "P256";
    const provider = curve.toLowerCase() + "Signature";
    lines.push("", "const " + provider + " = " + factory,
      "  secret: " + prefix + "SECRET_KEY_LENGTH,",
      "  compressed: " + prefix + "COMPRESSED_PUBLIC_KEY_LENGTH,",
      "  uncompressed: " + prefix + "UNCOMPRESSED_PUBLIC_KEY_LENGTH,",
      "  derMax: " + prefix + "DER_SIGNATURE_MAX_LENGTH,", "});", "",
      "/** DER signatures with SHA-" + digest.slice(3) + " applied exactly once. */",
      "export const ReallyMe" + curve + "Ecdsa: PrimeSignature" + (normalizeP256 ? " & P256Normalization" : "") + " = {",
      ...projectMethods(provider, ["generateKeyPair", "deriveKeyPair", "derivePublicKey", "sign", "verify"]));
    if (normalizeP256) lines.push(...projectMethods("p256Normalization", formats.map(format => "normalize" + format + "SignatureLowS")));
    lines.push("};");
  }
  return new Map([["primeSignature.ts", lines.join("\n") + "\n"]]);
}

// Keep the protected scalar and the compressed public point on distinct
// routes. A new container requires an explicit choice of parser and owner.
export function p256Containers(document, target) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  for (const kind of ["Private", "Public"]) {
    const [format, input] = message(files, "CryptoP256" + kind + "KeyContainerImportRequest",
      "format:P256KeyContainerFormat document:BYTES");
    if (format.type !== "TYPE_ENUM" || input.type !== "TYPE_BYTES") throw new TypeError("invalid P256 container fields");
  }
  message(files, "CryptoP256CompressedPublicKeyRequest", "");
  const entries = files.flatMap(file => file.enumType ?? []).find(type => type.name === "P256KeyContainerFormat")?.value;
  const prefix = "P256_KEY_CONTAINER_FORMAT_";
  const expected = new Set(["PKCS8_DER", "SEC1_DER", "SPKI_DER", "PKCS8_PEM", "SEC1_PEM", "SPKI_PEM", "PRIVATE_PEM"]);
  if (entries?.[0]?.name !== prefix + "UNSPECIFIED" || entries[0].number !== 0 ||
      new Set(entries.map(entry => entry.number)).size !== entries.length) throw new TypeError("invalid P256 container enum");
  const signatures = [
    ...header,
    "type ImportedScalar = Zeroizing<[u8; P256_SECRET_KEY_LEN]>;",
    "type SecretScalar = [u8; P256_SECRET_KEY_LEN];",
    "type CompressedPublicKey = [u8; P256_PUBLIC_KEY_COMPRESSED_LEN];",
  ];
  const routes = {private: [], public: []};
  for (const {name} of entries.slice(1)) {
    const key = name.slice(prefix.length);
    if (!name.startsWith(prefix) || !expected.delete(key)) throw new TypeError("unreviewed P256 container");
    const pem = key.endsWith("_PEM");
    const owner = key.startsWith("SPKI_") ? "public" : "private";
    const method = owner + "_key_from_" + (key === "PRIVATE_PEM" ? "pem" : key.toLowerCase());
    const type = owner === "private" ? "ImportedScalar" : "CompressedPublicKey";
    signatures.push("const _: fn(" + (pem ? "&str" : "&[u8]") + ") -> Result<" + type + ", CryptoError> = self::" + method + ";");
    const argument = pem ? "pem(document)?" : "document";
    routes[owner].push("P256KeyContainerFormat::" + name + " => crypto_p256::" + method + "(" + argument + "),");
  }
  if (expected.size) throw new TypeError("missing P256 container");
  signatures.push("const _: fn(&SecretScalar) -> Result<CompressedPublicKey, CryptoError> = self::compressed_public_key_from_private_key;");
  if (target === "p256") return new Map([["container_signatures.rs", format(signatures)]]);
  const lines = [...header,
    "const _: fn(&CryptoP256PrivateKeyContainerImportRequest) -> Result<EcdsaKey, CryptoError> = self::import_p256_private;"];
  for (const [owner, arms] of Object.entries(routes)) {
    const length = "crypto_core::contract_constants::p256::P256_" +
      (owner === "private" ? "SECRET_KEY_LEN" : "PUBLIC_KEY_COMPRESSED_LEN");
    const bytes = "[u8; " + length + "]";
    const output = owner === "private" ? "Zeroizing<" + bytes + ">" : bytes;
    lines.push('#[cfg(feature = "native")]', "fn parse_" + owner + "_container(format: P256KeyContainerFormat, document: &[u8]) -> Result<" + output + ", CryptoError> {",
      "match format {", ...arms, "_ => Err(CryptoError::PRIMITIVE_INVALID_PARAMETER),", "}", "}");
  }
  return new Map([["p256_containers.rs", format(lines)]]);
}

// These native identities use the same key-pair ownership rules as the
// NIST providers. Project only the operations enabled by each selector.
export function identityProviders(document) {
  const {signature, deriveAgreement, agreement} = bufferProjections(document);
  const keys = values(document, "KeyAlgorithm");
  const selectors = values(document, "SignatureAlgorithm");
  const agreements = values(document, "KeyAgreementAlgorithm");
  const profiles = [
    ["Ed25519", "ED25519"],
    ["Secp256k1", "ECDSA_SECP256K1_SHA256"],
    ["X25519", "X25519"],
  ];
  const lines = [...header, "",
    'import { ed25519, x25519 } from "@noble/curves/ed25519.js";',
    'import { secp256k1 } from "@noble/curves/secp256k1.js";',
    'import { bindPrimeKeys } from "../primeKeys.js";',
    'import type { ReallyMeSignatureKeyPair, ReallyMeKeyAgreementKeyPair } from "./sdk-models.js";'];
  const types = [];
  const emitted = new Set();
  const bindings = [];
  const method = (name, view, result) => {
    const inputs = view.inputs.map(field => field.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()) + ": Uint8Array");
    return "  " + name + ": (" + inputs.join(", ") + ") => " + result + ";";
  };
  for (const [name, selector] of profiles) {
    const key = name.toUpperCase();
    const provider = name.toLowerCase();
    const exchange = key === "X25519";
    const sec1 = key === "SECP256K1";
    if (!keys.has(key) || !(exchange ? agreements : selectors).has(selector)) {
      throw new TypeError("missing identity algorithm " + key);
    }
    const pair = exchange ? "ReallyMeKeyAgreementKeyPair" : "ReallyMeSignatureKeyPair";
    const derive = exchange ? deriveAgreement : signature.generate_keypair_from_seed;
    if (derive.outputs.join() !== "public_key,secret_key") throw new TypeError("invalid identity key pair");
    const secret = key + "_SECRET_KEY_LENGTH";
    const point = key + (sec1 ? "_COMPRESSED" : "") + "_PUBLIC_KEY_LENGTH";
    lines.push(`import { ${provider}Operations } from "../${provider}.js";`,
      `import { ${secret}, ${point} } from "./curveWidths.js";`);
    const type = exchange ? "Agreement" : "Signature";
    if (!emitted.has(type)) {
      emitted.add(type);
      types.push("", "type " + type + " = Readonly<{",
        "  generateKeyPair: () => " + pair + ";",
        method("deriveKeyPair", derive, pair), method("derivePublicKey", derive, "Uint8Array"),
        ...(exchange ? [method("deriveSharedSecret", agreement, "Uint8Array")] :
          [method("sign", signature.sign, "Uint8Array"), method("verify", signature.verify, "void")]), "}>;");
    }
    bindings.push("", `const ${provider}Keys = bindPrimeKeys(${provider}, {`,
      "  secret: " + secret + ",", "  " + (sec1 ? "compressed" : "publicKey") + ": " + point + ",", "});",
      "", `export const ReallyMe${name}: ${type} = Object.freeze({`,
      ...["generateKeyPair", "deriveKeyPair", "derivePublicKey"].map(op => `  ${op}: ${provider}Keys.${op},`),
      ...(exchange ? ["deriveSharedSecret"] : ["sign", "verify"]).map(op => `  ${op}: ${provider}Operations.${op},`),
      "});");
  }
  return [...lines, ...types, ...bindings, ""].join("\n");
}
