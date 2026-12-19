// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { bufferProjections, primeSignatureProfiles } from "./generate_buffer_bindings.mjs";
import { values } from "./generate_algorithm_views.mjs";
import { kotlinMethod } from "./generate_value_adapters.mjs";
import { header } from "./generate_rust_views.mjs";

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
export function primeSignatureBindings(document, lane) {
  const {signature, normalize} = bufferProjections(document);
  if (lane === "typescript") return typescriptSignature(document, signature, normalize);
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
      files.set(curve + "Ecdsa.swift", swiftSignature(curve, hash, signature, normalize));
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
      for (const encoding of ["Der", "Jose"]) {
        lines.push("", "    /** Normalize a canonical " + encoding.toUpperCase() + " signature without verifying authenticity. */",
          ...method("normalize" + encoding + "SignatureLowS", normalize, "ByteArray"));
      }
    }
    files.set(curve + "Ecdsa.kt", [...lines, "}", ""].join("\n"));
  }
  return files;
}


function swiftSignature(curve, hash, signature, normalize) {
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
    bind("normalizeDerSignatureLowS", normalize, "[UInt8]", true);
    bind("normalizeJoseSignatureLowS", normalize, "[UInt8]", true);
  }
  return [...lines, "}", ""].join("\n");
}


// A structural type alone does not remove extra runtime properties.
// Project only named operations, even when a provider gains new methods.
function projectMethods(provider, names) {
  return names.map(name => "  " + name + ": " + provider + "." + name + ",");
}

function typescriptSignature(document, signature, normalize) {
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
    ...["Der", "Jose"].map(format => "  normalize" + format + "SignatureLowS: (" + parameters(normalize) + ") => Uint8Array;"),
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
    if (normalizeP256) lines.push(...projectMethods("p256Normalization", ["normalizeDerSignatureLowS", "normalizeJoseSignatureLowS"]));
    lines.push("};");
  }
  return new Map([["primeSignature.ts", lines.join("\n") + "\n"]]);
}
