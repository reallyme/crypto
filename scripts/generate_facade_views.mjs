// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { profileVersions } from "./generate_argon_views.mjs";
import { wireLimits } from "./generate_wire_limits.mjs";
import { values } from "./generate_algorithm_views.mjs";
import { swiftJwkAdapters } from "./generate_native_jwk.mjs";
import { jwkValueAdapters, kotlinBoundaryAdapters, kotlinKeyAdapters, kotlinValueAdapter, selectorChecks, statusAdapters, swiftEnvelopeAdapters, swiftValueAdapter, valueAdapters } from "./generate_value_adapters.mjs";

// The SDK preserves presence, argument order and ownership. A new wire member
// must receive an explicit projection decision before appearing in a client.
const contracts = {
  AndroidPlatformKeyPolicy: "requested_security_level:PlatformKeySecurityLevel user_authentication_required:BOOL user_authentication_timeout_seconds:UINT32 allow_biometric_strong:BOOL allow_device_credential:BOOL invalidated_by_biometric_enrollment:BOOL user_confirmation_required:BOOL unlocked_device_required:BOOL attestation_challenge:BYTES",
  CryptoPlatformKeyGenerateRequest: "provider:PlatformKeyProvider purpose:PlatformKeyPurpose algorithm:CryptoAlgorithmIdentifier application_tag:BYTES policy:PlatformKeyPolicy overwrite_existing:BOOL requested_security_level:PlatformKeySecurityLevel",
  CryptoPlatformKeyGenerateResult: "private_key_handle:CryptoPlatformPrivateKeyHandle",
  CryptoPlatformPrivateKeyHandle: "provider:PlatformKeyProvider purpose:PlatformKeyPurpose algorithm:CryptoAlgorithmIdentifier opaque_handle:BYTES public_key:BYTES actual_security_level:PlatformKeySecurityLevel requested_security_level:PlatformKeySecurityLevel",
  CryptoPlatformKeyAttestationCertificate: "certificate_der:BYTES",
  CryptoPlatformKeyAttestResult: "certificate_chain:*CryptoPlatformKeyAttestationCertificate actual_security_level:PlatformKeySecurityLevel",
  CryptoError: "primitive:CryptoPrimitiveError provider:CryptoProviderError backend:CryptoBackendError",
  CryptoPrimitiveError: "reason:CryptoErrorReason",
  CryptoProviderError: "reason:CryptoErrorReason",
  CryptoBackendError: "reason:CryptoErrorReason",
  PublicJwks: "keys:*PublicJwk",
  CryptoAlgorithmIdentifier: "signature:SignatureAlgorithm key_agreement:KeyAgreementAlgorithm kem:KemAlgorithm aead:AeadAlgorithm hash:HashAlgorithm mac:MacAlgorithm kdf:KdfAlgorithm key_wrap:KeyWrapAlgorithm multicodec_key:MulticodecKeyAlgorithm hpke_suite:HpkeSuiteIdentifier",
  HpkeSuiteIdentifier: "kem:HpkeKemId kdf:HpkeKdfId aead:HpkeAeadId",
  CryptoKeyPair: "secret_key:BYTES algorithm:CryptoAlgorithmIdentifier public_key:BYTES",
  CryptoKemEncapsulation: "algorithm:CryptoAlgorithmIdentifier ciphertext:BYTES shared_secret:BYTES",
  CryptoHpkeSealedMessage: "algorithm:CryptoAlgorithmIdentifier encapsulated_key:BYTES ciphertext:BYTES",
  CryptoVerificationResult: "algorithm:CryptoAlgorithmIdentifier status:CryptoVerificationStatus error:CryptoError",
  CryptoProviderCapabilitySet: "capabilities:*CryptoProviderCapability",
  CryptoProviderCapability: "algorithm:CryptoAlgorithmIdentifier family:CryptoAlgorithmFamily status:CryptoProviderSupportStatus provider_names:*STRING uses_rust:BOOL",
  CryptoPublicKeyToMultikeyRequest: "algorithm:CryptoKeyAlgorithmIdentifier public_key:BYTES",
  CryptoPublicKeyToMultikeyResult: "multikey:BYTES",
  JsonWebKey: "algorithm:CryptoAlgorithmIdentifier public_key:BYTES canonical_jcs:BYTES",
  JsonWebKeySet: "keys:*JsonWebKey",
};

function sdkFields(document) {
  const prefix = ".reallyme.crypto.v1.";
  const schemas = document.file.filter(file => "." + file.package + "." === prefix);
  const records = new Map(schemas.flatMap(file => file.messageType ?? []).map(message => [message.name, message]));
  const fields = new Map();
  for (const [name, expected] of Object.entries(contracts)) {
    const source = records.get(name)?.field;
    if (!source?.length) throw new TypeError("missing SDK message " + name);
    if (name === "CryptoAlgorithmIdentifier" && (records.get(name).oneofDecl?.[0]?.name !== "algorithm" ||
        source.some(field => field.oneofIndex !== 0))) throw new TypeError("invalid algorithm selector");
    const signature = source.map(field => {
      const shape = field.proto3Optional ? "?" : field.label === "LABEL_REPEATED" ? "*" : "";
      if (field.typeName && !field.typeName.startsWith(prefix)) throw new TypeError("foreign SDK type");
      const kind = field.typeName?.slice(prefix.length) ?? field.type.replace(/^TYPE_/u, "");
      return field.name + ":" + shape + kind;
    });
    if (signature.join(" ") !== expected) throw new TypeError("review changed SDK contract " + name);
    fields.set(name, source.map(field => ({
      name: field.name,
      key: field.name.replace(/_([a-z])/gu, (_, token) => token.toUpperCase()),
      kind: field.typeName?.slice(prefix.length) ?? field.type.replace(/^TYPE_/u, ""),
      repeated: field.label === "LABEL_REPEATED",
      optional: Boolean(field.proto3Optional),
    })));
  }
  return fields;
}


// Swift and Kotlin use nominal algorithm-specific keypair types. The wire
// algorithm discriminator is retained by the typed ProtoValue projection.
const profiles = [
  ["SignatureKeyPair", "CryptoKeyPair", "SignatureAlgorithm", "keyPair"],
  ["KeyAgreementKeyPair", "CryptoKeyPair", "KeyAgreementAlgorithm", "keyPair"],
  ["KemKeyPair", "CryptoKeyPair", "KemAlgorithm", "keyPair"],
  ["KemEncapsulation", "CryptoKemEncapsulation", "KemAlgorithm", "encapsulation"],
  ["HpkeSealedMessage", "CryptoHpkeSealedMessage", "HpkeSuite", "sealedMessage"],
];

function typescript(name, members) {
  const fields = members.map(([key, type]) => "  " + key + ": " + type + ";");
  return ["export type ReallyMe" + name + " = Readonly<{", ...fields, "}>;", ""].join("\n");
}

function swiftModel(name, members, secret, initializer = true) {
  const title = "ReallyMe" + name;
  const traits = secret ? "Sendable, CustomStringConvertible,\n  CustomDebugStringConvertible, CustomReflectable\n"
    : name === "HpkeSealedMessage" ? "Sendable" : "Equatable, Sendable";
  const lines = ["public struct " + title + ": " + traits + (secret ? "{" : " {")];
  for (const [key, type] of members) lines.push("  public let " + key + ": " + type);
  if (initializer) {
    lines.push("", "  public init(" + members.map(([key, type]) => key + ": " + type).join(", ") + ") {");
    for (const [key] of members) lines.push("    self." + key + " = " + key);
    lines.push("  }");
  }
  if (secret) {
    const description = members.map(([key]) => key === secret ? key + ": <redacted>"
      : key + "Length: \\(" + key + ".count)").join(", ");
    lines.push("", "  public var description: String {", '    "' + title + '(' + description + ')"', "  }",
      "", "  public var debugDescription: String { description }", "",
      "  public var customMirror: Mirror {",
      '    Mirror(self, children: ["description": description], displayStyle: .struct)', "  }");
  }
  return [...lines, "}", ""].join("\n");
}

function kotlinModel(name, members, body = "", data = false) {
  const start = "public " + (data ? "data " : "") + "class ReallyMe" + name + "(";
  const fields = members.map(([key, type]) => "public val " + key + ": " + type);
  const single = start + fields.join(", ") + ")";
  const declaration = single.length + (body ? 2 : 0) <= 120
    ? single
    : start + "\n    " + fields.join(",\n    ") + ",\n)";
  return declaration + (body ? " {\n" + body + "\n}" : "") + "\n";
}

function bytesMethods(name, members, secret) {
  const title = "ReallyMe" + name;
  // Compare secret material first, using a constant-time implementation.
  const keys = members.map(([key]) => key);
  const order = secret ? [secret, ...keys.filter(key => key !== secret)] : keys;
  const equal = order.map(key => key === secret ? "MessageDigest.isEqual(" + key + ", other." + key + ")"
    : key + ".contentEquals(other." + key + ")");
  const hashes = order.slice().reverse().map(key => key + (key === secret ? ".size" : ".contentHashCode()"));
  const lines = ["    override fun equals(other: Any?): Boolean =", "        other is " + title + " &&",
    "            " + equal.join(" &&\n            "), "", "    override fun hashCode(): Int = 31 * " + hashes.join(" + ")];
  if (secret) {
    const text = keys.map(key => key === secret ? key + "=<redacted>" : key + "Length=${" + key + ".size}").join(", ");
    const signature = "    override fun toString(): String =";
    const value = '"' + title + '(' + text + ')"';
    lines.push("", signature + (signature.length + 1 + value.length <= 120 ? " " : "\n        ") + value);
  }
  return lines.join("\n");
}

const jwkMethods = `    override fun equals(other: Any?): Boolean =
        other is ReallyMeJwkKey &&
            algorithm == other.algorithm &&
            publicKey.contentEquals(other.publicKey) &&
            jwk == other.jwk

    override fun hashCode(): Int {
        var result = algorithm.hashCode()
        result = 31 * result + publicKey.contentHashCode()
        result = 31 * result + jwk.hashCode()
        return result
    }`;
const multikeyMethods = `    override fun equals(other: Any?): Boolean =
        other is ReallyMeParsedMultikey &&
            algorithm == other.algorithm &&
            algorithmName == other.algorithmName &&
            publicKey.contentEquals(other.publicKey) &&
            expectedPublicKeyLength == other.expectedPublicKeyLength

    override fun hashCode(): Int {
        var result = algorithm.hashCode()
        result = 31 * result + algorithmName.hashCode()
        result = 31 * result + publicKey.contentHashCode()
        result = 31 * result + (expectedPublicKeyLength ?: 0)
        return result
    }`;

// Platform handles are opaque. Generated constructors expose only the
// Android-supported subset and preserve defensive copies on both boundaries.
const androidBehavior = {
  AndroidPlatformKeyPolicy: `    private val ownedAttestationChallenge: ByteArray? = attestationChallenge?.copyOf()

    public val attestationChallenge: ByteArray?
        get() = ownedAttestationChallenge?.copyOf()

    override fun toString(): String =
        "ReallyMeAndroidPlatformKeyPolicy(" +
            "requestedSecurityLevel=$requestedSecurityLevel, " +
            "userAuthenticationRequired=$userAuthenticationRequired, " +
            "userAuthenticationTimeoutSeconds=$userAuthenticationTimeoutSeconds, " +
            "allowBiometricStrong=$allowBiometricStrong, " +
            "allowDeviceCredential=$allowDeviceCredential, " +
            "invalidatedByBiometricEnrollment=$invalidatedByBiometricEnrollment, " +
            "userConfirmationRequired=$userConfirmationRequired, " +
            "unlockedDeviceRequired=$unlockedDeviceRequired, " +
            "attestationChallenge=<redacted>)"`,
  CryptoPlatformPrivateKeyHandle: `    private val ownedPublicKey: ByteArray = publicKey.copyOf()
    private val ownedPrivateKeyHandle: ByteArray = privateKeyHandle.copyOf()

    public val publicKey: ByteArray
        get() = ownedPublicKey.copyOf()

    public val privateKeyHandle: ByteArray
        get() = ownedPrivateKeyHandle.copyOf()

    override fun toString(): String =
        "ReallyMeAndroidPlatformKeyPair(" +
            "purpose=$purpose, " +
            "requestedSecurityLevel=$requestedSecurityLevel, " +
            "actualSecurityLevel=$actualSecurityLevel, " +
            "publicKeyLength=\${ownedPublicKey.size}, " +
            "privateKeyHandle=<redacted>)"`,
  CryptoPlatformKeyAttestResult: `    private val ownedCertificateChain: List<ByteArray> = certificateChain.map { it.copyOf() }

    public val certificateChain: List<ByteArray>
        get() = ownedCertificateChain.map { it.copyOf() }

    override fun toString(): String =
        "ReallyMeAndroidPlatformKeyAttestation(" +
            "actualSecurityLevel=$actualSecurityLevel, " +
            "certificateCount=\${ownedCertificateChain.size}, " +
            "certificateChain=<redacted>)"`,
};

function androidModels(records) {
  const lines = ["package me.really.crypto", ""];
  for (const [source, suffix] of [
    ["AndroidPlatformKeyPolicy", "Policy"],
    ["CryptoPlatformPrivateKeyHandle", "Pair"],
    ["CryptoPlatformKeyAttestResult", "Attestation"],
  ]) {
    const fields = records.get(source);
    const policy = suffix === "Policy";
    // Kotlin positional calls must retain the order of the published API.
    const order = policy ? fields.map(f => f.name) : suffix === "Pair"
      ? ["purpose", "requested_security_level", "actual_security_level", "public_key", "opaque_handle"]
      : ["actual_security_level", "certificate_chain"];
    lines.push("public class ReallyMeAndroidPlatformKey" + suffix + "(");
    for (const member of order) {
      const field = fields.find(f => f.name === member);
      const name = member === "opaque_handle" ? "privateKeyHandle" : field.key;
      const type = {
        PlatformKeyPurpose: "ReallyMeAndroidPlatformKeyPurpose",
        PlatformKeySecurityLevel: "ReallyMeAndroidPlatformKeySecurityLevel",
        BOOL: "Boolean", UINT32: "Int", BYTES: policy ? "ByteArray?" : "ByteArray",
        CryptoPlatformKeyAttestationCertificate: "List<ByteArray>",
      }[field.kind];
      if (!type) throw new TypeError("unknown platform key member");
      const access = type.includes("ByteArray") ? "" : "public val ";
      let initial = "";
      if (policy) {
        if (field.kind === "BOOL") initial = ["allow_biometric_strong", "allow_device_credential"].includes(member) ? " = true" : " = false";
        if (field.kind === "PlatformKeySecurityLevel") initial = " =\n        " + type + ".TRUSTED_ENVIRONMENT";
        if (field.kind === "UINT32") initial = " = 0";
        if (field.kind === "BYTES") initial = " = null";
      }
      lines.push("    " + access + name + ": " + type + initial + ",");
    }
    lines.push(") {", androidBehavior[source], "}", "");
  }
  return lines.join("\n");
}

// Compare exact labels and enum values. Numeric reverse enum lookup would
// admit numeric strings at the JavaScript boundary.
function providerStatusProjection(document) {
  const entries = [...values(document, "CryptoProviderSupportStatus").keys()].map(key => ({
    label: JSON.stringify(key.toLowerCase().replaceAll("_", "-")),
    value: "CryptoProviderSupportStatus." + key,
  }));
  if (!entries.length) throw new TypeError("missing provider support statuses");
  return [
    "export type ReallyMeProviderSupportStatus = " + entries.map(entry => entry.label).join(" | ") + ";",
    "",
    "export function providerSupportStatusToProto(value: ReallyMeProviderSupportStatus): CryptoProviderSupportStatus {",
    "  switch (value) {",
    ...entries.map(({label, value}) => "    case " + label + ": return " + value + ";"),
    '    default: throw new ReallyMeCryptoError("invalid-input");',
    "  }",
    "}",
    "",
    "export function providerSupportStatusFromProto(value: CryptoProviderSupportStatus): ReallyMeProviderSupportStatus {",
    "  switch (value) {",
    ...entries.map(({label, value}) => "    case " + value + ": return " + label + ";"),
    '    default: throw new ReallyMeCryptoError("invalid-input");',
    "  }",
    "}",
    "",
  ];
}

export function facadeViews(document, metadata, header) {
  const records = sdkFields(document);
  const prefix = header + "// Generated by protoc-gen-crypto-views. Do not edit.\n// source: reallyme/crypto/v1/crypto.proto\n\n";
  const versions = profileVersions(document.file.filter(file => file.package === "reallyme.crypto.v1"));
  const swift = ["public enum ReallyMeArgon2idKdfVersion: UInt32, Sendable {",
    ...versions.map(v => "  case " + v.variant.toLowerCase() + " = " + v.number), "}", ""];

  const swiftValues = ["import ReallyMeCrypto", "import ReallyMeCryptoProto", ""];
  const kotlin = ["package me.really.crypto\n", "import java.security.MessageDigest\n"];
  const swiftAdapters = ["import Foundation", "import ReallyMeCrypto", "import ReallyMeCryptoProto", "",
    "extension ReallyMeCryptoProtoAdapters {"];
  const ktValues = ["package me.really.crypto.proto\n"];
  const ts = [
    'import type { ReallyMeHpkeSuite, ReallyMeKemAlgorithm, ReallyMeKeyAgreementAlgorithm, ReallyMeSignatureAlgorithm } from "./algorithms.js";',
    'import type { ReallyMeJwk, ReallyMeJwkAlgorithm } from "./jwk-contract.js";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import { CryptoProviderSupportStatus } from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";',
    'import type { CryptoAlgorithmIdentifier, CryptoAlgorithmFamily, CryptoErrorReason } from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";\n',
  ];
  ts.push(...providerStatusProjection(document));
  const tag = records.get("CryptoPlatformKeyGenerateRequest").find(field => field.name === "application_tag");
  swift.push("extension ReallyMeP256SecureEnclaveEcdhKeyReference: CustomStringConvertible,",
    "  CustomDebugStringConvertible, CustomReflectable", "{",
    "  public var description: String {",
    '    "ReallyMeP256SecureEnclaveEcdhKeyReference(' + tag.key + ': <redacted>)"', "  }", "",
    "  public var debugDescription: String { description }", "",
    "  public var customMirror: Mirror {",
    '    Mirror(self, children: ["description": description], displayStyle: .struct)', "  }", "}", "");
  const handle = records.get("CryptoPlatformKeyGenerateResult")[0];
  const publicKeyField = records.get(handle.kind).find(field => field.name === "public_key");
  for (const [family, purpose] of [["KeyAgreement", "Ecdh"], ["Signature", "Ecdsa"]]) {
    // Keep the opaque handle out of reflection and diagnostic descriptions.
    swift.push(swiftModel(family + "HandleKeyPair",
      [[publicKeyField.key, "[UInt8]"], [handle.key, "[UInt8]"]], handle.key, false));
    swift.push("extension ReallyMeP256SecureEnclave" + purpose + " {",
      "  static let handleCodec = SecureEnclaveHandleCodec(",
      "    prefix: handlePrefix, tagLengths: minTagLength...maxTagLength, storagePrefix: storageTagPrefix", "  )", "",
      "  public static func encodePrivateKeyHandle(tag: [UInt8]) throws(ReallyMeCryptoError) -> [UInt8] {",
      "    try handleCodec.encode(tag)", "  }", "",
      "  public static func decodePrivateKeyHandle(_ privateKeyHandle: [UInt8]) throws(ReallyMeCryptoError)",
      "    -> [UInt8]", "  {", "    try handleCodec.decode(privateKeyHandle)", "  }", "}", "");
  }
  const imports = new Set();
  const keyMethods = [];
  const keyImports = new Set();
  for (const [name, message, selector, payload] of profiles) {
    const wireFields = records.get(message).filter(f => f.kind === "BYTES");
    const fields = [...wireFields];
    // Constructor order is part of the consumer API, independent of field numbers.
    if (message !== "CryptoHpkeSealedMessage") fields.reverse();
    const secret = fields.find(f => ["secret_key", "shared_secret"].includes(f.name))?.key;
    const members = type => fields.map(f => [f.key, type]);
    ts.push(typescript(name, members("Uint8Array")));
    swift.push(swiftModel(name, members("[UInt8]"), secret));
    kotlin.push(kotlinModel(name, members("ByteArray"), bytesMethods(name, members("ByteArray"), secret)));
    const algorithm = records.get(message).find(f => f.kind === "CryptoAlgorithmIdentifier");
    const group = [[algorithm.key, "ReallyMe" + selector], [payload, "ReallyMe" + name]];
    if (selector === "HpkeSuite") {
      group[0][0] = "suite";
      group.reverse();
    }
    for (const [, type] of group) imports.add("import me.really.crypto." + type);
    ts.push(typescript(name + "ProtoValue", group));
    swiftValues.push("public struct ReallyMe" + name + "ProtoValue: Sendable {",
      ...group.map(([key, type]) => "  public let " + key + ": " + type), "}", "");
    const profile = {name, message, selector, payload, fields, wireFields, algorithm, group};
    swiftAdapters.push(...swiftValueAdapter(profile));
    keyImports.add("import me.really.crypto.v1." + message);
    for (const [, type] of group) keyImports.add("import me.really.crypto." + type);
    keyMethods.push(...kotlinValueAdapter(profile));
    ktValues.push(kotlinModel(name + "ProtoValue", group, "", true));
  }

  const capability = records.get("CryptoProviderCapability");
  ts.push(typescript("ProviderCapability", capability.map(field => {
    if (field.repeated) return [field.key, "ReadonlyArray<string>"];
    if (field.kind === "BOOL") return [field.key, "boolean"];
    return [field.key, field.key === "status" ? "ReallyMeProviderSupportStatus" : field.kind];
  })));
  ktValues.splice(1, 0, [...imports].sort().join("\n") + "\n");

  const limits = wireLimits(document, metadata);
  const branches = records.get("CryptoError").map(f => f.key);
  swiftValues.push("public enum ReallyMeCryptoWireErrorBranch: Equatable, Sendable {",
    ...branches.map(key => "  case " + key), "}", "");
  ts.push("export type ReallyMeCryptoWireErrorBranch = " + branches.map(key => JSON.stringify(key)).join(" | ") + ";\n");
  ktValues.push("public enum class ReallyMeCryptoWireErrorBranch {\n" + branches.map(key => "    " + key.toUpperCase() + ",").join("\n") + "\n}\n");
  ktValues.push(limits.kotlin);
  swiftValues.push(limits.swift);
  const reason = records.get("CryptoPrimitiveError")[0];
  ts.push(typescript("CryptoWireError", [["branch", "ReallyMeCryptoWireErrorBranch"], [reason.key, reason.kind], [reason.key + "Code?", "number"]]));

  const publicKey = lang => records.get("JsonWebKey").map(f => {
    if (f.name === "canonical_jcs") return ["jwk", lang === 0 ? "ReallyMeJwk" : "ReallyMeJwkDocument"];
    if (f.kind === "BYTES") return [f.key, ["Uint8Array", "[UInt8]", "ByteArray"][lang]];
    return [f.key, "ReallyMeJwkAlgorithm"];
  });
  ts.push(typescript("JwkKey", publicKey(0)));
  kotlin.push(kotlinModel("JwkKey", publicKey(2), jwkMethods));
  swift.push(swiftModel("JwkKey", publicKey(1)));
  const keys = records.get("PublicJwks")[0].key;
  ts.push(typescript("Jwks", [[keys, "ReadonlyArray<ReallyMeJwk>"]]));
  ts.push(typescript("JwksKeySet", [[records.get("JsonWebKeySet")[0].key, "ReadonlyArray<ReallyMeJwkKey>"]]));
  kotlin.push(`public class ReallyMeJwks(${keys}: List<ReallyMeJwkDocument>) {
    public val ${keys}: List<ReallyMeJwkDocument>

    init {
        if (${keys}.size !in 0..JwkLimits.MAX_KEYS) throw ReallyMeCryptoException.InvalidInput()
        // A caller-owned list may change between the size check and iteration.
        val snapshot = ArrayList<ReallyMeJwkDocument>()
        for (key in ${keys}) {
            if (snapshot.size == JwkLimits.MAX_KEYS) throw ReallyMeCryptoException.InvalidInput()
            snapshot.add(key)
        }
        this.${keys} = java.util.Collections.unmodifiableList(snapshot)
    }

    override fun equals(other: Any?): Boolean = other is ReallyMeJwks && ${keys} == other.${keys}

    override fun hashCode(): Int = ${keys}.hashCode()
}
`);
  swift.push(`public struct ReallyMeJwks: Equatable, Sendable {
  public let ${keys}: [ReallyMeJwkDocument]

  public init(${keys}: [ReallyMeJwkDocument]) throws(ReallyMeCryptoError) {
    guard ${keys}.count <= JwkLimits.maxKeys else { throw .invalidInput }
    self.${keys} = ${keys}
  }
}
`);

  const schema = metadata.file.find(f => f.name === "reallyme/crypto/sdk/v1/multikey.proto");
  const extra = schema?.messageType.find(m => m.name === "MultikeyMetadata")?.field;
  if (extra?.length !== 2 || extra[0].type !== "TYPE_STRING" || extra[0].name !== "algorithm_name" ||
      extra[1].type !== "TYPE_UINT32" || !extra[1].proto3Optional || extra[1].name !== "expected_public_key_length" ||
      extra.some(f => f.label !== "LABEL_OPTIONAL")) throw new TypeError("invalid multikey projection");
  const [algorithm, key] = records.get("CryptoPublicKeyToMultikeyRequest");
  const multikey = (sw) => [[algorithm.key, "ReallyMeMulticodecKeyAlgorithm"], [extra[0].jsonName, "String"],
    [key.key, sw ? "[UInt8]" : "ByteArray"], [extra[1].jsonName, "Int?"]];
  swift.push(swiftModel("ParsedMultikey", multikey(true), undefined, false));
  kotlin.push(kotlinModel("ParsedMultikey", multikey(false), multikeyMethods));
  const [text] = records.get("CryptoPublicKeyToMultikeyResult");
  const selector = multikey(true)[0][1];
  const swiftMultikey = `public enum ReallyMeMultikey {
  public static func encode(
    _ ${algorithm.key}: ${selector},
    ${key.key}: [UInt8]
  ) throws(ReallyMeCryptoError) -> String {
    try MultikeyProvider.validate(${algorithm.key}, ${key.key})
    return try MultikeyProvider.encode(${algorithm.key}, publicKey: ${key.key})
  }

  public static func parse(
    _ ${text.key}: String
  ) throws(ReallyMeCryptoError) -> ReallyMeParsedMultikey {
    let parsed = try MultikeyProvider.parse(${text.key})
    try MultikeyProvider.validate(parsed.${algorithm.key}, parsed.${key.key})
    return parsed
  }
}
`;
  const kotlinMultikey = `package me.really.crypto

public object ReallyMeMultikey {
    public fun encode(${algorithm.key}: ${selector}, ${key.key}: ByteArray): String {
        val checked = MultikeyProvider.checkedInput(${algorithm.key}, ${key.key})
        return MultikeyProvider.encode(${algorithm.key}, checked)
    }

    public fun parse(${text.key}: String): ReallyMeParsedMultikey {
        val parsed = MultikeyProvider.parse(${text.key})
        MultikeyProvider.validate(parsed.${algorithm.key}, parsed.${key.key})
        return parsed
    }
}
`;
  swiftAdapters.push(...swiftJwkAdapters(records));
  const statuses = values(document, "CryptoVerificationStatus");
  const checks = selectorChecks(records, document, statuses);
  swiftAdapters.push(...swiftEnvelopeAdapters(records, statuses));
  const packagePath = "packages/kotlin/src/main/kotlin/me/really/crypto/";
  return new Map([
    ["packages/kotlin-android/src/main/kotlin/me/really/crypto/AndroidPlatformKeyModels.kt", prefix + androidModels(records)],
    [packagePath + "proto/DeclaredIdentifier.kt", prefix +
      ["package me.really.crypto.proto", "", "import me.really.crypto.v1.CryptoAlgorithmFamily",
        "import me.really.crypto.v1.CryptoAlgorithmIdentifier", "import me.really.crypto.v1.CryptoVerificationResult",
        "import me.really.crypto.v1.CryptoVerificationStatus", "", ...checks.kt].join("\n")],
    ["packages/swift/Sources/ReallyMeCryptoProtoAdapters/DeclaredIdentifier.swift", prefix + checks.swift.join("\n")],
    [packagePath + "MultikeyOperations.kt", prefix + kotlinMultikey],
    ["packages/swift/Sources/ReallyMeCrypto/MultikeyOperations.swift", prefix + swiftMultikey],
    [packagePath + "CryptoFacadeModels.kt", prefix + kotlin.join("\n")],
    [packagePath + "proto/ProtoValueAdapters.kt", prefix + kotlinBoundaryAdapters(records, statuses)],
    [packagePath + "proto/ProtoKeyAdapters.kt", prefix + kotlinKeyAdapters(keyImports, keyMethods)],
    [packagePath + "proto/FacadeProtoModels.kt", prefix + ktValues.join("\n")],
    ["packages/swift/Sources/ReallyMeCrypto/CryptoFacadeModels.swift", prefix + swift.join("\n")],
    ["packages/swift/Sources/ReallyMeCryptoProtoAdapters/ProtoKeyValues.swift",
      prefix + swiftAdapters.join("\n") + "}\n"],
    ["packages/swift/Sources/ReallyMeCryptoProtoAdapters/FacadeProtoModels.swift", prefix + swiftValues.join("\n")],
    ["packages/ts/src/protoKeyValues.ts", prefix + valueAdapters(profiles, records)],
    ["packages/swift/Sources/ReallyMeCrypto/OperationResponseLimits.swift", prefix + limits.swiftResponse],
    ["packages/ts/src/wireLimits.ts", prefix + limits.typescript],
    ["packages/ts/src/jwkValues.ts", prefix + jwkValueAdapters(records)],
    ["packages/ts/src/statusValues.ts", prefix + statusAdapters(records)],
    ["packages/ts/src/providerFamily.ts", prefix + checks.ts.join("\n")],
    ["packages/ts/src/sdk-models.ts", prefix + ts.join("\n")],
  ]);
}
