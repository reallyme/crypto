// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { values } from "./generate_algorithm_views.mjs";
import { message } from "./generate_argon_views.mjs";
import { swiftCase } from "./generate_native_adapters.mjs";
import { header } from "./generate_rust_views.mjs";

const handle = "private_key_handle:CryptoPlatformPrivateKeyHandle";
const algorithm = "algorithm:CryptoAlgorithmIdentifier";

function platformContract(document, options, provider) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const record = (name, shape) => message(files, "CryptoPlatform" + name, shape);
  record("KeyCapabilitiesRequest", "");
  record("KeyCapabilitiesResult", "providers:[]PlatformKeyProviderCapability");
  message(files, "PlatformKeyProviderCapability", "provider:PlatformKeyProvider security_level:PlatformKeySecurityLevel " +
    "hardware_availability:PlatformKeyAvailability operations:[]PlatformKeyOperationCapability");
  message(files, "PlatformKeyOperationCapability",
    "operation:PlatformKeyCapabilityOperation compiled:BOOL availability:PlatformKeyAvailability");
  const keys = values(document, "PlatformKeyOperation");
  const purposes = values(document, "PlatformKeyPurpose");
  const capabilities = values(document, "PlatformKeyCapabilityOperation");
  const policies = options["[reallyme.crypto.sdk.v1.platform_key_contract]"];
  if (!values(document, "PlatformKeyProvider").has(provider)) throw new TypeError("missing platform provider");
  const generate = record("KeyGenerateRequest", "provider:PlatformKeyProvider purpose:PlatformKeyPurpose " +
    algorithm + " application_tag:BYTES policy:PlatformKeyPolicy overwrite_existing:BOOL requested_security_level:PlatformKeySecurityLevel");
  record("KeyGenerateResult", handle);
  record("PrivateKeyHandle", "provider:PlatformKeyProvider purpose:PlatformKeyPurpose " + algorithm +
    " opaque_handle:BYTES public_key:BYTES actual_security_level:PlatformKeySecurityLevel requested_security_level:PlatformKeySecurityLevel");
  const lookup = record("KeyGetPublicKeyRequest", handle);
  record("KeyGetPublicKeyResult", handle + " public_key:BYTES public_key_spki_der:BYTES");
  const remove = record("KeyDeleteRequest", handle);
  record("KeyDeleteResult", "");
  const sign = record("SignatureSignRequest", handle + " message:BYTES authentication_prompt:STRING");
  record("SignatureSignResult", algorithm + " signature:BYTES");
  const verify = record("SignatureVerifyRequest", algorithm + " signature:BYTES message:BYTES public_key:BYTES");
  const agree = record("KeyAgreementDeriveSharedSecretRequest", handle + " peer_public_key:BYTES");
  record("KeyAgreementDeriveSharedSecretResult", algorithm + " shared_secret:BYTES");
  function validate(family, operation) {
    const signing = family === "Signature";
    const purpose = signing ? "SIGNING" : "KEY_AGREEMENT";
    const suite = signing ? "ECDSA_P256_SHA256" : "P256_ECDH";
    const policy = policies.filter(item => item.operation === "PLATFORM_KEY_OPERATION_" + operation);
    if (!keys.has(operation) || !purposes.has(purpose) || !capabilities.has("P256_" + purpose) ||
        !values(document, family + "Algorithm").has(suite) || policy.length !== 1 ||
        policy[0].requiresExistingKey !== (operation !== "GENERATE") ||
        policy[0].producesSecretMaterial !== (operation === "DERIVE_SHARED_SECRET")) {
      throw new TypeError("incompatible platform handle policy " + operation);
    }
    return {purpose, suite};
  }
  return {generate, lookup, remove, sign, verify, agree, validate, record};
}

// A Keychain application tag identifies an existing P-256 namespace. The
// CryptoKit PQ factories return native keys and never accept this handle.
export function swiftPlatformHandles(document, options) {
  const {generate, lookup, remove, sign, verify, agree, validate} = platformContract(document, options, "APPLE_KEYCHAIN");
  const lines = [...header, "", "import CryptoKit", "import LocalAuthentication", "import ReallyMeCryptoProto", "",
    "extension ReallyMeCrypto {",
    "  /// Queries device capabilities without accessing keys or prompting for authentication.",
    "  public static func platformKeyCapabilities() -> ReallyMeProtoCryptoPlatformKeyCapabilitiesResult {",
    "    platformKeyCapabilities(secureEnclaveAvailable: SecureEnclave.isAvailable)",
    "  }", ""];
  const references = options["[reallyme.crypto.sdk.v1.platform_key_contract]"]
    .filter(entry => entry.appleEcdhReference !== undefined);
  if (references.length !== 4) throw new TypeError("incomplete Apple ECDH reference policy");
  const fixed = new Map([
    ["Signature", ["/// P-256 ECDSA with a non-exportable Keychain key. Signatures can vary between calls.",
      "public enum ReallyMeP256SecureEnclaveEcdsa {"]],
    ["KeyAgreement", ["/// Secure Enclave P-256 agreement. The default permits use while unlocked.",
      "/// Supply an authenticated LAContext for a key bound to the current biometric set.",
      "public enum ReallyMeP256SecureEnclaveEcdh {"]],
  ]);
  const parameters = {
    private_key_handle: "privateKeyHandle: [UInt8]", application_tag: "tag: [UInt8]",
    policy: "accessControl: ReallyMeSecureEnclaveAccessControl = .userPresence",
    overwrite_existing: "overwriteExisting: Bool = false", authentication_prompt: "authenticationPrompt: String? = nil",
    message: "message: [UInt8]", signature: "signature: [UInt8]", public_key: "publicKey: [UInt8]", peer_public_key: "publicKey: [UInt8]",
  };
  function emit(family, operation, name, method, inputs, result) {
    const signing = family === "Signature";
    const {suite} = validate(family, operation);
    const args = inputs.map(field => {
      if (!Object.hasOwn(parameters, field.name)) throw new TypeError("unbound platform argument");
      if (!signing && field.name === "policy") {
        return "accessPolicy: ReallyMeSecureEnclaveEcdhAccessPolicy = .backgroundWhenUnlocked";
      }
      return parameters[field.name];
    });
    // The context is a live authorization object. Never encode it in a handle.
    if (operation === "DERIVE_SHARED_SECRET") args.push("authenticationContext: LAContext? = nil");
    const labels = args.map(arg => arg.split(":")[0]);
    const declarations = args.map(arg => "    " + arg).join(",\n");
    const signature = "  ) throws(ReallyMeCryptoError)" + (result ? " -> " + result : "") + " {";
    const call = labels.map(label => "      " + label + ": " + label).join(",\n");
    const implementation = "perform" + method[0].toUpperCase() + method.slice(1);
    fixed.get(family).push("  public static func " + method + "(", declarations, signature,
      "    try " + implementation + "(", call, "    )", "  }", "");
    if (!signing) {
      const binding = references.find(entry => entry.operation === "PLATFORM_KEY_OPERATION_" + operation);
      const lookup = operation === "GET_PUBLIC_KEY";
      const expected = "APPLE_ECDH_REFERENCE_BINDING_" + (lookup ? "LOOKUP_AND_EXISTENCE" : "DIRECT");
      if (binding?.appleEcdhReference !== expected) throw new TypeError("invalid Apple ECDH reference policy");
      const creation = operation === "GENERATE";
      const reference = "reference: ReallyMeP256SecureEnclaveEcdhKeyReference";
      const local = args.map((arg, index) =>
        inputs[index]?.name === (creation ? "application_tag" : "private_key_handle") ? reference : arg);
      if (local.filter(arg => arg === reference).length !== 1) throw new TypeError("invalid local reference input");
      const forwarded = local.map(arg => {
        const label = arg.split(":")[0];
        return "      " + label + ": " + label + (arg === reference ? ".tag" : "");
      });
      const methods = fixed.get(family);
      methods.push("  public static func " + (creation ? "generateKey" : method) + "(",
        local.map(arg => "    " + arg).join(",\n"), creation ? "  ) throws(ReallyMeCryptoError) -> [UInt8] {" : signature,
        "    try " + (creation ? "performGenerateKey" : implementation) + "(",
        forwarded.join(",\n"), "    )", "  }", "");
      if (lookup) methods.push("  /// Check for an existing key without returning or using its private material.",
        "  public static func keyExists(",
        "    " + reference,
        "  ) throws(ReallyMeCryptoError) -> Bool {",
        "    try performKeyExists(reference: reference.tag)", "  }", "");
    }
    lines.push("  public static func " + name + "(",
      "    _ algorithm: ReallyMe" + family + "Algorithm,", declarations,
      signature,
      "    guard algorithm == ." + swiftCase(suite) + " else { throw ReallyMeCryptoError.unsupportedAlgorithm }",
      "    " + (result ? "return " : "") + "try ReallyMeP256SecureEnclave" + (signing ? "Ecdsa" : "Ecdh") +
        "." + method + "(", call, "    )", "  }", "");
  }
  for (const [family, suffix] of [["Signature", "Signing"], ["KeyAgreement", "KeyAgreement"]]) {
    const inputs = generate.slice(3, 6);
    emit(family, "GENERATE", "generateSecureEnclave" + suffix + "KeyPair", "generateKeyPair", inputs,
      "ReallyMe" + family + "HandleKeyPair");
    emit(family, "DELETE", "deleteSecureEnclave" + suffix + "Key", "deleteKey", remove, null);
  }
  emit("KeyAgreement", "GET_PUBLIC_KEY", "deriveSecureEnclaveKeyAgreementPublicKey", "derivePublicKey", lookup, "[UInt8]");
  emit("Signature", "GET_PUBLIC_KEY", "deriveSecureEnclaveSigningPublicKey", "derivePublicKey", lookup, "[UInt8]");
  emit("Signature", "SIGN", "signWithPrivateKeyHandle", "sign", [sign[1], sign[0], sign[2]], "[UInt8]");
  emit("Signature", "VERIFY", "verifySecureEnclaveSignature", "verify", verify.slice(1), null);
  emit("KeyAgreement", "DERIVE_SHARED_SECRET", "deriveSharedSecretWithPrivateKeyHandle", "deriveSharedSecret",
    agree.toReversed(), "[UInt8]");
  lines.pop();
  lines.push("}", "");
  lines.push("/// Installation-local Keychain namespace. Reserved handle prefixes are rejected.",
    "public struct ReallyMeP256SecureEnclaveEcdhKeyReference: Sendable {",
    "  fileprivate let tag: EnclaveAgreementTag", "",
    "  public init(applicationTag: [UInt8]) throws(ReallyMeCryptoError) {",
    "    tag = try EnclaveAgreementTag(applicationTag: applicationTag)", "  }", "}", "");
  for (const group of fixed.values()) lines.push(...group.slice(0, -1), "}", "");
  return lines.join("\n");
}

// Android's Signature and KeyAgreement carry live, biometric-authorized
// operations. Only the handle and operation bytes have protobuf fields.
export function androidPlatformHandles(document, options) {
  const {generate, lookup, remove, sign, verify, agree, validate, record} =
    platformContract(document, options, "ANDROID_KEYSTORE");
  const attest = record("KeyAttestRequest", handle + " challenge:BYTES");
  const lines = [...header, "", "package me.really.crypto", "",
    "import android.content.Context", "import android.os.Build",
    ...["CapabilitiesResult", "GetPublicKeyRequest", "GetPublicKeyResult"].map(type =>
      "import me.really.crypto.v1.CryptoPlatformKey" + type),
    "import java.security.Signature", "import javax.crypto.KeyAgreement", "",
    "/** Hardware-backed P-256 operations. Handles bind the purpose and hardware level. */",
    "public object ReallyMeAndroidPlatformKeys {",
    "    /** Device-reported capabilities. Each private operation checks the actual key. */",
    "    public fun getCapabilities(context: Context): CryptoPlatformKeyCapabilitiesResult =",
    "        androidPlatformKeyCapabilities(Build.VERSION.SDK_INT, context.packageManager::hasSystemFeature)", ""];
  const args = {
    application_tag: "applicationTag: ByteArray",
    policy: "policy: ReallyMeAndroidPlatformKeyPolicy = ReallyMeAndroidPlatformKeyPolicy()",
    overwrite_existing: "overwriteExisting: Boolean = false",
    private_key_handle: "privateKeyHandle: ByteArray", signature: "signature: ByteArray",
    public_key: "publicKey: ByteArray", message: "message: ByteArray", peer_public_key: "peerPublicKey: ByteArray",
  };
  for (const [family, suffix] of [["Signature", "Signing"], ["KeyAgreement", "KeyAgreement"]]) {
    const {purpose} = validate(family, "GENERATE");
    lines.push("    public fun generate" + suffix + "KeyPair(",
      ...generate.slice(3, 6).map(field => "        " + args[field.name] + ","),
      "    ): ReallyMeAndroidPlatformKeyPair =",
      "        createPlatformKeyPair(ReallyMeAndroidPlatformKeyPurpose." + purpose + ", applicationTag, policy, overwriteExisting)", "");
  }
  function emit(operation, method, inputs, result, note) {
    const family = operation === "DERIVE_SHARED_SECRET" ? "KeyAgreement" : "Signature";
    validate(family, operation);
    const declarations = inputs.map(field => typeof field === "string" ? field : args[field.name]);
    if (declarations.some(value => !value)) throw new TypeError("unknown Android platform parameter");
    const labels = declarations.map(value => value.split(":")[0]);
    if (note) lines.push("    /** " + note + " */");
    const declaration = "    public fun " + method + "(" + declarations.join(", ") + "): " + result + " =";
    const call = "AndroidPlatformKeyProvider." + method + "(" + labels.join(", ") + ")";
    lines.push(declaration + (declaration.length + 1 + call.length <= 120 ? " " : "\n        ") + call, "");
  }
  emit("GET_PUBLIC_KEY", "getPublicKey", lookup, "ByteArray");
  emit("GET_PUBLIC_KEY", "getPublicKey", ["request: CryptoPlatformKeyGetPublicKeyRequest"], "CryptoPlatformKeyGetPublicKeyResult",
    "Resolve the retained key and its SPKI. This lookup does not verify attestation freshness.");
  emit("GET_PUBLIC_KEY", "actualSecurityLevel", lookup, "ReallyMeAndroidPlatformKeySecurityLevel");
  emit("SIGN", "sign", [sign[1], sign[0]], "ByteArray");
  emit("SIGN", "newSigningOperation", [sign[0]], "Signature", "Initialize a Keystore signature for a biometric prompt.");
  emit("SIGN", "normalizeSigningResult", [verify[1]], "ByteArray", "Normalize a signature completed after a biometric prompt.");
  emit("VERIFY", "verify", verify.slice(1), "Unit");
  emit("DERIVE_SHARED_SECRET", "deriveSharedSecret", agree.toReversed(), "ByteArray");
  emit("DERIVE_SHARED_SECRET", "completeKeyAgreementOperation", ["agreement: KeyAgreement", agree[1]], "ByteArray",
    "Complete an initialized Keystore agreement after validating the compressed peer key.");
  emit("DERIVE_SHARED_SECRET", "newKeyAgreementOperation", [agree[0]], "KeyAgreement",
    "For biometric prompts only. Use completeKeyAgreementOperation to enforce peer validation.");
  emit("DELETE", "deleteKey", remove, "Unit");
  emit("ATTEST", "attest", [attest[0]], "ReallyMeAndroidPlatformKeyAttestation",
    "Read the generation-time chain. Validate its trust anchors and original challenge before use.");
  return [...lines.slice(0, -1), "}", ""].join("\n");
}
