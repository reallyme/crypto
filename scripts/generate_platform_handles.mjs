// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { values } from "./generate_algorithm_views.mjs";
import { message } from "./generate_argon_views.mjs";
import { swiftCase } from "./generate_native_adapters.mjs";
import { header } from "./generate_rust_views.mjs";

const handle = "private_key_handle:CryptoPlatformPrivateKeyHandle";
const algorithm = "algorithm:CryptoAlgorithmIdentifier";

// A Keychain application tag identifies an existing P-256 namespace. The
// CryptoKit PQ factories return native keys and never accept this handle.
export function swiftPlatformHandles(document, options) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const record = (name, shape) => message(files, "CryptoPlatform" + name, shape);
  const keys = values(document, "PlatformKeyOperation");
  const purposes = values(document, "PlatformKeyPurpose");
  const capabilities = values(document, "PlatformKeyCapabilityOperation");
  const policies = options["[reallyme.crypto.sdk.v1.platform_key_contract]"];
  if (!values(document, "PlatformKeyProvider").has("APPLE_KEYCHAIN")) throw new TypeError("missing Apple provider");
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
  const lines = [...header, "", "extension ReallyMeCrypto {"];
  const parameters = {
    private_key_handle: "privateKeyHandle: [UInt8]", application_tag: "tag: [UInt8]",
    policy: "accessControl: ReallyMeSecureEnclaveAccessControl = .userPresence",
    overwrite_existing: "overwriteExisting: Bool = false", authentication_prompt: "authenticationPrompt: String? = nil",
    message: "message: [UInt8]", signature: "signature: [UInt8]", public_key: "publicKey: [UInt8]", peer_public_key: "publicKey: [UInt8]",
  };
  function emit(family, operation, name, method, inputs, result) {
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
    const args = inputs.map(field => {
      if (!Object.hasOwn(parameters, field.name)) throw new TypeError("unbound platform argument");
      return parameters[field.name];
    });
    const labels = args.map(arg => arg.split(":")[0]);
    lines.push("  public static func " + name + "(",
      "    _ algorithm: ReallyMe" + family + "Algorithm,", args.map(arg => "    " + arg).join(",\n"),
      "  ) throws(ReallyMeCryptoError)" + (result ? " -> " + result : "") + " {",
      "    guard algorithm == ." + swiftCase(suite) + " else { throw ReallyMeCryptoError.unsupportedAlgorithm }",
      "    " + (result ? "return " : "") + "try ReallyMeP256SecureEnclave" + (signing ? "Ecdsa" : "Ecdh") +
        "." + method + "(", labels.map(label => "      " + label + ": " + label).join(",\n"), "    )", "  }", "");
  }
  for (const [family, suffix] of [["Signature", "Signing"], ["KeyAgreement", "KeyAgreement"]]) {
    const inputs = generate.slice(3, 6).filter(field => field.name !== "policy" || family === "Signature");
    emit(family, "GENERATE", "generateSecureEnclave" + suffix + "KeyPair", "generateKeyPair", inputs,
      "ReallyMe" + family + "HandleKeyPair");
    emit(family, "DELETE", "deleteSecureEnclave" + suffix + "Key", "deleteKey", remove, null);
  }
  emit("Signature", "GET_PUBLIC_KEY", "deriveSecureEnclaveSigningPublicKey", "derivePublicKey", lookup, "[UInt8]");
  emit("Signature", "SIGN", "signWithPrivateKeyHandle", "sign", [sign[1], sign[0], sign[2]], "[UInt8]");
  emit("Signature", "VERIFY", "verifySecureEnclaveSignature", "verify", verify.slice(1), null);
  emit("KeyAgreement", "DERIVE_SHARED_SECRET", "deriveSharedSecretWithPrivateKeyHandle", "deriveSharedSecret",
    agree.toReversed(), "[UInt8]");
  lines.pop();
  return [...lines, "}", ""].join("\n");
}
