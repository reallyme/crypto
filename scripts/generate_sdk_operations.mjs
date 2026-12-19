// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// These are presentation names and provider selections. Resolve the actual
// parameters and result owners from the paired oneof branches.
const methods = [
  ["hash", "Hash", "hash"], ["seal", "Aead", "aead_seal"], ["open", "Aead", "aead_open"],
  ["authenticate", "Mac", "mac_authenticate"], ["verifyMac", "Mac", "mac_verify"],
  ["deriveKey", "Kdf", "kdf_derive_key"], ["deriveArgon2id", "Kdf", "argon2id_derive"],
  ["deriveHkdf", "Kdf", "hkdf_derive"], ["deriveJwaConcatKdfSha256", "Kdf", "jwa_concat_kdf_sha256_derive"],
  ["deriveKmac256", "Kdf", "kmac256_derive"], ["wrapKey", "KeyWrap", "key_wrap"], ["unwrapKey", "KeyWrap", "key_unwrap"],
  ["generateKeyPair", "Signature", "signature_generate_key_pair"], ["deriveKeyPair", "Signature", "signature_derive_key_pair"],
  ["sign", "Signature", "signature_sign"], ["signBip340Schnorr", "Signature", "bip340_schnorr_sign"],
  ["verify", "Signature", "signature_verify"], ["verify", "Signature", "rsa_verify"],
  ["deriveSharedSecret", "KeyAgreement", "key_agreement_derive_shared_secret"],
  ["deriveKeyAgreementKeyPair", "KeyAgreement", "key_agreement_derive_key_pair"],
  ["generateKemKeyPair", "Kem", "kem_generate_key_pair"], ["deriveKemKeyPair", "Kem", "kem_derive_key_pair"],
  ["encapsulate", "Kem", "kem_encapsulate"], ["decapsulate", "Kem", "kem_decapsulate"],
  ["sealHpke", "Hpke", "hpke_seal"], ["openHpke", "Hpke", "hpke_open"],
];

const prefix = ".reallyme.crypto.v1.";
function argument(field, family) {
  const name = field.name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase());
  if (field.type === "TYPE_BYTES" && !["algorithm", "kdfVersion", "publicKeyEncoding", "iterations", "outputLength"].includes(name)) return [name === "input" ? "bytes" : name, "bytes"];
  if (field.type === "TYPE_UINT32" && name === "iterations") return [name, "uint32"];
  if (field.type === "TYPE_UINT32" && name === "outputLength") return [name, "length"];
  if (field.type === "TYPE_MESSAGE" && field.typeName === prefix + "CryptoAlgorithmIdentifier" && name === "algorithm") {
    return family === "Hpke" ? ["suite", "ReallyMeHpkeSuite"] : [name, "ReallyMe" + family + "Algorithm"];
  }
  if (field.type === "TYPE_ENUM" && name === "kdfVersion" && field.typeName === prefix + "Argon2idKdfVersion") {
    return [name, "Argon2idKdfVersion"];
  }
  if (field.type === "TYPE_ENUM" && name === "publicKeyEncoding" && field.typeName === prefix + "RsaPublicKeyDerEncoding") {
    return [name, "ReallyMeRsaPublicKeyDerEncoding"];
  }
  throw new TypeError("unmapped SDK argument " + name);
}

// Reused result messages are the exceptions to the schema's operation-based
// naming convention. A replacement with the same native representation must
// still fail generation.
function verifyPair(key, request, output) {
  const base = key.split("_").map(word => word[0].toUpperCase() + word.slice(1)).join("");
  const result = key.endsWith("_key_pair") ? "KeyPair"
    : key.endsWith("_verify") ? "VerificationResult"
    : ({bip340_schnorr_sign: "SignatureSignResult", kem_encapsulate: "KemEncapsulation",
        argon2id_derive: "KdfDeriveKeyResult", hpke_seal: "HpkeSealedMessage"})[key] ?? base + "Result";
  if (!Number.isSafeInteger(request.number) || request.number < 1 || request.number !== output.number || request.typeName !== prefix + "Crypto" + base + "Request" ||
      output.typeName !== prefix + "Crypto" + result) throw new TypeError("unpaired SDK operation " + key);
}

function resultOwner(branch, fields, family) {
  const identifier = fields[0];
  if (identifier?.name !== "algorithm" || identifier.type !== "TYPE_MESSAGE" ||
      identifier.typeName !== prefix + "CryptoAlgorithmIdentifier") throw new TypeError("invalid SDK result selector");
  const shape = {
    CryptoKeyPair: "public_key secret_key",
    CryptoKemEncapsulation: "ciphertext shared_secret",
    CryptoHpkeSealedMessage: "encapsulated_key ciphertext",
  }[branch.typeName.slice(prefix.length)];
  if (shape && (fields.slice(1).some(field => field.type !== "TYPE_BYTES") ||
      fields.slice(1).map(field => field.name).join(" ") !== shape)) throw new TypeError("invalid SDK result ownership");
  switch (branch.typeName) {
    case prefix + "CryptoKeyPair": return "ReallyMe" + family + "KeyPair";
    case prefix + "CryptoKemEncapsulation": return "ReallyMeKemEncapsulation";
    case prefix + "CryptoHpkeSealedMessage": return "ReallyMeHpkeSealedMessage";
    case prefix + "CryptoVerificationResult":
      if (fields.length !== 3 || fields[1].name !== "status" || fields[1].type !== "TYPE_ENUM" ||
          fields[1].typeName !== prefix + "CryptoVerificationStatus" || fields[2].name !== "error" ||
          fields[2].type !== "TYPE_MESSAGE" || fields[2].typeName !== prefix + "CryptoError") {
        throw new TypeError("invalid SDK verification result");
      }
      return "void";
    default:
      if (fields.length !== 2 || fields[0].name !== "algorithm" || fields[1].type !== "TYPE_BYTES") {
        throw new TypeError("unmapped SDK result " + branch.name);
      }
      return "bytes";
  }
}

// Both transports return the same binary oneof. Verify the field identity,
// number and presence together before exposing either SDK binding.
export function responseTransports(document) {
  const response = document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.messageType ?? []).find(type => type.name === "CryptoOperationResponse");
  const expected = [["result", "CryptoOperationResult"], ["error", "CryptoError"]];
  if (response?.oneofDecl?.length !== 1 || response.oneofDecl[0].name !== "outcome" ||
      response.field?.length !== expected.length || expected.some(([key, type], index) =>
        !response.field.some(field => field.name === key && field.number === index + 1 &&
          field.oneofIndex === 0 && field.type === "TYPE_MESSAGE" && field.typeName === prefix + type &&
          field.label === "LABEL_OPTIONAL" && !field.proto3Optional))) {
    throw new TypeError("unexpected operation response");
  }
  return [["processOperationResponse", "request"], ["processOperationResponseJson", "requestJson"]];
}

export function sdkProvider(family, key, method) {
  if (family === "Signature") {
    // RSA needs a DER format, BIP340 signing needs auxiliary randomness,
    // and SLH-DSA reconstruction takes three separate seed components.
    if (key.startsWith("RSA_")) return null;
    if (key === "BIP340_SCHNORR_SECP256K1_SHA256") return method === "sign" ? null : "Bip340Schnorr";
    if (key.startsWith("SLH_DSA_")) return method === "deriveKeyPair" ? null : "SlhDsa";
    if (key.startsWith("ML_DSA_")) return "MlDsa";
    if (key === "ED25519") return "Ed25519";
    if (key === "ECDSA_SECP256K1_SHA256") return "Secp256k1";
    const nist = /^ECDSA_(P256_SHA256|P384_SHA384|P521_SHA512)$/u.exec(key);
    if (nist) return nist[1].split("_")[0] + "Ecdsa";
  } else if (family === "Kem") {
    if (key.startsWith("ML_KEM_")) return "MlKem";
    if (key === "X_WING_768") return "XWing";
  } else if (family === "KeyAgreement") {
    if (key === "X25519") return "X25519";
    if (/^P(256|384|521)_ECDH$/u.test(key)) return key.split("_")[0] + "Ecdh";
  }
  throw new TypeError("unreviewed SDK provider " + key);
}

export function* sdkOperations(document) {
  const messages = new Map(document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.messageType ?? []).map(message => [prefix + message.name, message]));
  const branch = (kind, key) => {
    const field = messages.get(prefix + "CryptoOperation" + kind).field.find(item => item.name === key);
    if (field?.label !== "LABEL_OPTIONAL" || field.type !== "TYPE_MESSAGE" || field.oneofIndex !== 0 || field.proto3Optional) {
      throw new TypeError("absent SDK " + kind + " branch " + key);
    }
    return field;
  };
  function payload(field) {
    const fields = [...messages.get(field.typeName).field].sort((a, b) => a.number - b.number);
    if (fields.some((item, index) => item.label !== "LABEL_OPTIONAL" || item.proto3Optional ||
        item.oneofIndex !== undefined || item.number !== index + 1)) throw new TypeError("invalid SDK payload " + field.name);
    return fields;
  }
  responseTransports(document);
  for (const [name, family, key] of methods) {
    const request = branch("Request", key);
    const output = branch("Result", key);
    verifyPair(key, request, output);
    const fields = payload(request);
    // Native buffers already verify the other byte permutations. The
    // remaining SDK calls also need stable positional order for native callers.
    const expected = {
      kdf_derive_key: "algorithm password salt iterations output_length",
      rsa_verify: "algorithm signature message public_key_der public_key_encoding",
      argon2id_derive: "algorithm kdf_version secret salt",
      hkdf_derive: "algorithm input_key_material salt info output_length",
      kmac256_derive: "algorithm key context customization output_length",
      jwa_concat_kdf_sha256_derive: "algorithm shared_secret algorithm_id party_u_info party_v_info output_length",
      hpke_seal: "algorithm recipient_public_key info aad plaintext",
      hpke_open: "algorithm recipient_secret_key encapsulated_key info aad ciphertext",
    }[key];
    if (expected && fields.map(field => field.name).join(" ") !== expected) {
      throw new TypeError("unexpected SDK argument order " + key);
    }
    const params = fields.map(field => argument(field, family));
    if (key === "argon2id_derive") {
      if (params.shift()?.[0] !== "algorithm") throw new TypeError("invalid Argon2id selector");
    }
    const outputs = payload(output);
    yield { name, family, key, params, inputs: fields, outputs, result: resultOwner(output, outputs, family) };
  }
}

// Both native SDKs expose the same signature inputs. Only the representation
// of a returned key pair and the BIP-340 message label differ.
export function fixedSignatureMethods({signature, bipInputs}, bip = false) {
  const seed = signature.generate_keypair_from_seed;
  return [
    ["generateKeyPair", signature.generate_keypair.inputs, signature.generate_keypair.outputs],
    ["deriveKeyPair", seed.inputs, seed.outputs],
    ["derivePublicKey", seed.inputs, seed.outputs.slice(0, 1)],
    ["sign", bip ? bipInputs : signature.sign.inputs, signature.sign.outputs],
    ["verify", signature.verify.inputs, signature.verify.outputs],
  ].map(([method, inputs, outputs]) => ({
    method, outputs,
    args: inputs.map(name => bip && name === "message" ? "message32" :
      name.replace(/_([a-z])/gu, (_, letter) => letter.toUpperCase())),
  }));
}
