// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { test } from "node:test";
const bundledWasm = await import("../dist/wasm/reallyme_crypto_wasm.js");
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { ed25519 as nobleEd25519 } from "@noble/curves/ed25519.js";
import {
  aes128GcmOpen,
  aes128GcmSeal,
  aes192GcmOpen,
  aes192GcmSeal,
  aes256GcmOpen,
  aes256GcmSeal,
  aes256GcmSivOpen,
  aes256GcmSivSeal,
  aes128KwUnwrapKey,
  aes128KwWrapKey,
  aes192KwUnwrapKey,
  aes192KwWrapKey,
  aes256KwUnwrapKey,
  aes256KwWrapKey,
  argon2idDeriveKey,
  chacha20Poly1305Open,
  chacha20Poly1305Seal,
  hpkeOpenBase,
  hpkeSealBase,
  initSync,
  kmac256Derive,
  mlKem1024Decapsulate,
  mlKem1024DeriveKeypair,
  mlKem1024Encapsulate,
  mlKem1024GenerateKeypair,
  mlDsa44DeriveKeypair,
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
  mlDsa44Verify,
  mlDsa65DeriveKeypair,
  mlDsa65GenerateKeypair,
  mlDsa65Sign,
  mlDsa65Verify,
  mlDsa87DeriveKeypair,
  mlDsa87GenerateKeypair,
  mlDsa87Sign,
  mlDsa87Verify,
  mlKem512Decapsulate,
  mlKem512DeriveKeypair,
  mlKem512Encapsulate,
  mlKem512GenerateKeypair,
  mlKem768Decapsulate,
  mlKem768DeriveKeypair,
  mlKem768Encapsulate,
  mlKem768GenerateKeypair,
  processOperationResponse as wasmProcessOperationResponse,
  processOperationResponseJson as wasmProcessOperationResponseJson,
  rsaVerifyPkcs1v15,
  rsaVerifyPss,
  slhDsaGenerateKeypair,
  slhDsaDeriveKeypair,
  slhDsaSign,
  slhDsaVerify,
  xchacha20Poly1305Open,
  xchacha20Poly1305Seal,
  xWing768Decapsulate,
  xWing768DeriveKeypair,
  xWing768Encapsulate,
  xWing768GenerateKeypair,
} from "../dist/wasm/reallyme_crypto_wasm.js";
import {
  canonicalizeJsonText as codecCanonicalizeJsonText,
  ReallyMeCodecError,
} from "@reallyme/codec";
import { installCodecWasmProvider } from "../scripts/codec-wasm-provider.mjs";
import { readIndependentProviderBytes, readIndependentProviderBytesInRange } from "../dist/validateBytes.js";

import {
  compiledProviders,
  BIP340_SCHNORR_SIGNATURE_LENGTH,
  ED25519_SIGNATURE_LENGTH,
  createReallyMeCrypto,
  createReallyMeWasmProvider,
  installReallyMeWasmProvider,
  REALLYME_AEAD_ALGORITHMS,
  REALLYME_HASH_ALGORITHMS,
  REALLYME_HPKE_SUITES,
  REALLYME_KDF_ALGORITHMS,
  REALLYME_KEM_ALGORITHMS,
  REALLYME_KEY_AGREEMENT_ALGORITHMS,
  REALLYME_KEY_WRAP_ALGORITHMS,
  REALLYME_MAC_ALGORITHMS,
  REALLYME_SIGNATURE_ALGORITHMS,
  ReallyMeCrypto,
  ReallyMeCryptoError,
  ReallyMeAesKw,
  bestEffortClear,
  ReallyMeDigest,
  ReallyMeEd25519,
  ReallyMeArgon2id,
  ReallyMeBip340Schnorr,
  ReallyMeP256Ecdsa,
  ReallyMeP256Ecdh,
  ReallyMeP384Ecdh,
  ReallyMeP384Ecdsa,
  ReallyMeP521Ecdh,
  ReallyMeP521Ecdsa,
  ReallyMeHpke,
  ReallyMeJwk,
  ReallyMeJwaConcatKdf,
  ReallyMeKmac,
  KMAC256_MAX_CONTEXT_LENGTH,
  KMAC256_MAX_CUSTOMIZATION_LENGTH,
  KMAC256_MAX_KEY_LENGTH,
  ReallyMeMlDsa,
  ReallyMeMlKem,
  ReallyMeRsa,
  ReallyMeSecp256k1,
  ReallyMeSlhDsa,
  ReallyMeX25519,
  ReallyMeXWing,
  Argon2idKdfVersion,
  HPKE_P256_PUBLIC_KEY_LENGTH,
  HPKE_X25519_PUBLIC_KEY_LENGTH,
  ML_DSA_44_PUBLIC_KEY_LENGTH,
  ML_DSA_44_SIGNATURE_LENGTH,
  ML_DSA_65_PUBLIC_KEY_LENGTH,
  ML_DSA_65_SIGNATURE_LENGTH,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH,
  ML_DSA_SECRET_KEY_LENGTH,
  ML_KEM_1024_CIPHERTEXT_LENGTH,
  ML_KEM_1024_PUBLIC_KEY_LENGTH,
  ML_KEM_512_CIPHERTEXT_LENGTH,
  ML_KEM_512_PUBLIC_KEY_LENGTH,
  ML_KEM_768_CIPHERTEXT_LENGTH,
  ML_KEM_768_PUBLIC_KEY_LENGTH,
  ML_KEM_SECRET_KEY_LENGTH,
  ML_KEM_SHARED_SECRET_LENGTH,
  P256_ECDSA_DER_SIGNATURE_MAX_LENGTH,
  P384_ECDSA_DER_SIGNATURE_MAX_LENGTH,
  P521_ECDSA_DER_SIGNATURE_MAX_LENGTH,
  P256_ECDH_SHARED_SECRET_LENGTH,
  P384_ECDH_SHARED_SECRET_LENGTH,
  P521_ECDH_SHARED_SECRET_LENGTH,
  processOperationResponse,
  processOperationResponseJson,
  SECP256K1_SIGNATURE_LENGTH,
  SLH_DSA_SHA2_128S_KEYGEN_SEED_LENGTH,
  SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH,
  SLH_DSA_SHA2_128S_SECRET_KEY_LENGTH,
  SLH_DSA_SHA2_128S_SIGNATURE_LENGTH,
  X_WING_768_CIPHERTEXT_LENGTH,
  X_WING_768_PUBLIC_KEY_LENGTH,
  X_WING_SECRET_KEY_LENGTH,
  X_WING_SHARED_SECRET_LENGTH,
  X25519_SHARED_SECRET_LENGTH,
} from "../dist/index.js";
import {
  AeadAlgorithm,
  CryptoAlgorithmFamily,
  CryptoErrorSchema,
  CryptoErrorReason,
  CryptoOperationRequestSchema,
  CryptoOperationResponseSchema,
  CryptoPrimitiveErrorSchema,
  CryptoProviderErrorSchema,
  CryptoProviderSupportStatus,
  CryptoVerificationResultSchema,
  CryptoVerificationStatus,
  HashAlgorithm,
  KdfAlgorithm,
  KeyAgreementAlgorithm,
  MulticodecKeyAlgorithm,
  ShakeAlgorithm,
  SignatureAlgorithm,
  aeadAlgorithmFromProto,
  aeadAlgorithmToProto,
  hashAlgorithmFromProto,
  hashAlgorithmToProto,
  kdfAlgorithmFromProto,
  kdfAlgorithmToProto,
  keyAgreementAlgorithmFromProto,
  keyAgreementAlgorithmToProto,
  cryptoErrorFromProtoBytes,
  cryptoErrorToProtoBytes,
  cryptoWireErrorFromProtoBytes,
  cryptoWireErrorTryNew,
  cryptoWireErrorToFacadeError,
  cryptoWireErrorToProtoBytes,
  jsonWebKeyFromProto,
  jsonWebKeyFromProtoBytes,
  jsonWebKeySetFromProto,
  jsonWebKeySetFromProtoBytes,
  jsonWebKeySetToProtoBytes,
  jsonWebKeyToProto,
  jsonWebKeyToProtoBytes,
  hpkeSealedMessageFromProtoBytes,
  hpkeSealedMessageToProtoBytes,
  kemEncapsulationFromProtoBytes,
  kemEncapsulationToProtoBytes,
  kemKeyPairFromProtoBytes,
  kemKeyPairToProtoBytes,
  keyAgreementKeyPairFromProtoBytes,
  keyAgreementKeyPairToProtoBytes,
  multicodecKeyAlgorithmFromProto,
  providerCapabilitySetFromProtoBytes,
  providerCapabilitySetToProtoBytes,
  signatureAlgorithmFromProto,
  signatureAlgorithmToProto,
  signatureKeyPairFromProtoBytes,
  signatureKeyPairToProto,
  signatureKeyPairToProtoBytes,
  verificationErrorToProto,
  verificationResultFromProtoBytes,
  verificationResultToProto,
  verificationResultToProtoBytes,
} from "../dist/proto.js";
import { createWasmProviderFromModule } from "../dist/wasmProvider.js";

test("package entry point supports synchronous CommonJS loading", () => {
  const require = createRequire(import.meta.url);
  const packageApi = require("@reallyme/crypto");
  assert.equal(typeof packageApi.ReallyMeCrypto, "object");
  assert.equal(typeof packageApi.createReallyMeWasmProvider, "function");
});

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const bytes = (hexString) => Uint8Array.from(Buffer.from(hexString, "hex"));
const base64UrlBytes = (base64url) =>
  Uint8Array.from(Buffer.from(base64url, "base64url"));
const assertUnsupportedAlgorithm = (operation) => {
  assert.throws(
    operation,
    (error) => error instanceof ReallyMeCryptoError && error.code === "unsupported-algorithm",
  );
};
const assertReallyMeError = (operation, code) => {
  assert.throws(
    operation,
    (error) => error instanceof ReallyMeCryptoError && error.code === code,
  );
};
const wasmBytes = readFileSync(
  new URL("../dist/wasm/reallyme_crypto_wasm_bg.wasm", import.meta.url),
);
initSync({ module: wasmBytes });
const codecWasmBytes = readFileSync(
  new URL(import.meta.resolve("@reallyme/codec/wasm/reallyme_codec_wasm_bg.wasm")),
);
installCodecWasmProvider(codecWasmBytes);
const wasmProviderModule = {
  processOperationResponse: wasmProcessOperationResponse,
  processOperationResponseJson: wasmProcessOperationResponseJson,
  aes128GcmOpen,
  aes128GcmSeal,
  aes192GcmOpen,
  aes192GcmSeal,
  aes256GcmOpen,
  aes256GcmSeal,
  aes256GcmSivOpen,
  aes256GcmSivSeal,
  aes128KwUnwrapKey,
  aes128KwWrapKey,
  aes192KwUnwrapKey,
  aes192KwWrapKey,
  aes256KwUnwrapKey,
  aes256KwWrapKey,
  argon2idDeriveKey,
  kmac256Derive,
  chacha20Poly1305Open,
  chacha20Poly1305Seal,
  hpkeOpenBase,
  hpkeSealBase,
  mlDsa44DeriveKeypair,
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
  mlDsa44Verify,
  mlDsa65DeriveKeypair,
  mlDsa65GenerateKeypair,
  mlDsa65Sign,
  mlDsa65Verify,
  mlDsa87DeriveKeypair,
  mlDsa87GenerateKeypair,
  mlDsa87Sign,
  mlDsa87Verify,
  mlKem1024Decapsulate,
  mlKem1024DeriveKeypair,
  mlKem1024Encapsulate,
  mlKem1024GenerateKeypair,
  mlKem512Decapsulate,
  mlKem512DeriveKeypair,
  mlKem512Encapsulate,
  mlKem512GenerateKeypair,
  mlKem768Decapsulate,
  mlKem768DeriveKeypair,
  mlKem768Encapsulate,
  mlKem768GenerateKeypair,
  rsaVerifyPkcs1v15,
  rsaVerifyPss,
  slhDsaGenerateKeypair,
  slhDsaDeriveKeypair,
  slhDsaSign,
  slhDsaVerify,
  xchacha20Poly1305Open,
  xchacha20Poly1305Seal,
  xWing768Decapsulate,
  xWing768DeriveKeypair,
  xWing768Encapsulate,
  xWing768GenerateKeypair,
};
const installedWasmProvider = createReallyMeWasmProvider(wasmProviderModule);
assertReallyMeError(
  () => installReallyMeWasmProvider({ ...wasmProviderModule, mlDsa44Verify: () => undefined }),
  "provider-failure",
);
installReallyMeWasmProvider(bundledWasm);

test("explicit facades reject untrusted WASM verification providers", () => {
  const forgedModule = {
    ...wasmProviderModule,
    mlDsa44Verify: () => undefined,
    slhDsaVerify: () => undefined,
    rsaVerifyPss: () => undefined,
  };
  assertReallyMeError(() => createReallyMeWasmProvider(forgedModule), "provider-failure");
  const forgedProvider = createWasmProviderFromModule(forgedModule);
  assertReallyMeError(
    () => createReallyMeCrypto({ wasmProvider: forgedProvider }),
    "provider-failure",
  );
  assertReallyMeError(
    () => createReallyMeCrypto({ wasmProvider: { ...installedWasmProvider } }),
    "provider-failure",
  );
  assert.equal(Object.isFrozen(installedWasmProvider), true);
});

test("crypto facades cannot have verification methods replaced", () => {
  const facade = createReallyMeCrypto({ wasmProvider: installedWasmProvider });
  assert.equal(Object.isFrozen(facade), true);
  assert.throws(() => {
    facade.verify = () => undefined;
  }, TypeError);
});

test("package-global WASM provider is frozen after first install", () => {
  assertReallyMeError(
    () => installReallyMeWasmProvider(wasmProviderModule),
    "provider-failure",
  );
});

test("a WASM trap poisons all wrappers from the same provider module", () => {
  const module = {
    ...wasmProviderModule,
    argon2idDeriveKey: () => {
      throw new WebAssembly.RuntimeError("trap");
    },
  };
  const first = createWasmProviderFromModule(module);
  const second = createWasmProviderFromModule(module);
  assertReallyMeError(
    () => first.argon2idDeriveKey(1, new Uint8Array(), new Uint8Array()),
    "provider-failure",
  );
  assertReallyMeError(() => second.mlDsa44GenerateKeypair(), "provider-failure");
});

test("explicit crypto provider instances isolate WASM-backed routes", () => {
  const providerA = createReallyMeWasmProvider(wasmProviderModule);
  const providerB = createReallyMeWasmProvider(wasmProviderModule);
  assert.notEqual(providerA, providerB);
  const cryptoA = createReallyMeCrypto({ wasmProvider: providerA });
  const cryptoB = createReallyMeCrypto({ wasmProvider: providerB });
  const keyA = new Uint8Array(32).fill(0x11);
  const keyB = new Uint8Array(32).fill(0x22);
  const nonce = new Uint8Array(12);
  const aad = new Uint8Array();
  const plaintext = Uint8Array.of(1, 2, 3);
  const first = cryptoA.seal("AES-256-GCM-SIV", keyA, nonce, aad, plaintext);
  const second = cryptoB.seal("AES-256-GCM-SIV", keyB, nonce, aad, plaintext);
  assert.notDeepEqual(first, second);
  assert.deepEqual(cryptoA.open("AES-256-GCM-SIV", keyA, nonce, aad, first), plaintext);
  assert.deepEqual(cryptoB.open("AES-256-GCM-SIV", keyB, nonce, aad, second), plaintext);
  assertReallyMeError(() => cryptoA.open("AES-256-GCM-SIV", keyA, nonce, aad, second), "authentication-failed");
  assertReallyMeError(() => cryptoB.open("AES-256-GCM-SIV", keyB, nonce, aad, first), "authentication-failed");
});

test("explicit crypto provider instances fail closed without WASM provider", () => {
  const crypto = createReallyMeCrypto();
  const key = new Uint8Array(32);
  const nonce = new Uint8Array(12);
  const salt = new TextEncoder().encode("somesaltvalue1234");

  assertReallyMeError(
    () => crypto.processOperationResponse(null),
    "invalid-input",
  );
  assertReallyMeError(
    () => crypto.processOperationResponse(new Uint8Array()),
    "provider-failure",
  );
  assertReallyMeError(
    () => crypto.processOperationResponseJson(new TextEncoder().encode("{}")),
    "provider-failure",
  );
  assertReallyMeError(
    () => crypto.deriveKey("Argon2id", new TextEncoder().encode("password"), salt, 1, 16),
    "unsupported-algorithm",
  );
  assertReallyMeError(
    () => crypto.deriveKey("Argon2id", new TextEncoder().encode("password"), salt, 1, 32),
    "unsupported-algorithm",
  );
  assertReallyMeError(
    () => crypto.deriveArgon2id(Argon2idKdfVersion.V1, new TextEncoder().encode("password"), salt),
    "provider-failure",
  );
  assertReallyMeError(
    () => crypto.seal("AES-256-GCM", key, nonce, new Uint8Array(), new Uint8Array()),
    "provider-failure",
  );
  assertReallyMeError(
    () => crypto.seal("AES-256-GCM-SIV", key, nonce, new Uint8Array(), new Uint8Array()),
    "provider-failure",
  );
  assertReallyMeError(
    () => crypto.open("AES-256-GCM-SIV", key, nonce, new Uint8Array(), new Uint8Array(16)),
    "provider-failure",
  );
  assertReallyMeError(
    () => crypto.generateKemKeyPair("ML-KEM-768"),
    "provider-failure",
  );
  assertReallyMeError(
    () => crypto.deriveKemKeyPair("X-Wing-768", new Uint8Array(32)),
    "provider-failure",
  );
});

test("explicit crypto provider instances preserve unsupported algorithm failures", () => {
  const crypto = createReallyMeCrypto();
  const empty = new Uint8Array();

  assertUnsupportedAlgorithm(() => crypto.generateKeyPair("RSA-PKCS1v15-SHA256"));
  assertUnsupportedAlgorithm(() =>
    crypto.deriveHkdf("Argon2id", empty, empty, empty, 32),
  );
  assertUnsupportedAlgorithm(() =>
    crypto.verifyRsa(
      "Ed25519",
      new Uint8Array(64),
      empty,
      new Uint8Array([0x30]),
      "SPKI",
    ),
  );
});

test("low-level WASM provider creation and throws map to typed failures", () => {
  assertReallyMeError(() => createWasmProviderFromModule(null), "provider-failure");
  assertReallyMeError(
    () =>
      createWasmProviderFromModule({
        ...wasmProviderModule,
        aes256GcmSeal: 1,
      }),
    "provider-failure",
  );

  const throwingProvider = createWasmProviderFromModule({
    ...wasmProviderModule,
    argon2idDeriveKey: () => {
      throw 1;
    },
  });
  assertReallyMeError(
    () =>
      throwingProvider.argon2idDeriveKey(
        Argon2idKdfVersion.V1,
        new TextEncoder().encode("password"),
        new TextEncoder().encode("somesaltvalue1234"),
      ),
    "invalid-input",
  );
});

test("ambient globals cannot satisfy explicit WASM provider functions", () => {
  const globalName = "mlKem512GenerateKeypair";
  const original = globalThis[globalName];
  globalThis[globalName] = () => ({
    publicKey: new Uint8Array(ML_KEM_512_PUBLIC_KEY_LENGTH),
    secretKey: new Uint8Array(ML_KEM_SECRET_KEY_LENGTH),
  });
  try {
    assertReallyMeError(
      () => createWasmProviderFromModule(Object.create(null)),
      "provider-failure",
    );
  } finally {
    if (original === undefined) {
      delete globalThis[globalName];
    } else {
      globalThis[globalName] = original;
    }
  }
});

test("explicit crypto provider instances do not leak into one another", () => {
  const isolatedCrypto = createReallyMeCrypto({ wasmProvider: createReallyMeWasmProvider(wasmProviderModule) });
  const missingProviderCrypto = createReallyMeCrypto();
  const key = new Uint8Array(32);
  const nonce = new Uint8Array(12);
  const aad = new Uint8Array();
  const plaintext = Uint8Array.of(1, 2, 3);
  const sealed = isolatedCrypto.seal("AES-256-GCM-SIV", key, nonce, aad, plaintext);
  assertReallyMeError(() => missingProviderCrypto.seal("AES-256-GCM-SIV", key, nonce, aad, plaintext), "provider-failure");
  assert.deepEqual(ReallyMeCrypto.open("AES-256-GCM-SIV", key, nonce, aad, sealed), plaintext);
});

test("proto adapters round-trip supported algorithms and reject reserved values", () => {
  assert.equal(signatureAlgorithmFromProto(SignatureAlgorithm.ED25519), "Ed25519");
  assert.equal(
    signatureAlgorithmToProto("BIP340-Schnorr-secp256k1-SHA256"),
    SignatureAlgorithm.BIP340_SCHNORR_SECP256K1_SHA256,
  );
  assert.equal(hashAlgorithmFromProto(HashAlgorithm.SHA2_256), "SHA2-256");
  assert.equal(hashAlgorithmToProto("SHA3-512"), HashAlgorithm.SHA3_512);
  assert.equal(aeadAlgorithmFromProto(AeadAlgorithm.AES_128_GCM), "AES-128-GCM");
  assert.equal(aeadAlgorithmToProto("AES-128-GCM"), AeadAlgorithm.AES_128_GCM);
  assert.equal(aeadAlgorithmFromProto(AeadAlgorithm.AES_192_GCM), "AES-192-GCM");
  assert.equal(aeadAlgorithmToProto("AES-192-GCM"), AeadAlgorithm.AES_192_GCM);
  assert.equal(
    keyAgreementAlgorithmFromProto(KeyAgreementAlgorithm.P384_ECDH),
    "P-384-ECDH",
  );
  assert.equal(
    keyAgreementAlgorithmToProto("P-521-ECDH"),
    KeyAgreementAlgorithm.P521_ECDH,
  );
  assert.equal(
    kdfAlgorithmFromProto(KdfAlgorithm.JWA_CONCAT_KDF_SHA256),
    "JWA-CONCAT-KDF-SHA256",
  );
  assert.equal(
    kdfAlgorithmToProto("JWA-CONCAT-KDF-SHA256"),
    KdfAlgorithm.JWA_CONCAT_KDF_SHA256,
  );
  assert.equal(
    multicodecKeyAlgorithmFromProto(MulticodecKeyAlgorithm.ML_KEM_768_PUB),
    "mlkem-768-pub",
  );
  assert.equal(CryptoErrorReason.PRIMITIVE_VERIFICATION_FAILED, 121);
  assertUnsupportedAlgorithm(() => hashAlgorithmFromProto(HashAlgorithm.UNSPECIFIED));
  assertUnsupportedAlgorithm(() =>
    multicodecKeyAlgorithmFromProto(MulticodecKeyAlgorithm.ED25519_PRIV),
  );
  assertUnsupportedAlgorithm(() => signatureAlgorithmFromProto(65_535));
});

test("proto adapters round-trip typed crypto errors", () => {
  const encoded = cryptoErrorToProtoBytes(new ReallyMeCryptoError("invalid-signature"));
  const decoded = cryptoErrorFromProtoBytes(encoded);
  const authEncoded = cryptoErrorToProtoBytes(
    new ReallyMeCryptoError("authentication-failed"),
  );
  const authDecoded = cryptoErrorFromProtoBytes(authEncoded);

  assert.equal(decoded.code, "invalid-signature");
  assert.equal(authDecoded.code, "authentication-failed");
  assert.equal(cryptoErrorFromProtoBytes(new Uint8Array([0xff])).code, "invalid-input");
});

test("proto wire errors preserve branch and exact reason", () => {
  const wireError = {
    branch: "primitive",
    reason: CryptoErrorReason.PRIMITIVE_INVALID_PRIVATE_KEY,
  };
  const decoded = cryptoWireErrorFromProtoBytes(cryptoWireErrorToProtoBytes(wireError));

  assert.equal(decoded.branch, "primitive");
  assert.equal(decoded.reason, CryptoErrorReason.PRIMITIVE_INVALID_PRIVATE_KEY);
});

test("all protobuf error reasons project to stable SDK codes", () => {
  const canonical = [
    ["invalid-input", "primitive", CryptoErrorReason.PRIMITIVE_INVALID_PARAMETER],
    ["invalid-signature", "primitive", CryptoErrorReason.PRIMITIVE_INVALID_SIGNATURE],
    ["authentication-failed", "primitive", CryptoErrorReason.PRIMITIVE_AUTHENTICATION_FAILED],
    ["provider-failure", "backend", CryptoErrorReason.BACKEND_INTERNAL],
    ["unsupported-algorithm", "provider", CryptoErrorReason.PROVIDER_UNSUPPORTED_ALGORITHM],
  ];
  for (const [code, branch, reason] of canonical) {
    const bytes = cryptoErrorToProtoBytes(new ReallyMeCryptoError(code));
    assert.deepEqual(cryptoWireErrorFromProtoBytes(bytes), { branch, reason, reasonCode: reason });
    assert.equal(cryptoErrorFromProtoBytes(bytes).code, code);
  }

  for (const reason of Object.values(CryptoErrorReason)) {
    if (typeof reason !== "number" || reason === CryptoErrorReason.UNSPECIFIED) continue;
    const branch = reason < 200 ? "primitive" : reason < 300 ? "provider" : "backend";
    const result = cryptoWireErrorTryNew(branch, reason);
    assert.equal(result.ok, true);
    const bytes = cryptoWireErrorToProtoBytes(result.value);
    assert.deepEqual(cryptoWireErrorFromProtoBytes(bytes), result.value);
    assert.ok(canonical.some(([code]) => code === cryptoErrorFromProtoBytes(bytes).code));
  }

  assert.deepEqual(cryptoWireErrorTryNew("provider", CryptoErrorReason.BACKEND_INTERNAL), {
    ok: false,
    error: "branch-reason-mismatch",
  });
  assert.deepEqual(cryptoWireErrorTryNew("primitive", 100.5), {
    ok: false,
    error: "reason-code-out-of-range",
  });
  const invalidCode = cryptoErrorToProtoBytes(new ReallyMeCryptoError("__proto__"));
  assert.equal(cryptoErrorFromProtoBytes(invalidCode).code, "invalid-input");
});

test("proto wire errors preserve future branch reason codes", () => {
  const encoded = toBinary(
    CryptoErrorSchema,
    create(CryptoErrorSchema, {
      error: {
        case: "primitive",
        value: create(CryptoPrimitiveErrorSchema, { reason: 199 }),
      },
    }),
  );
  const wire = cryptoWireErrorFromProtoBytes(encoded);

  assert.equal(wire.branch, "primitive");
  assert.equal(wire.reason, 199);
  assert.equal(wire.reasonCode, 199);
  assert.deepEqual(
    cryptoWireErrorFromProtoBytes(cryptoWireErrorToProtoBytes(wire)),
    wire,
  );
});

test("proto wire error constructor rejects invalid branch reason pairs", () => {
  const valid = cryptoWireErrorTryNew(
    "provider",
    CryptoErrorReason.PROVIDER_UNAVAILABLE,
  );
  assert.equal(valid.ok, true);
  assert.equal(valid.value.branch, "provider");
  assert.equal(valid.value.reason, CryptoErrorReason.PROVIDER_UNAVAILABLE);

  const unspecified = cryptoWireErrorTryNew(
    "primitive",
    CryptoErrorReason.UNSPECIFIED,
  );
  assert.deepEqual(unspecified, { ok: false, error: "unspecified-reason" });

  const mismatch = cryptoWireErrorTryNew(
    "provider",
    CryptoErrorReason.PRIMITIVE_INVALID_KEY,
  );
  assert.deepEqual(mismatch, { ok: false, error: "branch-reason-mismatch" });
});

test("malformed crypto error envelopes become primitive invalid-input failures", () => {
  const malformedBytes = new Uint8Array([0xff]);
  const missingBranch = toBinary(CryptoErrorSchema, create(CryptoErrorSchema));
  const unspecifiedReason = toBinary(
    CryptoErrorSchema,
    create(CryptoErrorSchema, {
      error: {
        case: "primitive",
        value: create(CryptoPrimitiveErrorSchema, {
          reason: CryptoErrorReason.UNSPECIFIED,
        }),
      },
    }),
  );
  const mismatchedBranch = toBinary(
    CryptoErrorSchema,
    create(CryptoErrorSchema, {
      error: {
        case: "provider",
        value: create(CryptoProviderErrorSchema, {
          reason: CryptoErrorReason.PRIMITIVE_INVALID_KEY,
        }),
      },
    }),
  );

  for (const bytes of [
    malformedBytes,
    missingBranch,
    unspecifiedReason,
    mismatchedBranch,
  ]) {
    const wire = cryptoWireErrorFromProtoBytes(bytes);
    assert.equal(wire.branch, "primitive");
    assert.equal(wire.reason, CryptoErrorReason.PRIMITIVE_MALFORMED_PROTOBUF);
    assert.equal(cryptoErrorFromProtoBytes(bytes).code, "invalid-input");
  }
});

test("proto facade rejects contradictory authentication failures", () => {
  const reason = CryptoErrorReason.PRIMITIVE_AUTHENTICATION_FAILED;
  for (const error of [
    { branch: "provider", reason },
    { branch: "primitive", reason, reasonCode: CryptoErrorReason.PRIMITIVE_INVALID_KEY },
  ]) {
    assert.equal(cryptoWireErrorToFacadeError(error).code, "provider-failure");
  }
});

test("proto facade projection does not collapse invalid input to authentication", () => {
  for (const reason of [
    CryptoErrorReason.PRIMITIVE_INVALID_PARAMETER,
    CryptoErrorReason.PRIMITIVE_INVALID_LENGTH,
    CryptoErrorReason.PRIMITIVE_INVALID_KEY,
    CryptoErrorReason.PRIMITIVE_INVALID_PUBLIC_KEY,
    CryptoErrorReason.PRIMITIVE_INVALID_PRIVATE_KEY,
    CryptoErrorReason.PRIMITIVE_INVALID_NONCE,
    CryptoErrorReason.PRIMITIVE_INVALID_SALT,
    CryptoErrorReason.PRIMITIVE_INVALID_PASSWORD,
    CryptoErrorReason.PRIMITIVE_INVALID_ENCODING,
    CryptoErrorReason.PRIMITIVE_INVALID_SHARED_SECRET,
    CryptoErrorReason.PRIMITIVE_MALFORMED_CIPHERTEXT,
    CryptoErrorReason.PRIMITIVE_INVALID_TAG,
    CryptoErrorReason.PRIMITIVE_MALFORMED_PROTOBUF,
    CryptoErrorReason.PRIMITIVE_MALFORMED_JSON,
    CryptoErrorReason.PRIMITIVE_RESOURCE_LIMIT_EXCEEDED,
    CryptoErrorReason.PRIMITIVE_MISSING_OPERATION,
  ]) {
    assert.equal(
      cryptoWireErrorToFacadeError({ branch: "primitive", reason }).code,
      "invalid-input",
    );
  }
  assert.equal(
    cryptoWireErrorToFacadeError({
      branch: "primitive",
      reason: CryptoErrorReason.PRIMITIVE_AUTHENTICATION_FAILED,
    }).code,
    "authentication-failed",
  );
  assert.equal(
    cryptoWireErrorToFacadeError({
      branch: "provider",
      reason: 2_147_483_647,
    }).code,
    "provider-failure",
  );
  assert.equal(
    cryptoWireErrorToFacadeError({
      branch: "backend",
      reason: 2_147_483_647,
    }).code,
    "provider-failure",
  );
  assert.equal(
    cryptoWireErrorToFacadeError({ branch: "primitive", reason: 199 }).code,
    "provider-failure",
  );
  for (const reason of [
    CryptoErrorReason.PROVIDER_KEY_EXISTS,
    CryptoErrorReason.PROVIDER_KEY_NOT_FOUND,
    CryptoErrorReason.PROVIDER_ACCESS_DENIED,
    CryptoErrorReason.PROVIDER_USER_AUTHENTICATION_REQUIRED,
    CryptoErrorReason.PROVIDER_USER_CANCELED,
    CryptoErrorReason.PROVIDER_HARDWARE_UNAVAILABLE,
    CryptoErrorReason.PROVIDER_HARDWARE_REJECTED_KEY,
  ]) {
    assert.equal(
      cryptoWireErrorToFacadeError({ branch: "provider", reason }).code,
      "provider-failure",
    );
  }
});

test("proto adapters round-trip multi-field crypto envelopes", () => {
  const publicKey = new Uint8Array([1, 2, 3, 4]);
  const secretKey = new Uint8Array([5, 6, 7, 8]);

  const signatureKeyPair = signatureKeyPairFromProtoBytes(
    signatureKeyPairToProtoBytes("Ed25519", { publicKey, secretKey }),
  );
  assert.equal(signatureKeyPair.algorithm, "Ed25519");
  assert.deepEqual(signatureKeyPair.keyPair.publicKey, publicKey);
  assert.deepEqual(signatureKeyPair.keyPair.secretKey, secretKey);

  const keyAgreementKeyPair = keyAgreementKeyPairFromProtoBytes(
    keyAgreementKeyPairToProtoBytes("X25519", { publicKey, secretKey }),
  );
  assert.equal(keyAgreementKeyPair.algorithm, "X25519");
  assert.deepEqual(keyAgreementKeyPair.keyPair.publicKey, publicKey);
  assert.deepEqual(keyAgreementKeyPair.keyPair.secretKey, secretKey);

  const kemKeyPair = kemKeyPairFromProtoBytes(
    kemKeyPairToProtoBytes("ML-KEM-768", { publicKey, secretKey }),
  );
  assert.equal(kemKeyPair.algorithm, "ML-KEM-768");
  assert.deepEqual(kemKeyPair.keyPair.publicKey, publicKey);
  assert.deepEqual(kemKeyPair.keyPair.secretKey, secretKey);

  const encapsulation = kemEncapsulationFromProtoBytes(
    kemEncapsulationToProtoBytes("ML-KEM-768", {
      ciphertext: new Uint8Array([9, 10]),
      sharedSecret: new Uint8Array([11, 12]),
    }),
  );
  assert.equal(encapsulation.algorithm, "ML-KEM-768");
  assert.deepEqual(encapsulation.encapsulation.ciphertext, new Uint8Array([9, 10]));
  assert.deepEqual(encapsulation.encapsulation.sharedSecret, new Uint8Array([11, 12]));

  const sealedMessage = hpkeSealedMessageFromProtoBytes(
    hpkeSealedMessageToProtoBytes(
      "DHKEM-X25519-HKDF-SHA256-HKDF-SHA256-CHACHA20-POLY1305",
      {
        encapsulatedKey: new Uint8Array([13, 14]),
        ciphertext: new Uint8Array([15, 16]),
      },
    ),
  );
  assert.equal(
    sealedMessage.suite,
    "DHKEM-X25519-HKDF-SHA256-HKDF-SHA256-CHACHA20-POLY1305",
  );
  assert.deepEqual(sealedMessage.sealedMessage.encapsulatedKey, new Uint8Array([13, 14]));
  assert.deepEqual(sealedMessage.sealedMessage.ciphertext, new Uint8Array([15, 16]));
});

test("proto decoders own their byte fields after the wire buffer is cleared", () => {
  const cases = [
    [signatureKeyPairToProtoBytes("Ed25519", { publicKey: new Uint8Array([1]), secretKey: new Uint8Array([2]) }), signatureKeyPairFromProtoBytes, (value) => [value.keyPair.publicKey, value.keyPair.secretKey]],
    [keyAgreementKeyPairToProtoBytes("X25519", { publicKey: new Uint8Array([3]), secretKey: new Uint8Array([4]) }), keyAgreementKeyPairFromProtoBytes, (value) => [value.keyPair.publicKey, value.keyPair.secretKey]],
    [kemKeyPairToProtoBytes("ML-KEM-768", { publicKey: new Uint8Array([5]), secretKey: new Uint8Array([6]) }), kemKeyPairFromProtoBytes, (value) => [value.keyPair.publicKey, value.keyPair.secretKey]],
    [kemEncapsulationToProtoBytes("ML-KEM-768", { ciphertext: new Uint8Array([7]), sharedSecret: new Uint8Array([8]) }), kemEncapsulationFromProtoBytes, (value) => [value.encapsulation.ciphertext, value.encapsulation.sharedSecret]],
    [hpkeSealedMessageToProtoBytes("DHKEM-X25519-HKDF-SHA256-HKDF-SHA256-CHACHA20-POLY1305", { encapsulatedKey: new Uint8Array([9]), ciphertext: new Uint8Array([10]) }), hpkeSealedMessageFromProtoBytes, (value) => [value.sealedMessage.encapsulatedKey, value.sealedMessage.ciphertext]],
  ];
  for (const [wire, decode, fields] of cases) {
    const values = fields(decode(wire));
    const originals = values.map((field) => new Uint8Array(field));
    for (const value of values) {
      assert.notEqual(value.buffer, wire.buffer);
    }
    wire.fill(0);
    values.forEach((value, index) => assert.deepEqual(value, originals[index]));
  }
});

test("proto value decoders reject oversized wire inputs before parsing", () => {
  const oversized = new Uint8Array(1_048_577);
  for (const decode of [
    signatureKeyPairFromProtoBytes,
    keyAgreementKeyPairFromProtoBytes,
    kemKeyPairFromProtoBytes,
    kemEncapsulationFromProtoBytes,
    hpkeSealedMessageFromProtoBytes,
    verificationResultFromProtoBytes,
  ]) {
    assertReallyMeError(() => decode(oversized), "invalid-input");
  }
});

test("proto adapters round-trip verification and provider capability envelopes", () => {
  const algorithm = signatureKeyPairToProto("Ed25519", {
    publicKey: new Uint8Array([1]),
    secretKey: new Uint8Array([2]),
  }).algorithm;
  assert.ok(algorithm);

  const verification = verificationResultFromProtoBytes(
    verificationResultToProtoBytes(verificationResultToProto(algorithm, true)),
  );
  assert.equal(verification.status, CryptoVerificationStatus.VALID);

  const verificationError = verificationResultFromProtoBytes(
    verificationResultToProtoBytes(
      verificationErrorToProto(algorithm, new ReallyMeCryptoError("invalid-signature")),
    ),
  );
  assert.equal(verificationError.status, CryptoVerificationStatus.ERROR);

  const capabilities = providerCapabilitySetFromProtoBytes(
    providerCapabilitySetToProtoBytes([
      {
        algorithm,
        family: CryptoAlgorithmFamily.SIGNATURE,
        providerNames: ["rust"],
        status: "supported",
        usesRust: true,
      },
    ]),
  );
  assert.equal(capabilities.length, 1);
  assert.equal(capabilities[0].family, CryptoAlgorithmFamily.SIGNATURE);
  assert.equal(capabilities[0].status, "supported");
  assert.equal(capabilities[0].usesRust, true);
  assert.equal(CryptoProviderSupportStatus.SUPPORTED, 1);
});

test("proto verification encoder and decoder reject absent and contradictory outcomes", () => {
  const algorithm = signatureKeyPairToProto("Ed25519", {
    publicKey: new Uint8Array([1]),
    secretKey: new Uint8Array([2]),
  }).algorithm;
  assert.ok(algorithm);

  for (const invalid of ["false", 0, 1, {}, [], null, undefined]) {
    assertReallyMeError(() => verificationResultToProto(algorithm, invalid), "invalid-input");
  }
  assert.equal(verificationResultToProto(algorithm, false).status, CryptoVerificationStatus.INVALID);
  const cases = [new Uint8Array()];
  const addInvalid = (value) => {
    assertReallyMeError(() => verificationResultToProtoBytes(value), "invalid-input");
    // Feed the decoder independent wire inputs even when the SDK refuses to encode them.
    cases.push(toBinary(CryptoVerificationResultSchema, value));
  };
  for (const code of [0, 999999]) {
    const unknown = verificationResultToProto(algorithm, true);
    unknown.algorithm = { ...algorithm, algorithm: { case: "signature", value: code } };
    addInvalid(unknown);
  }
  const absentAlgorithm = verificationResultToProto(algorithm, true);
  absentAlgorithm.algorithm = undefined;
  addInvalid(absentAlgorithm);

  const unspecified = verificationResultToProto(algorithm, true);
  unspecified.status = CryptoVerificationStatus.UNSPECIFIED;
  addInvalid(unspecified);

  const contradictory = verificationErrorToProto(
    algorithm, new ReallyMeCryptoError("invalid-signature"),
  );
  contradictory.status = CryptoVerificationStatus.VALID;
  addInvalid(contradictory);

  const missingError = verificationResultToProto(algorithm, true);
  missingError.status = CryptoVerificationStatus.ERROR;
  addInvalid(missingError);

  const emptyError = verificationResultToProto(algorithm, true);
  emptyError.status = CryptoVerificationStatus.ERROR;
  emptyError.error = create(CryptoErrorSchema);
  addInvalid(emptyError);

  for (const wire of cases) {
    assertReallyMeError(() => verificationResultFromProtoBytes(wire), "invalid-input");
  }
});

const vectorString = (object, name) => {
  const value = object[name];
  assert.equal(typeof value, "string");
  return value;
};

const vectorNumber = (object, name) => {
  const value = object[name];
  assert.equal(typeof value, "number");
  return value;
};

const xWingVectors = JSON.parse(
  readFileSync(new URL("../../../vectors/x_wing.json", import.meta.url), "utf8"),
);
const aes128GcmVector = JSON.parse(
  readFileSync(new URL("../../../vectors/aes128gcm.json", import.meta.url), "utf8"),
);
const aes192GcmVector = JSON.parse(
  readFileSync(new URL("../../../vectors/aes192gcm.json", import.meta.url), "utf8"),
);
const aes256GcmVector = JSON.parse(
  readFileSync(new URL("../../../vectors/aes256gcm.json", import.meta.url), "utf8"),
);
const pbkdf2Vector = JSON.parse(
  readFileSync(new URL("../../../vectors/pbkdf2.json", import.meta.url), "utf8"),
);
const aes256GcmSivVector = JSON.parse(
  readFileSync(new URL("../../../vectors/aes256gcmsiv.json", import.meta.url), "utf8"),
);
const argon2idVector = JSON.parse(
  readFileSync(new URL("../../../vectors/argon2id.json", import.meta.url), "utf8"),
);
const aes128KwVector = JSON.parse(
  readFileSync(new URL("../../../vectors/aes128kw.json", import.meta.url), "utf8"),
);
const aes192KwVector = JSON.parse(
  readFileSync(new URL("../../../vectors/aes192kw.json", import.meta.url), "utf8"),
);
const aes256KwVector = JSON.parse(
  readFileSync(new URL("../../../vectors/aes256kw.json", import.meta.url), "utf8"),
);
const kmac256Vector = JSON.parse(
  readFileSync(new URL("../../../vectors/kmac256.json", import.meta.url), "utf8"),
);
const chachaVectors = JSON.parse(
  readFileSync(new URL("../../../vectors/chacha20poly1305.json", import.meta.url), "utf8"),
);
const concatKdfVector = JSON.parse(
  readFileSync(new URL("../../../vectors/concat_kdf.json", import.meta.url), "utf8"),
);
const hpkeVectors = JSON.parse(
  readFileSync(new URL("../../../vectors/hpke.json", import.meta.url), "utf8"),
);
const mlKemVectors = {
  "ML-KEM-512": JSON.parse(
    readFileSync(new URL("../../../vectors/mlkem512.json", import.meta.url), "utf8"),
  ),
  "ML-KEM-768": JSON.parse(
    readFileSync(new URL("../../../vectors/mlkem768.json", import.meta.url), "utf8"),
  ),
  "ML-KEM-1024": JSON.parse(
    readFileSync(new URL("../../../vectors/mlkem1024.json", import.meta.url), "utf8"),
  ),
};
const mlDsaVectors = {
  "ML-DSA-44": JSON.parse(
    readFileSync(new URL("../../../vectors/ml_dsa_44.json", import.meta.url), "utf8"),
  ),
  "ML-DSA-65": JSON.parse(
    readFileSync(new URL("../../../vectors/ml_dsa_65.json", import.meta.url), "utf8"),
  ),
  "ML-DSA-87": JSON.parse(
    readFileSync(new URL("../../../vectors/ml_dsa_87.json", import.meta.url), "utf8"),
  ),
};
const slhDsaVector = JSON.parse(
  readFileSync(new URL("../../../vectors/slh_dsa_sha2_128s.json", import.meta.url), "utf8"),
);
const jwkVector = JSON.parse(
  readFileSync(new URL("../../../vectors/jwk.json", import.meta.url), "utf8"),
);
const jwkPolicyVector = JSON.parse(
  readFileSync(new URL("../../../vectors/jwk_policy.json", import.meta.url), "utf8"),
);
const p256Vector = JSON.parse(
  readFileSync(new URL("../../../vectors/p256.json", import.meta.url), "utf8"),
);
const p384Vector = JSON.parse(
  readFileSync(new URL("../../../vectors/p384.json", import.meta.url), "utf8"),
);
const p521Vector = JSON.parse(
  readFileSync(new URL("../../../vectors/p521.json", import.meta.url), "utf8"),
);
const bip340SchnorrVector = JSON.parse(
  readFileSync(new URL("../../../vectors/bip340_schnorr.json", import.meta.url), "utf8"),
);
const rsaVector = JSON.parse(
  readFileSync(new URL("../../../vectors/rsa.json", import.meta.url), "utf8"),
);
const operationResponseVector = JSON.parse(
  readFileSync(new URL("../../../vectors/operation_response.json", import.meta.url), "utf8"),
);

test("generic operation response and ProtoJSON lanes match the generated process vector", () => {
  assertReallyMeError(
    () => processOperationResponse(null),
    "invalid-input",
  );
  const request = base64UrlBytes(
    vectorString(operationResponseVector, "request_protobuf"),
  );
  const expectedResponse = base64UrlBytes(
    vectorString(operationResponseVector, "operation_response"),
  );
  assert.deepEqual(
    processOperationResponse(request),
    expectedResponse,
  );
  assert.deepEqual(
    ReallyMeCrypto.processOperationResponse(request),
    expectedResponse,
  );
  assert.deepEqual(
    installedWasmProvider.processOperationResponse(request),
    expectedResponse,
  );
  assert.deepEqual(
    processOperationResponseJson(base64UrlBytes(vectorString(operationResponseVector, "request_json"))),
    ReallyMeCrypto.processOperationResponseJson(
      base64UrlBytes(vectorString(operationResponseVector, "request_json")),
    ),
  );
  assert.deepEqual(
    processOperationResponseJson(base64UrlBytes(vectorString(operationResponseVector, "request_json"))),
    expectedResponse,
  );
  assert.deepEqual(
    processOperationResponse(base64UrlBytes(vectorString(operationResponseVector, "malformed_protobuf"))),
    base64UrlBytes(
      vectorString(operationResponseVector, "malformed_protobuf_response"),
    ),
  );
  assert.deepEqual(
    processOperationResponseJson(base64UrlBytes(vectorString(operationResponseVector, "malformed_json"))),
    base64UrlBytes(vectorString(operationResponseVector, "malformed_json_response")),
  );
});

test("generic operation response readers reject aliases and clear malformed outputs", () => {
  const request = Uint8Array.of(1, 2, 3);
  assertReallyMeError(
    () => readIndependentProviderBytesInRange(request, 1, 1_048_608, [request]),
    "provider-failure",
  );
  assert.deepEqual(request, Uint8Array.of(1, 2, 3));
  for (const length of [0, 1_048_609]) {
    const output = new Uint8Array(length).fill(0xa5);
    assertReallyMeError(
      () => readIndependentProviderBytesInRange(output, 1, 1_048_608, [request]),
      "provider-failure",
    );
    assert.deepEqual(output, new Uint8Array(length));
  }
});

const xWingCase = (name) => {
  const value = xWingVectors[name];
  assert.equal(typeof value, "object");
  assert.notEqual(value, null);
  return value;
};

const chachaCase = (name) => {
  const value = chachaVectors[name];
  assert.equal(typeof value, "object");
  assert.notEqual(value, null);
  return value;
};

const hpkeCase = (name) => {
  const value = hpkeVectors[name];
  assert.equal(typeof value, "object");
  assert.notEqual(value, null);
  return value;
};

const mlKemCase = (algorithm) => {
  const value = mlKemVectors[algorithm];
  assert.equal(typeof value, "object");
  assert.notEqual(value, null);
  return value;
};

const mlDsaCase = (algorithm) => {
  const value = mlDsaVectors[algorithm];
  assert.equal(typeof value, "object");
  assert.notEqual(value, null);
  return value;
};

// Keypair from vectors/secp256k1.json — the same KAT every lane proves.
const vectorSecretKey = bytes(
  "4e390c72a5d15f209963812e37af04bce156489a2f730d8451c63b09f528617d",
);
const vectorPublicKey = bytes(
  "02e1517f97e1877f63fee722a687ddaefc3ec7cce1d27360aeec02091f04e18dd4",
);
const bip340SchnorrSecretKey = base64UrlBytes(
  vectorString(bip340SchnorrVector, "secret_key"),
);
const bip340SchnorrPublicKey = base64UrlBytes(
  vectorString(bip340SchnorrVector, "public_key_xonly"),
);
const bip340SchnorrMessage = base64UrlBytes(
  vectorString(bip340SchnorrVector, "message"),
);
const bip340SchnorrAuxRand = base64UrlBytes(
  vectorString(bip340SchnorrVector, "aux_rand"),
);
const bip340SchnorrSignature = base64UrlBytes(
  vectorString(bip340SchnorrVector, "signature"),
);

// Keypair from vectors/ed25519.json — the same KAT every lane proves.
const ed25519SecretKey = bytes(
  "9b712355c46a089f4182701852cdef4322116da07e394abcd85f132692a1be77",
);
const ed25519PublicKey = bytes(
  "6ddffbec369caae216a5fb99080a6ce013799d8bea00d39804d7a90d73502d82",
);
const ed25519Message = bytes(
  "5265616c6c794d65207369676e617475726520636f6e666f726d616e636520766563746f72",
);
const ed25519Signature = bytes(
  "69d360b839583ce3632021e8ca6b382533f68e8c53f4996cd84dfda548273659" +
    "3646588752e7d8d22a84cdccdc4cb84e6b8c781e672745aca5ace2443cccde03",
);

// Key agreement case from vectors/x25519.json — the same KAT every lane proves.
const x25519SecretKey = bytes(
  "13b40e434329c8395922a66d6fb8c50d3b35263f8e5c06cac624a86527d3b304",
);
const x25519PublicKey = bytes(
  "cbbec1ce67440087d03bfd8536ea3f7fa922cf529abc66578b62f3bf5ab26141",
);
const x25519PeerSecretKey = bytes(
  "73806939b0f9e8d2ae4c3d70a4b725933687d2858ca5d08960a9e25450ef50ae",
);
const x25519PeerPublicKey = bytes(
  "4444a8bf80ad7e56fc28dbc826d9f44fc49bd945f3ba2626138f791d7a55180b",
);
const x25519SharedSecret = bytes(
  "e00c4d62a8beeeedc0d7d0aca78e4c94395a063539a8204ce8fc11120e8dbc18",
);

const p256EcdhSecretKey = base64UrlBytes(vectorString(p256Vector, "secret_key"));
const p256EcdhPublicKey = base64UrlBytes(
  vectorString(p256Vector, "public_key_compressed"),
);
const p256EcdhPeerSecretKey = base64UrlBytes(
  vectorString(p256Vector, "peer_secret_key"),
);
const p256EcdhPeerPublicKey = base64UrlBytes(
  vectorString(p256Vector, "peer_public_key_compressed"),
);
const p256EcdhSharedSecret = base64UrlBytes(
  vectorString(p256Vector, "shared_secret"),
);
const p384EcdhSecretKey = base64UrlBytes(vectorString(p384Vector, "secret_key"));
const p384EcdhPublicKey = base64UrlBytes(
  vectorString(p384Vector, "public_key_compressed"),
);
const p384EcdhPeerSecretKey = base64UrlBytes(
  vectorString(p384Vector, "peer_secret_key"),
);
const p384EcdhPeerPublicKey = base64UrlBytes(
  vectorString(p384Vector, "peer_public_key_compressed"),
);
const p384EcdhSharedSecret = base64UrlBytes(
  vectorString(p384Vector, "shared_secret"),
);
const p521EcdhSecretKey = base64UrlBytes(vectorString(p521Vector, "secret_key"));
const p521EcdhPublicKey = base64UrlBytes(
  vectorString(p521Vector, "public_key_compressed"),
);
const p521EcdhPeerSecretKey = base64UrlBytes(
  vectorString(p521Vector, "peer_secret_key"),
);
const p521EcdhPeerPublicKey = base64UrlBytes(
  vectorString(p521Vector, "peer_public_key_compressed"),
);
const p521EcdhSharedSecret = base64UrlBytes(
  vectorString(p521Vector, "shared_secret"),
);
const p256EcdsaMessage = base64UrlBytes(
  vectorString(p256Vector, "ecdsa_message"),
);
const p256EcdsaSignature = base64UrlBytes(
  vectorString(p256Vector, "ecdsa_signature_der"),
);

test("explicit crypto provider facade exercises representative WASM-backed families", () => {
  const crypto = createReallyMeCrypto({ wasmProvider: installedWasmProvider });
  const argon2idSecret = base64UrlBytes(vectorString(argon2idVector, "secret"));
  const argon2idSalt = base64UrlBytes(vectorString(argon2idVector, "salt"));
  const argon2idDerivedKey = base64UrlBytes(
    vectorString(argon2idVector, "derived_key"),
  );
  const aeadKey = base64UrlBytes(vectorString(aes256GcmSivVector, "key"));
  const aeadNonce = base64UrlBytes(vectorString(aes256GcmSivVector, "nonce"));
  const aeadAad = base64UrlBytes(vectorString(aes256GcmSivVector, "aad"));
  const aeadPlaintext = base64UrlBytes(vectorString(aes256GcmSivVector, "plaintext"));
  const aeadCiphertext = base64UrlBytes(
    vectorString(aes256GcmSivVector, "ciphertext_with_tag"),
  );
  const kek = base64UrlBytes(vectorString(aes256KwVector, "kek"));
  const keyData = base64UrlBytes(vectorString(aes256KwVector, "key_data"));
  const wrappedKey = base64UrlBytes(vectorString(aes256KwVector, "wrapped_key"));
  const hpkeVector = hpkeCase("p256_sha256_aes256gcm");
  const hpkeRecipientSecretKey = base64UrlBytes(
    vectorString(hpkeVector, "recipient_secret_key"),
  );
  const hpkeEncapsulatedKey = base64UrlBytes(
    vectorString(hpkeVector, "encapsulated_key"),
  );
  const hpkeInfo = base64UrlBytes(vectorString(hpkeVector, "info"));
  const hpkeAad = base64UrlBytes(vectorString(hpkeVector, "aad"));
  const hpkeCiphertext = base64UrlBytes(vectorString(hpkeVector, "ciphertext"));
  const hpkePlaintext = base64UrlBytes(vectorString(hpkeVector, "plaintext"));
  const rsaPublicKeyDer = base64UrlBytes(vectorString(rsaVector, "public_key_der"));
  const rsaMessage = base64UrlBytes(vectorString(rsaVector, "message"));
  const rsaSignature = base64UrlBytes(
    vectorString(rsaVector, "pkcs1v15_sha256_signature"),
  );
  const xWingVector = xWingCase("x_wing_768");
  const xWingSecretKey = base64UrlBytes(vectorString(xWingVector, "secret_key"));
  const xWingPublicKey = base64UrlBytes(vectorString(xWingVector, "public_key"));
  const xWingCiphertext = base64UrlBytes(vectorString(xWingVector, "ciphertext"));
  const xWingSharedSecret = base64UrlBytes(vectorString(xWingVector, "shared_secret"));
  const mlKemVector = mlKemCase("ML-KEM-768");
  const mlKemSecretKey = base64UrlBytes(vectorString(mlKemVector, "secret_key"));
  const mlKemCiphertext = base64UrlBytes(vectorString(mlKemVector, "ciphertext"));
  const mlKemSharedSecret = base64UrlBytes(vectorString(mlKemVector, "shared_secret"));
  const mlDsaVector = mlDsaCase("ML-DSA-65");
  const mlDsaSecretKey = base64UrlBytes(vectorString(mlDsaVector, "secret_key"));
  const mlDsaPublicKey = base64UrlBytes(vectorString(mlDsaVector, "public_key"));
  const mlDsaMessage = base64UrlBytes(vectorString(mlDsaVector, "message"));
  const mlDsaSignature = base64UrlBytes(vectorString(mlDsaVector, "signature"));
  const slhPublicKey = base64UrlBytes(vectorString(slhDsaVector, "public_key"));
  const slhSecretKey = base64UrlBytes(vectorString(slhDsaVector, "secret_key"));
  const slhMessage = base64UrlBytes(vectorString(slhDsaVector, "message"));
  const slhSignature = base64UrlBytes(vectorString(slhDsaVector, "signature"));

  assert.deepEqual(
    crypto.deriveArgon2id(Argon2idKdfVersion.V1, argon2idSecret, argon2idSalt),
    argon2idDerivedKey,
  );
  assert.deepEqual(
    crypto.seal("AES-256-GCM-SIV", aeadKey, aeadNonce, aeadAad, aeadPlaintext),
    aeadCiphertext,
  );
  assert.deepEqual(
    crypto.open("AES-256-GCM-SIV", aeadKey, aeadNonce, aeadAad, aeadCiphertext),
    aeadPlaintext,
  );
  assert.deepEqual(crypto.wrapKey("AES-256-KW", kek, keyData), wrappedKey);
  assert.deepEqual(crypto.unwrapKey("AES-256-KW", kek, wrappedKey), keyData);
  assert.deepEqual(
    crypto.openHpke(
      "DHKEM-P256-HKDF-SHA256-HKDF-SHA256-AES-256-GCM",
      hpkeRecipientSecretKey,
      hpkeEncapsulatedKey,
      hpkeInfo,
      hpkeAad,
      hpkeCiphertext,
    ),
    hpkePlaintext,
  );
  crypto.verifyRsa(
    "RSA-PKCS1v15-SHA256",
    rsaSignature,
    rsaMessage,
    rsaPublicKeyDer,
    "PKCS1",
  );
  assert.deepEqual(
    crypto.deriveKeyPair("ML-DSA-65", mlDsaSecretKey).publicKey,
    mlDsaPublicKey,
  );
  crypto.verify("ML-DSA-65", mlDsaSignature, mlDsaMessage, mlDsaPublicKey);
  crypto.verify("SLH-DSA-SHA2-128s", slhSignature, slhMessage, slhPublicKey);
  assert.equal(
    crypto.sign("SLH-DSA-SHA2-128s", slhMessage, slhSecretKey).length,
    SLH_DSA_SHA2_128S_SIGNATURE_LENGTH,
  );
  assert.deepEqual(
    crypto.deriveKemKeyPair("X-Wing-768", xWingSecretKey).publicKey,
    xWingPublicKey,
  );
  assert.deepEqual(
    crypto.deriveKemKeyPair("ML-KEM-768", mlKemSecretKey).publicKey,
    base64UrlBytes(vectorString(mlKemVector, "public_key")),
  );
  assert.deepEqual(
    crypto.decapsulate("X-Wing-768", xWingCiphertext, xWingSecretKey),
    xWingSharedSecret,
  );
  assert.deepEqual(
    crypto.decapsulate("ML-KEM-768", mlKemCiphertext, mlKemSecretKey),
    mlKemSharedSecret,
  );
  assert.equal(
    crypto.generateKemKeyPair("ML-KEM-768").secretKey.length,
    ML_KEM_SECRET_KEY_LENGTH,
  );
});

test("provider catalog is explicit", () => {
  assert.equal(Object.isFrozen(compiledProviders), true);
  assert.deepEqual(
    [...compiledProviders],
    ["@noble/curves", "@noble/hashes", "ReallyMe Rust WASM"],
  );
});

test("best-effort memory cleanup overwrites caller-owned TypeScript bytes", () => {
  const secret = bytes("010203040506");
  bestEffortClear(secret);
  assert.deepEqual(secret, new Uint8Array(secret.length));
});

test("JWK vectors match the TypeScript package facade", () => {
  assert.ok(Array.isArray(jwkVector.vectors));
  for (const vector of jwkVector.vectors) {
    const alg = vectorString(vector, "alg");
    const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
    const expectedJcs = vectorString(vector, "jwk_jcs");

    assert.equal(publicKey.length, vectorNumber(vector, "public_key_length"));
    const jwk = ReallyMeJwk.toJwk(alg, publicKey);
    assert.equal(ReallyMeJwk.toJcs(jwk), expectedJcs);

    const parsed = ReallyMeJwk.fromJwk(JSON.parse(expectedJcs));
    assert.equal(parsed.algorithm, alg);
    assert.deepEqual(parsed.publicKey, publicKey);
    assert.equal(ReallyMeJwk.toJcs(parsed.jwk), expectedJcs);
  }
});

test("shared JWK metadata policy", () => {
  for (const jwk of jwkPolicyVector.valid_jwk) {
    assert.ok(ReallyMeJwk.fromJwk(jwk).publicKey.length > 0);
  }
  for (const entry of jwkPolicyVector.null_metadata_jwk) {
    const withNull = ReallyMeJwk.fromJwk(entry.with_null);
    const withoutNull = ReallyMeJwk.fromJwk(entry.without_null);
    assert.equal(withNull.algorithm, withoutNull.algorithm);
    assert.deepEqual(withNull.publicKey, withoutNull.publicKey);
    assert.equal(ReallyMeJwk.toJcs(withNull.jwk), ReallyMeJwk.toJcs(withoutNull.jwk));
  }
  for (const json of jwkPolicyVector.invalid_jwk_json) {
    // The object facade cannot observe duplicate JSON members after parsing.
    // Its shared lexical codec must reject them before JSON.parse is called.
    assert.throws(() => codecCanonicalizeJsonText(json), (error) =>
      error instanceof ReallyMeCodecError && error.code === "non-canonical");
  }
  for (const jwk of jwkPolicyVector.invalid_jwk) {
    assertReallyMeError(() => ReallyMeJwk.fromJwk(jwk), "invalid-input");
  }
  for (const jwks of jwkPolicyVector.valid_jwks) {
    assert.equal(ReallyMeJwk.fromJwks(jwks).keys.length, 1);
  }
});

test("JWK nullable metadata rejects undefined values and accessors without invoking getters", () => {
  const base = jwkPolicyVector.valid_jwk[0];
  for (const name of ["alg", "use", "kid"]) {
    assertReallyMeError(() => ReallyMeJwk.fromJwk({ ...base, [name]: undefined }), "invalid-input");
    let getterCalls = 0;
    const accessor = { ...base };
    Object.defineProperty(accessor, name, { get() { getterCalls += 1; return null; } });
    assertReallyMeError(() => ReallyMeJwk.fromJwk(accessor), "invalid-input");
    assert.equal(getterCalls, 0);
  }
});

test("X25519 JWK identity rejects the masked high-bit alias", () => {
  const vector = jwkVector.vectors.find((entry) => entry.alg === "X25519");
  assert.ok(vector);
  const aliased = base64UrlBytes(vectorString(vector, "public_key"));
  aliased[31] |= 0x80;
  assertReallyMeError(() => ReallyMeJwk.toJwk("X25519", aliased), "invalid-input");
  const jwk = JSON.parse(vectorString(vector, "jwk_jcs"));
  jwk.x = Buffer.from(aliased).toString("base64url");
  assertReallyMeError(() => ReallyMeJwk.fromJwk(jwk), "invalid-input");
});

test("Ed25519 JWK identity rejects torsion and noncanonical point aliases", () => {
  const identity = new Uint8Array(32);
  identity[0] = 1;
  const aliasedIdentity = new Uint8Array(32).fill(0xff);
  aliasedIdentity[0] = 0xee;
  aliasedIdentity[31] = 0x7f;
  for (const invalid of [identity, aliasedIdentity, new Uint8Array(32)]) {
    assertReallyMeError(() => ReallyMeJwk.toJwk("Ed25519", invalid), "invalid-input");
    assertReallyMeError(
      () => ReallyMeJwk.fromJwk({
        kty: "OKP",
        crv: "Ed25519",
        x: Buffer.from(invalid).toString("base64url"),
      }),
      "invalid-input",
    );
  }
});

test("X25519 JWK identity rejects field elements at or above p and low-order points", () => {
  const publicKey = new Uint8Array(32).fill(0xff);
  publicKey[31] = 0x7f;
  publicKey[0] = 0xeb;
  assert.equal(ReallyMeJwk.toJwk("X25519", publicKey).crv, "X25519");

  // 0xec is p - 1 (a Curve25519 low-order point); 0xed..0xff are non-canonical >= p.
  for (let lowByte = 0xec; lowByte <= 0xff; lowByte += 1) {
    publicKey[0] = lowByte;
    assertReallyMeError(() => ReallyMeJwk.toJwk("X25519", publicKey), "invalid-input");
    assertReallyMeError(
      () => ReallyMeJwk.fromJwk({ kty: "OKP", crv: "X25519", x: Buffer.from(publicKey).toString("base64url") }),
      "invalid-input",
    );
  }

  // Non-reduced FIPS 203 ML-KEM-768 coefficients (>= 3329) must be rejected.
  assertReallyMeError(() => ReallyMeJwk.toJwk("ML-KEM-768", new Uint8Array(1184).fill(0xff)), "invalid-input");
});

test("JWK vectors canonicalize through the published Codec package", () => {
  assert.ok(Array.isArray(jwkVector.vectors));
  for (const vector of jwkVector.vectors) {
    const alg = vectorString(vector, "alg");
    const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
    const jwk = ReallyMeJwk.toJwk(alg, publicKey);

    const expectedJcs = vectorString(vector, "jwk_jcs");
    assert.equal(ReallyMeJwk.toJcs(jwk), expectedJcs);
    assert.equal(codecCanonicalizeJsonText(expectedJcs), expectedJcs);
  }
});

test("JWK facade rejects malformed public-key inputs", () => {
  const ed25519Vector = jwkVector.vectors.find((vector) => vector.alg === "Ed25519");
  const p256Vector = jwkVector.vectors.find((vector) => vector.alg === "P-256");
  assert.ok(ed25519Vector);
  assert.ok(p256Vector);
  const ed25519Jwk = JSON.parse(vectorString(ed25519Vector, "jwk_jcs"));
  const p256Jwk = JSON.parse(vectorString(p256Vector, "jwk_jcs"));

  assertReallyMeError(
    () => ReallyMeJwk.fromJwk({ ...ed25519Jwk, kty: "EC" }),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeJwk.fromJwk({ ...ed25519Jwk, crv: "X25519" }),
    "invalid-input",
  );
  for (const x of ["A".repeat(1_048_576), ed25519Jwk.x + "="]) {
    assertReallyMeError(() => ReallyMeJwk.fromJwk({ ...ed25519Jwk, x }), "invalid-input");
  }
  assertReallyMeError(
    () => ReallyMeJwk.fromJwk({ ...ed25519Jwk, x: "AQ" }),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeJwk.fromJwk({ ...ed25519Jwk, x: `${ed25519Jwk.x}==` }),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeJwk.fromJwk({ ...ed25519Jwk, d: ed25519Jwk.x }),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeJwk.fromJwk({ ...ed25519Jwk, unknown: "value" }),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeJwk.fromJwk({ ...ed25519Jwk, y: ed25519Jwk.x }),
    "invalid-input",
  );
  for (const privateMember of [
    "p",
    "q",
    "dp",
    "dq",
    "qi",
    "oth",
    "k",
    "priv",
    "privateKey",
    "secretKey",
  ]) {
    assertReallyMeError(
      () => ReallyMeJwk.fromJwk({ ...ed25519Jwk, [privateMember]: "redacted-test-value" }),
      "invalid-input",
    );
  }
  assertReallyMeError(
    () =>
      ReallyMeJwk.fromJwk({
        ...p256Jwk,
        x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        y: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      }),
    "invalid-input",
  );
  assert.equal(
    ReallyMeJwk.fromJwks({ keys: [ed25519Jwk], unknown: "value" }).keys.length,
    1,
  );
  const hostileProxy = new Proxy({}, {
    ownKeys: () => {
      throw new RangeError("untrusted proxy trap");
    },
  });
  assertReallyMeError(
    () => ReallyMeJwk.fromJwk(hostileProxy),
    "invalid-input",
  );
});

test("JWK facade rejects mismatched EC coordinates in both parity classes", () => {
  for (const algorithm of ["P-256", "secp256k1"]) {
    const vector = jwkVector.vectors.find((candidate) => candidate.alg === algorithm);
    assert.ok(vector);
    const jwk = JSON.parse(vectorString(vector, "jwk_jcs"));
    for (const mutation of ["same-parity", "opposite-parity"]) {
      const y = base64UrlBytes(jwk.y);
      if (mutation === "same-parity") {
        y[0] ^= 0x02;
      } else {
        y[31] ^= 0x01;
      }
      assertReallyMeError(
        () => ReallyMeJwk.fromJwk({ ...jwk, y: Buffer.from(y).toString("base64url") }),
        "invalid-input",
      );
    }
  }
});

test("JWK facade treats OKP alg and use as optional but rejects conflicts", () => {
  const vector = jwkVector.vectors.find((candidate) => candidate.alg === "Ed25519");
  assert.ok(vector);
  const jwk = JSON.parse(vectorString(vector, "jwk_jcs"));
  const { alg: _alg, use: _use, ...omitted } = jwk;
  assert.equal(ReallyMeJwk.fromJwk(omitted).algorithm, "Ed25519");
  assertReallyMeError(
    () => ReallyMeJwk.fromJwk({ ...jwk, alg: "ECDH-ES" }),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeJwk.fromJwk({ ...jwk, use: "enc" }),
    "invalid-input",
  );
});

test("JWK protobuf bytes round-trip through the TypeScript facade", () => {
  const vector = jwkVector.vectors[0];
  const alg = vectorString(vector, "alg");
  const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
  const key = {
    algorithm: alg,
    publicKey,
    jwk: ReallyMeJwk.toJwk(alg, publicKey),
  };

  const different = ReallyMeEd25519.derivePublicKey(new Uint8Array(32).fill(7));
  assertReallyMeError(() => jsonWebKeyToProto({ ...key, publicKey: different }), "invalid-input");
  const snapshot = jsonWebKeyToProto(key);
  assert.notEqual(snapshot.publicKey.buffer, publicKey.buffer);
  assertReallyMeError(
    () => jsonWebKeyFromProto({ ...snapshot, canonicalJcs: [] }),
    "invalid-input",
  );

  const messageKey = jsonWebKeyFromProto(snapshot);
  snapshot.publicKey.fill(0);
  assert.deepEqual(messageKey.publicKey, publicKey);
  const wire = jsonWebKeyToProtoBytes(key);
  const decoded = jsonWebKeyFromProtoBytes(wire);
  wire.fill(0);
  assert.equal(decoded.algorithm, key.algorithm);
  assert.deepEqual(decoded.publicKey, key.publicKey);
  assert.equal(ReallyMeJwk.toJcs(decoded.jwk), ReallyMeJwk.toJcs(key.jwk));

  const decodedSet = jsonWebKeySetFromProtoBytes(jsonWebKeySetToProtoBytes({ keys: [key] }));
  assert.equal(decodedSet.keys.length, 1);
  assert.deepEqual(decodedSet.keys[0].publicKey, key.publicKey);
});

test("JWKS rejects holes and cannot delegate validation to hostile arrays", () => {
  const malformed = [undefined];
  malformed.map = () => [];
  let reads = 0;
  assert.ok(Object.isFrozen(ReallyMeJwk));
  const accessor = Object.defineProperty([], 0, { get() { reads += 1; } });
  const getter = Object.defineProperty({}, "keys", { get() { reads += 1; return []; } });
  for (const set of [getter, Object.create({ keys: [] })]) {
    assertReallyMeError(() => ReallyMeJwk.fromJwks(set), "invalid-input");
    assertReallyMeError(() => jsonWebKeySetFromProto(set), "invalid-input");
    assertReallyMeError(() => jsonWebKeySetToProtoBytes(set), "invalid-input");
  }
  for (const keys of [new Array(1), malformed, accessor]) {
    assertReallyMeError(() => ReallyMeJwk.fromJwks({ keys }), "invalid-input");
    assertReallyMeError(() => ReallyMeJwk.toJwks(keys), "invalid-input");
    assertReallyMeError(() => jsonWebKeySetFromProto({ keys }), "invalid-input");
    assertReallyMeError(() => jsonWebKeySetToProtoBytes({ keys }), "invalid-input");
  }
  assert.equal(reads, 0);
});

test("JWKS protobuf byte budget includes canonical keys", () => {
  const algorithm = "ML-DSA-87";
  const publicKey = new Uint8Array(2592);
  const key = { algorithm, publicKey, jwk: ReallyMeJwk.toJwk(algorithm, publicKey) };
  const single = jsonWebKeySetToProtoBytes({ keys: [key] });
  const count = Math.floor(1_048_576 / single.length);
  const keys = Array.from({ length: count }, () => key);
  const encoded = jsonWebKeySetToProtoBytes({ keys });
  assert.equal(jsonWebKeySetFromProtoBytes(encoded).keys.length, count);
  assertReallyMeError(() => jsonWebKeySetToProtoBytes({ keys: [...keys, key] }), "invalid-input");
});

test("JSON and protobuf JWKS boundaries enforce the same key-count limit", () => {
  const maximumJwksKeys = 1_024;
  const vector = jwkVector.vectors.find(
    (candidate) => candidate.alg === "Ed25519",
  );
  assert.ok(vector);
  const algorithm = vectorString(vector, "alg");
  const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
  const key = {
    algorithm,
    publicKey,
    jwk: ReallyMeJwk.toJwk(algorithm, publicKey),
  };
  const protoKey = jsonWebKeyToProto(key);
  const single = [key.jwk];
  single[Symbol.iterator] = () => { assert.fail("caller iterator invoked"); };
  assert.deepEqual(ReallyMeJwk.toJwks(single).keys, [key.jwk]);
  const acceptedJsonKeys = Array.from({ length: maximumJwksKeys }, () => key.jwk);
  const acceptedProtoKeys = Array.from({ length: maximumJwksKeys }, () => protoKey);

  assert.equal(
    ReallyMeJwk.fromJwks({ keys: acceptedJsonKeys }).keys.length,
    maximumJwksKeys,
  );
  assert.equal(
    jsonWebKeySetFromProto({ keys: acceptedProtoKeys }).keys.length,
    maximumJwksKeys,
  );

  const rejectedJsonKeys = [...acceptedJsonKeys, key.jwk];
  const rejectedProtoKeys = [...acceptedProtoKeys, protoKey];
  assertReallyMeError(
    () => ReallyMeJwk.fromJwks({ keys: rejectedJsonKeys }),
    "invalid-input",
  );
  assertReallyMeError(
    () => jsonWebKeySetFromProto({ keys: rejectedProtoKeys }),
    "invalid-input",
  );
  assertReallyMeError(
    () =>
      jsonWebKeySetFromProtoBytes(
        jsonWebKeySetToProtoBytes({
          keys: Array.from({ length: maximumJwksKeys + 1 }, () => key),
        }),
      ),
    "invalid-input",
  );
});

test("protobuf JWK boundaries reject oversized bytes and canonical JCS with typed errors", () => {
  const vector = jwkVector.vectors.find(
    (candidate) => candidate.alg === "Ed25519",
  );
  assert.ok(vector);
  const algorithm = vectorString(vector, "alg");
  const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
  const protoKey = jsonWebKeyToProto({
    algorithm,
    publicKey,
    jwk: ReallyMeJwk.toJwk(algorithm, publicKey),
  });
  const validJwk = ReallyMeJwk.toJwk(algorithm, publicKey);
  for (const length of [publicKey.length - 1, publicKey.length + 1, 1_048_576]) {
    const wrongWidth = new Uint8Array(length);
    let checkedJcs = false;
    const canonicalJcs = new Uint8Array(protoKey.canonicalJcs);
    Object.defineProperty(canonicalJcs, "length", {
      get() {
        checkedJcs = true;
        return canonicalJcs.byteLength;
      },
    });
    assertReallyMeError(
      () => jsonWebKeyFromProto({ ...protoKey, publicKey: wrongWidth, canonicalJcs }),
      "invalid-input",
    );
    assert.equal(checkedJcs, false);
    assertReallyMeError(
      () => jsonWebKeyToProto({ algorithm, publicKey: wrongWidth, jwk: validJwk }),
      "invalid-input",
    );
  }
  const disguised = new Uint8Array(publicKey.length + 1);
  disguised.set(publicKey);
  Object.defineProperty(disguised, "length", { value: publicKey.length });
  assertReallyMeError(() => ReallyMeJwk.toJwk(algorithm, disguised), "invalid-input");
  protoKey.canonicalJcs = new Uint8Array(8_193).fill(0x61);

  assertReallyMeError(() => jsonWebKeyFromProto(protoKey), "invalid-input");
  assertReallyMeError(
    () => jsonWebKeyFromProto({ ...protoKey, publicKey: new Array(32).fill(0) }),
    "invalid-input",
  );
  assertReallyMeError(
    () => jsonWebKeySetFromProtoBytes(new Uint8Array(1_048_577)),
    "invalid-input",
  );

  const hostileMessage = new Proxy(protoKey, {
    get(target, property, receiver) {
      if (property === "canonicalJcs") {
        throw new RangeError("untrusted message getter");
      }
      return Reflect.get(target, property, receiver);
    },
  });
  assertReallyMeError(() => jsonWebKeyFromProto(hostileMessage), "invalid-input");
});

test("sha256 known answer", () => {
  assert.equal(
    hex(ReallyMeDigest.sha256(new TextEncoder().encode("abc"))),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
});

test("generic facade hashes supported SHA-2", () => {
  const input = new TextEncoder().encode("abc");

  assert.deepEqual(ReallyMeCrypto.hash("SHA2-256", input), ReallyMeDigest.sha256(input));
  assert.deepEqual(ReallyMeCrypto.hash("SHA2-384", input), ReallyMeDigest.sha384(input));
  assert.deepEqual(ReallyMeCrypto.hash("SHA2-512", input), ReallyMeDigest.sha512(input));
});

test("generic facade hashes supported SHA-3 known answers", () => {
  const input = new TextEncoder().encode("abc");

  assert.equal(
    hex(ReallyMeCrypto.hash("SHA3-224", input)),
    "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
  );
  assert.equal(
    hex(ReallyMeCrypto.hash("SHA3-256", input)),
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
  );
  assert.equal(
    hex(ReallyMeCrypto.hash("SHA3-384", input)),
    "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2" +
      "98d88cea927ac7f539f1edf228376d25",
  );
  assert.equal(
    hex(ReallyMeCrypto.hash("SHA3-512", input)),
    "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e" +
      "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
  );
});

// HMAC key/message/tags are vectors/hmac.json (RFC 4231 test case 1) —
// the same KAT the conformance lanes prove.
test("generic facade HMAC known answers", () => {
  const key = bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  const message = bytes("4869205468657265");
  const sha256Tag = ReallyMeCrypto.authenticate("HMAC-SHA-256", key, message);
  const sha384Tag = ReallyMeCrypto.authenticate("HMAC-SHA-384", key, message);
  const sha512Tag = ReallyMeCrypto.authenticate("HMAC-SHA-512", key, message);

  assert.equal(
    hex(sha384Tag),
    "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c" +
      "faea9ea9076ede7f4af152e8b2fa9cb6",
  );
  assert.equal(
    hex(sha256Tag),
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
  );
  assert.doesNotThrow(() => ReallyMeCrypto.verifyMac("HMAC-SHA-384", sha384Tag, key, message));
  assert.equal(
    hex(sha512Tag),
    "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cd" +
      "edaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
  );
  assert.doesNotThrow(() => ReallyMeCrypto.verifyMac("HMAC-SHA-256", sha256Tag, key, message));
  assert.doesNotThrow(() => ReallyMeCrypto.verifyMac("HMAC-SHA-512", sha512Tag, key, message));
});

test("generic facade HMAC rejects invalid input and tampering", () => {
  const key = bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  const message = bytes("4869205468657265");
  const tag = ReallyMeCrypto.authenticate("HMAC-SHA-256", key, message);
  tag[0] ^= 0x01;

  assertReallyMeError(
    () => ReallyMeCrypto.verifyMac("HMAC-SHA-256", tag, key, message),
    "authentication-failed",
  );
  assert.throws(
    () => ReallyMeCrypto.authenticate("HMAC-SHA-256", new Uint8Array(), message),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.verifyMac("HMAC-SHA-256", new Uint8Array(1), key, message),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("generic facade PBKDF2 known answers", () => {
  const password = new TextEncoder().encode("password");
  const salt = new TextEncoder().encode("salt");

  assert.equal(
    hex(ReallyMeCrypto.deriveKey("PBKDF2-HMAC-SHA-256", password, salt, 100_000, 32)),
    "0394a2ede332c9a13eb82e9b24631604c31df978b4e2f0fbd2c549944f9d79a5",
  );
  assert.equal(
    hex(ReallyMeCrypto.deriveKey("PBKDF2-HMAC-SHA-512", password, salt, 100_000, 64)),
    "f5d17022c96af46c0a1dc49a58bbe654a28e98104883e4af4de974cda2c74122" +
      "dd082f4105a93fc80692ca4eb1a784cfeda81bfaa33f5192cc9143d818bd7581",
  );
});

test("generic facade PBKDF2 rejects invalid inputs and unsupported KDF", () => {
  const password = new TextEncoder().encode("password");
  const salt = new TextEncoder().encode("salt");

  assert.throws(
    () => ReallyMeCrypto.deriveKey("PBKDF2-HMAC-SHA-256", new Uint8Array(), salt, 100_000, 32),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveKey("PBKDF2-HMAC-SHA-256", password, new Uint8Array(), 100_000, 32),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveKey("PBKDF2-HMAC-SHA-256", password, salt, 0, 32),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveKey("PBKDF2-HMAC-SHA-256", password, salt, 99_999, 32),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveKey("PBKDF2-HMAC-SHA-512", password, salt, 10_000_001, 32),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  for (const algorithm of ["PBKDF2-HMAC-SHA-256", "PBKDF2-HMAC-SHA-512"]) {
    assert.throws(
      () => ReallyMeCrypto.deriveKey(algorithm, password, salt, 10_000_000, 4096),
      (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
    );
  }
  assert.throws(
    () => ReallyMeCrypto.deriveKey("HKDF-SHA256", password, salt, 1, 32),
    (error) => error instanceof ReallyMeCryptoError && error.code === "unsupported-algorithm",
  );
});

test("generic facade HKDF known answer", () => {
  const inputKeyMaterial = bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  const salt = bytes("000102030405060708090a0b0c");
  const info = bytes("f0f1f2f3f4f5f6f7f8f9");

  assert.equal(
    hex(ReallyMeCrypto.deriveHkdf("HKDF-SHA256", inputKeyMaterial, salt, info, 42)),
    "3cb25f25faacd57a90434f64d0362f2a" +
      "2d2d0a90cf1a5a4c5db02d56ecc4c5bf" +
      "34007208d5b887185865",
  );
  assert.equal(
    hex(ReallyMeCrypto.deriveHkdf("HKDF-SHA384", inputKeyMaterial, salt, info, 42)),
    "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7" +
      "48b6457763e4f0204fc5",
  );
  const expectedSha512 = "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb";
  assert.equal(
    hex(ReallyMeCrypto.deriveHkdf("HKDF-SHA512", inputKeyMaterial, salt, info, 42)),
    expectedSha512,
  );
  const request = create(CryptoOperationRequestSchema, {
    operation: {
      case: "hkdfDerive",
      value: {
        algorithm: { algorithm: { case: "kdf", value: KdfAlgorithm.HKDF_SHA512 } },
        inputKeyMaterial,
        salt,
        info,
        outputLength: 32,
      },
    },
  });
  const outcome = fromBinary(
    CryptoOperationResponseSchema,
    ReallyMeCrypto.processOperationResponse(toBinary(CryptoOperationRequestSchema, request)),
  ).outcome;
  assert.equal(outcome.case, "result");
  assert.equal(outcome.value.result.case, "hkdfDerive");
  assert.equal(hex(outcome.value.result.value.outputKeyMaterial), expectedSha512.slice(0, 64));
});

test("SHAKE binary operations execute in WASM and fail closed on invalid requests", () => {
  const run = (algorithm, outputLength) => {
    const request = create(CryptoOperationRequestSchema, {
      operation: { case: "shakeExpand", value: { algorithm, input: bytes("616263"), outputLength } },
    });
    return fromBinary(
      CryptoOperationResponseSchema,
      ReallyMeCrypto.processOperationResponse(toBinary(CryptoOperationRequestSchema, request)),
    ).outcome;
  };
  for (const [algorithm, expected] of [
    [ShakeAlgorithm.SHAKE128, "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"],
    [ShakeAlgorithm.SHAKE256, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"],
  ]) {
    const outcome = run(algorithm, 32);
    assert.equal(outcome.case, "result");
    assert.equal(outcome.value.result.case, "shakeExpand");
    assert.equal(outcome.value.result.value.algorithm, algorithm);
    assert.equal(hex(outcome.value.result.value.output), expected);
  }
  const empty = run(ShakeAlgorithm.SHAKE128, 0);
  assert.equal(empty.case, "result");
  assert.equal(empty.value.result.value.output.length, 0);
  const maximumWidth = 1_048_576;
  const maximum = run(ShakeAlgorithm.SHAKE128, maximumWidth);
  assert.equal(maximum.case, "result");
  assert.equal(maximum.value.result.case, "shakeExpand");
  assert.equal(maximum.value.result.value.algorithm, ShakeAlgorithm.SHAKE128);
  assert.equal(maximum.value.result.value.output.length, maximumWidth);
  assert.equal(
    hex(ReallyMeDigest.sha256(maximum.value.result.value.output)),
    "d694c48f77c24e42cbda2b9b811c3b28506b3a4df1aa1b594072331472789ecc",
  );
  for (const [algorithm, length, branch, reason] of [
    [ShakeAlgorithm.SHAKE128, undefined, "primitive", CryptoErrorReason.PRIMITIVE_INVALID_PARAMETER],
    [ShakeAlgorithm.SHAKE128, maximumWidth + 1, "primitive", CryptoErrorReason.PRIMITIVE_RESOURCE_LIMIT_EXCEEDED],
    [ShakeAlgorithm.SHAKE128, 0xffffffff, "primitive", CryptoErrorReason.PRIMITIVE_RESOURCE_LIMIT_EXCEEDED],
    [1234, 32, "provider", CryptoErrorReason.PROVIDER_UNSUPPORTED_ALGORITHM],
  ]) {
    const outcome = run(algorithm, length);
    assert.equal(outcome.case, "error");
    assert.equal(outcome.value.error.case, branch);
    assert.equal(outcome.value.error.value.reason, reason);
  }
});

test("NIST SHAKE cases match the public WASM binary operation", () => {
  for (const [algorithm, directory, expectedCount] of [
    [ShakeAlgorithm.SHAKE128, "shake-128", 269],
    [ShakeAlgorithm.SHAKE256, "shake-256", 41],
  ]) {
    const cases = externalHashKdfCases(`nist-acvp/hash/${directory}/internalProjection.json`)
      .filter(({ len, outLen }) => len % 8 === 0 && outLen % 8 === 0);
    assert.equal(cases.length, expectedCount);
    for (const vector of cases) {
      const caseId = `NIST ${directory} case ${vector.tcId}`;
      const input = bytes(vector.msg);
      const expected = bytes(vector.md);
      assert.equal(input.length, vector.len / 8, caseId);
      assert.equal(expected.length, vector.outLen / 8, caseId);
      const outcome = executeHashKdfCase("shakeExpand", { algorithm, input, outputLength: expected.length });
      assert.equal(outcome.case, "result", caseId);
      assert.equal(outcome.value.result.case, "shakeExpand", caseId);
      assert.equal(outcome.value.result.value.algorithm, algorithm, caseId);
      assert.deepEqual(outcome.value.result.value.output, expected, caseId);
    }
  }
});

test("Wycheproof HKDF-SHA512 cases match the public WASM binary operation", () => {
  const cases = externalHashKdfCases("wycheproof/hkdf_sha512_test.json");
  assert.equal(cases.length, 83);
  const widths = new Set([16, 24, 32, 48, 64]);
  let admitted = 0;
  for (const vector of cases) {
    const caseId = `Wycheproof case ${vector.tcId}`;
    const outcome = executeHashKdfCase("hkdfDerive", {
      algorithm: { algorithm: { case: "kdf", value: KdfAlgorithm.HKDF_SHA512 } },
      inputKeyMaterial: bytes(vector.ikm),
      salt: bytes(vector.salt),
      info: bytes(vector.info),
      outputLength: vector.size,
    });
    if (widths.has(vector.size)) {
      assert.equal(vector.result, "valid", caseId);
      assert.equal(outcome.case, "result", caseId);
      assert.equal(outcome.value.result.case, "hkdfDerive", caseId);
      const result = outcome.value.result.value;
      assert.equal(result.algorithm?.algorithm.case, "kdf", caseId);
      assert.equal(result.algorithm.algorithm.value, KdfAlgorithm.HKDF_SHA512, caseId);
      assert.deepEqual(result.outputKeyMaterial, bytes(vector.okm), caseId);
      admitted += 1;
    } else {
      assert.equal(outcome.case, "error", caseId);
      assert.equal(outcome.value.error.case, "primitive", caseId);
      assert.equal(outcome.value.error.value.reason, CryptoErrorReason.PRIMITIVE_INVALID_PARAMETER, caseId);
    }
  }
  assert.equal(admitted, 30);
});

function externalHashKdfCases(path) {
  const document = JSON.parse(readFileSync(new URL(`../../../vectors/external/${path}`, import.meta.url), "utf8"));
  return document.testGroups.flatMap(({ tests }) => tests);
}

function executeHashKdfCase(operationCase, value) {
  const request = create(CryptoOperationRequestSchema, { operation: { case: operationCase, value } });
  return fromBinary(
    CryptoOperationResponseSchema,
    ReallyMeCrypto.processOperationResponse(toBinary(CryptoOperationRequestSchema, request)),
  ).outcome;
}

test("generic facade HKDF rejects invalid inputs and unsupported KDF", () => {
  const salt = bytes("000102030405060708090a0b0c");
  const info = bytes("f0f1f2f3f4f5f6f7f8f9");

  assert.throws(
    () => ReallyMeCrypto.deriveHkdf("HKDF-SHA256", new Uint8Array(), salt, info, 42),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveHkdf("HKDF-SHA256", new Uint8Array([0x0b]), salt, info, 0),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeCrypto.deriveHkdf(
        "PBKDF2-HMAC-SHA-256",
        new Uint8Array([0x0b]),
        salt,
        info,
        42,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "unsupported-algorithm",
  );
});

test("generic facade JWA Concat KDF matches shared vector", () => {
  const sharedSecret = base64UrlBytes(vectorString(concatKdfVector, "shared_secret"));
  const algorithmId = base64UrlBytes(vectorString(concatKdfVector, "algorithm_id"));
  const partyUInfo = base64UrlBytes(vectorString(concatKdfVector, "party_u_info"));
  const partyVInfo = base64UrlBytes(vectorString(concatKdfVector, "party_v_info"));
  const expected = base64UrlBytes(vectorString(concatKdfVector, "derived_key"));
  const outputLength = vectorNumber(concatKdfVector, "output_len");

  assert.deepEqual(
    ReallyMeJwaConcatKdf.deriveSha256(
      sharedSecret,
      algorithmId,
      partyUInfo,
      partyVInfo,
      outputLength,
    ),
    expected,
  );
  assert.deepEqual(
    ReallyMeCrypto.deriveJwaConcatKdfSha256(
      "JWA-CONCAT-KDF-SHA256",
      sharedSecret,
      algorithmId,
      partyUInfo,
      partyVInfo,
      outputLength,
    ),
    expected,
  );
});

test("generic facade JWA Concat KDF rejects invalid inputs and unsupported KDF", () => {
  const sharedSecret = base64UrlBytes(vectorString(concatKdfVector, "shared_secret"));
  const algorithmId = base64UrlBytes(vectorString(concatKdfVector, "algorithm_id"));
  const partyUInfo = base64UrlBytes(vectorString(concatKdfVector, "party_u_info"));
  const partyVInfo = base64UrlBytes(vectorString(concatKdfVector, "party_v_info"));

  assert.throws(
    () =>
      ReallyMeCrypto.deriveJwaConcatKdfSha256(
        "JWA-CONCAT-KDF-SHA256",
        new Uint8Array(),
        algorithmId,
        partyUInfo,
        partyVInfo,
        16,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeCrypto.deriveJwaConcatKdfSha256(
        "JWA-CONCAT-KDF-SHA256",
        sharedSecret,
        new Uint8Array(),
        partyUInfo,
        partyVInfo,
        16,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeCrypto.deriveJwaConcatKdfSha256(
        "JWA-CONCAT-KDF-SHA256",
        sharedSecret,
        algorithmId,
        partyUInfo,
        partyVInfo,
        0,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeCrypto.deriveJwaConcatKdfSha256(
        "HKDF-SHA256",
        sharedSecret,
        algorithmId,
        partyUInfo,
        partyVInfo,
        16,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "unsupported-algorithm",
  );
});

test("argon2id rejects unspecified and unassigned versions before provider access", () => {
  for (const version of [Argon2idKdfVersion.UNSPECIFIED, 99, -1, 1.5, "1"]) {
    assertReallyMeError(
      () => ReallyMeArgon2id.deriveKey(version, new Uint8Array(1), new Uint8Array(16)),
      "invalid-input",
    );
  }
});

test("argon2id known answer derives through WASM", () => {
  const secret = new TextEncoder().encode("password");
  const salt = new TextEncoder().encode("somesaltvalue1234");
  const expected = bytes(
    "53334265f014b5a46f2b3fce4de2c965669b6cd3a4879366385dfc301c234757",
  );

  assert.deepEqual(ReallyMeArgon2id.deriveKey(Argon2idKdfVersion.V1, secret, salt), expected);
  assert.deepEqual(ReallyMeCrypto.deriveArgon2id(Argon2idKdfVersion.V1, secret, salt), expected);
});

test("pbkdf2 rejects a work factor below the public minimum", () => {
  const vector = pbkdf2Vector.pbkdf2_hmac_sha256;
  assertReallyMeError(
    () => ReallyMeCrypto.deriveKey(
      "PBKDF2-HMAC-SHA-256",
      base64UrlBytes(vectorString(vector, "password")),
      base64UrlBytes(vectorString(vector, "salt")),
      vectorNumber(vector, "iterations") - 1,
      vectorNumber(vector, "output_len"),
    ),
    "invalid-input",
  );
});

test("argon2id shared vector derives through WASM", () => {
  const secret = base64UrlBytes(vectorString(argon2idVector, "secret"));
  const salt = base64UrlBytes(vectorString(argon2idVector, "salt"));
  const expected = base64UrlBytes(vectorString(argon2idVector, "derived_key"));

  assert.deepEqual(ReallyMeArgon2id.deriveKey(Argon2idKdfVersion.V1, secret, salt), expected);
  assert.deepEqual(ReallyMeCrypto.deriveArgon2id(Argon2idKdfVersion.V1, secret, salt), expected);
});

test("aes-256-gcm-siv shared vector seals and opens through WASM", () => {
  const key = base64UrlBytes(vectorString(aes256GcmSivVector, "key"));
  const nonce = base64UrlBytes(vectorString(aes256GcmSivVector, "nonce"));
  const aad = base64UrlBytes(vectorString(aes256GcmSivVector, "aad"));
  const plaintext = base64UrlBytes(vectorString(aes256GcmSivVector, "plaintext"));
  const ciphertextWithTag = base64UrlBytes(
    vectorString(aes256GcmSivVector, "ciphertext_with_tag"),
  );

  // GCM-SIV is deterministic, so sealing must reproduce the committed bytes.
  assert.deepEqual(
    ReallyMeCrypto.seal("AES-256-GCM-SIV", key, nonce, aad, plaintext),
    ciphertextWithTag,
  );
  assert.deepEqual(
    ReallyMeCrypto.open("AES-256-GCM-SIV", key, nonce, aad, ciphertextWithTag),
    plaintext,
  );

  const tampered = Uint8Array.from(ciphertextWithTag);
  tampered[tampered.length - 1] ^= 0x01;
  assert.throws(
    () => ReallyMeCrypto.open("AES-256-GCM-SIV", key, nonce, aad, tampered),
    (error) =>
      error instanceof ReallyMeCryptoError && error.code === "authentication-failed",
  );
  assert.throws(
    () => ReallyMeCrypto.seal("AES-256-GCM", key, nonce, "not-bytes", plaintext),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("argon2id rejects invalid inputs through typed errors", () => {
  const secret = new TextEncoder().encode("password");
  const salt = new TextEncoder().encode("somesaltvalue1234");

  assert.throws(
    () => ReallyMeArgon2id.deriveKey(99, secret, salt),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeArgon2id.deriveKey(1, new Uint8Array(), salt),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeArgon2id.deriveKey(1, secret, new Uint8Array(15)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("aead vectors seal and open through WASM", () => {
  const cases = [
    {
      algorithm: "AES-128-GCM",
      vector: aes128GcmVector,
    },
    {
      algorithm: "AES-192-GCM",
      vector: aes192GcmVector,
    },
    {
      algorithm: "AES-256-GCM",
      vector: aes256GcmVector,
    },
    {
      algorithm: "ChaCha20-Poly1305",
      vector: chachaCase("chacha20_poly1305"),
    },
    {
      algorithm: "XChaCha20-Poly1305",
      vector: chachaCase("xchacha20_poly1305"),
    },
  ];

  for (const testCase of cases) {
    const key = base64UrlBytes(vectorString(testCase.vector, "key"));
    const nonce = base64UrlBytes(vectorString(testCase.vector, "nonce"));
    const aad = base64UrlBytes(vectorString(testCase.vector, "aad"));
    const plaintext = base64UrlBytes(vectorString(testCase.vector, "plaintext"));
    const ciphertextWithTag = base64UrlBytes(
      vectorString(testCase.vector, "ciphertext_with_tag"),
    );

    assert.deepEqual(
      ReallyMeCrypto.seal(testCase.algorithm, key, nonce, aad, plaintext),
      ciphertextWithTag,
    );
    assert.deepEqual(
      ReallyMeCrypto.open(testCase.algorithm, key, nonce, aad, ciphertextWithTag),
      plaintext,
    );

    // A one-bit flip of the authentication tag must be rejected.
    const tamperedTag = Uint8Array.from(ciphertextWithTag);
    tamperedTag[tamperedTag.length - 1] ^= 0x01;
    assert.throws(
      () => ReallyMeCrypto.open(testCase.algorithm, key, nonce, aad, tamperedTag),
      (error) =>
        error instanceof ReallyMeCryptoError && error.code === "authentication-failed",
      `${testCase.algorithm} tag tamper`,
    );

    // A one-bit flip of the AAD must also break authentication.
    if (aad.length > 0) {
      const tamperedAad = Uint8Array.from(aad);
      tamperedAad[0] ^= 0x01;
      assert.throws(
        () =>
          ReallyMeCrypto.open(testCase.algorithm, key, nonce, tamperedAad, ciphertextWithTag),
        (error) =>
          error instanceof ReallyMeCryptoError && error.code === "authentication-failed",
        `${testCase.algorithm} aad tamper`,
      );
    }
  }
});

test("aead rejects malformed and tampered inputs through typed errors", () => {
  const key = base64UrlBytes(vectorString(aes256GcmVector, "key"));
  const nonce = base64UrlBytes(vectorString(aes256GcmVector, "nonce"));
  const aad = base64UrlBytes(vectorString(aes256GcmVector, "aad"));
  const plaintext = base64UrlBytes(vectorString(aes256GcmVector, "plaintext"));
  const ciphertextWithTag = ReallyMeCrypto.seal(
    "AES-256-GCM-SIV",
    key,
    nonce,
    aad,
    plaintext,
  );
  const tampered = Uint8Array.from(ciphertextWithTag);
  tampered[0] ^= 0x01;

  assert.deepEqual(
    ReallyMeCrypto.open("AES-256-GCM-SIV", key, nonce, aad, ciphertextWithTag),
    plaintext,
  );
  assert.throws(
    () => ReallyMeCrypto.seal("AES-256-GCM", new Uint8Array(31), nonce, aad, plaintext),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeCrypto.seal(
        "AES-128-GCM",
        new Uint8Array(32),
        nonce,
        aad,
        plaintext,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.seal("AES-192-GCM", new Uint8Array(23), nonce, aad, plaintext),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.seal("XChaCha20-Poly1305", key, nonce, aad, plaintext),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.open("AES-256-GCM", key, nonce, aad, new Uint8Array(15)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.open("AES-256-GCM-SIV", key, nonce, aad, tampered),
    (error) =>
      error instanceof ReallyMeCryptoError && error.code === "authentication-failed",
  );
});

test("aes-kw vectors wrap and unwrap through WASM", () => {
  for (const [algorithm, vector] of [
    ["AES-128-KW", aes128KwVector],
    ["AES-192-KW", aes192KwVector],
    ["AES-256-KW", aes256KwVector],
  ]) {
    const kek = base64UrlBytes(vectorString(vector, "kek"));
    const keyData = base64UrlBytes(vectorString(vector, "key_data"));
    const wrappedKey = base64UrlBytes(vectorString(vector, "wrapped_key"));

    const producedWrappedKey = ReallyMeCrypto.wrapKey(algorithm, kek, keyData);
    assert.equal(producedWrappedKey.length, keyData.length + 8);
    assert.deepEqual(producedWrappedKey, wrappedKey);
    const producedKeyData = ReallyMeCrypto.unwrapKey(algorithm, kek, wrappedKey);
    assert.equal(producedKeyData.length, wrappedKey.length - 8);
    assert.deepEqual(producedKeyData, keyData);
  }
});

test("kmac256 vector derives through WASM", () => {
  const key = base64UrlBytes(vectorString(kmac256Vector, "key"));
  const context = base64UrlBytes(vectorString(kmac256Vector, "context"));
  const customization = base64UrlBytes(vectorString(kmac256Vector, "customization"));
  const outputLength = vectorNumber(kmac256Vector, "output_length");
  const derivedKey = base64UrlBytes(vectorString(kmac256Vector, "derived_key"));

  assert.deepEqual(
    ReallyMeKmac.deriveKmac256(key, context, customization, outputLength),
    derivedKey,
  );
  assert.deepEqual(
    ReallyMeCrypto.deriveKmac256("KMAC256", key, context, customization, outputLength),
    derivedKey,
  );
});

test("kmac256 output reader wipes invalid provider output lengths", () => {
  const outputLength = vectorNumber(kmac256Vector, "output_length");
  const output = new Uint8Array(outputLength - 1).fill(0xa5);
  assertReallyMeError(
    () => readIndependentProviderBytes(output, outputLength, []),
    "provider-failure",
  );
  assert.deepEqual(output, new Uint8Array(output.length));
});

test("kmac256 rejects an untrusted aliasing provider without clearing caller input", () => {
  const storage = new Uint8Array(64).fill(0x5a);
  const key = storage.subarray(0, 32);
  const context = new Uint8Array([1, 2, 3]);
  const customization = new Uint8Array([4, 5, 6]);
  const originalStorage = storage.slice();
  const aliasingProvider = createWasmProviderFromModule({
    ...wasmProviderModule,
    kmac256Derive: () => storage.subarray(16, 48),
  });

  assertReallyMeError(
    () =>
      ReallyMeKmac.deriveKmac256WithProvider(
        aliasingProvider,
        key,
        context,
        customization,
        32,
      ),
    "provider-failure",
  );
  assert.deepEqual(storage, originalStorage);
});

test("kmac256 rejects oversized boundary inputs before provider dispatch", () => {
  const validKey = new Uint8Array(32);
  const provider = installedWasmProvider;

  for (const [key, context, customization] of [
    [new Uint8Array(KMAC256_MAX_KEY_LENGTH + 1), new Uint8Array(), new Uint8Array()],
    [validKey, new Uint8Array(KMAC256_MAX_CONTEXT_LENGTH + 1), new Uint8Array()],
    [validKey, new Uint8Array(), new Uint8Array(KMAC256_MAX_CUSTOMIZATION_LENGTH + 1)],
  ]) {
    assertReallyMeError(
      () => ReallyMeKmac.deriveKmac256WithProvider(provider, key, context, customization, 32),
      "invalid-input",
    );
  }
});

test("WASM provider construction requires every advertised algorithm hook", () => {
  const requiredHooks = [
    "aes128KwWrapKey",
    "aes128KwUnwrapKey",
    "aes192KwWrapKey",
    "aes192KwUnwrapKey",
    "kmac256Derive",
  ];

  for (const hook of requiredHooks) {
    const incompleteModule = { ...wasmProviderModule };
    delete incompleteModule[hook];
    assertReallyMeError(
      () => createWasmProviderFromModule(incompleteModule),
      "provider-failure",
    );
  }
});

test("aes-kw rejects malformed and tampered inputs through typed errors", () => {
  const kek = base64UrlBytes(vectorString(aes256KwVector, "kek"));
  const keyData = base64UrlBytes(vectorString(aes256KwVector, "key_data"));
  const wrappedKey = ReallyMeCrypto.wrapKey("AES-256-KW", kek, keyData);
  const tampered = Uint8Array.from(wrappedKey);
  tampered[0] ^= 0x01;

  assert.throws(
    () => ReallyMeCrypto.wrapKey("AES-256-KW", new Uint8Array(31), keyData),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.wrapKey("AES-256-KW", kek, new Uint8Array(15)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.unwrapKey("AES-256-KW", kek, new Uint8Array(23)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.unwrapKey("AES-256-KW", kek, tampered),
    (error) =>
      error instanceof ReallyMeCryptoError && error.code === "authentication-failed",
  );
});

test("aes-kw rejects unknown suites and missing injected providers before key use", () => {
  const kek = new Uint8Array(32).fill(0x31);
  const key = new Uint8Array(16).fill(0x42);
  assertReallyMeError(() => ReallyMeCrypto.wrapKey("AES-512-KW", kek, key), "unsupported-algorithm");
  assertReallyMeError(() => ReallyMeAesKw.wrapKey("AES-512-KW", kek, key), "invalid-input");
  assertReallyMeError(() => ReallyMeAesKw.wrapKeyWithProvider("AES-256-KW", undefined, kek, key), "provider-failure");
  assert.deepEqual(key, new Uint8Array(16).fill(0x42));
});

test("aes-kw output reader wipes malformed wrapped and plaintext keys", () => {
  for (const expectedLength of [40, 32]) {
    const output = new Uint8Array(expectedLength - 1).fill(0xa5);
    assertReallyMeError(
      () => readIndependentProviderBytes(output, expectedLength, []),
      "provider-failure",
    );
    assert.deepEqual(output, new Uint8Array(output.length));
  }
});

test("aes-kw rejects an untrusted aliasing provider without clearing caller input", () => {
  const wrappingKey = new Uint8Array(32).fill(0x31);
  const wrapStorage = new Uint8Array(40).fill(0x42);
  const keyToWrap = wrapStorage.subarray(0, 32);
  const originalWrappingKey = wrappingKey.slice();
  const originalWrapStorage = wrapStorage.slice();
  const aliasingProvider = createWasmProviderFromModule({
    ...wasmProviderModule,
    aes256KwWrapKey: () => wrapStorage,
    aes256KwUnwrapKey: () => wrappingKey,
  });

  assertReallyMeError(
    () =>
      ReallyMeAesKw.wrapKeyWithProvider(
        "AES-256-KW",
        aliasingProvider,
        wrappingKey,
        keyToWrap,
      ),
    "provider-failure",
  );
  assert.deepEqual(wrapStorage, originalWrapStorage);

  const wrappedKey = new Uint8Array(40).fill(0x53);
  assertReallyMeError(
    () =>
      ReallyMeAesKw.unwrapKeyWithProvider(
        "AES-256-KW",
        aliasingProvider,
        wrappingKey,
        wrappedKey,
      ),
    "provider-failure",
  );
  assert.deepEqual(wrappingKey, originalWrappingKey);
});

test("hpke vectors seal and open through WASM", () => {
  const cases = [
    {
      suite: "DHKEM-P256-HKDF-SHA256-HKDF-SHA256-AES-256-GCM",
      caseName: "p256_sha256_aes256gcm",
      publicKeyLength: HPKE_P256_PUBLIC_KEY_LENGTH,
      wasmSuite: 1,
    },
    {
      suite: "DHKEM-X25519-HKDF-SHA256-HKDF-SHA256-CHACHA20-POLY1305",
      caseName: "x25519_sha256_chacha20poly1305",
      publicKeyLength: HPKE_X25519_PUBLIC_KEY_LENGTH,
      wasmSuite: 2,
    },
  ];

  for (const testCase of cases) {
    const vector = hpkeCase(testCase.caseName);
    const recipientSecretKey = base64UrlBytes(vectorString(vector, "recipient_secret_key"));
    const recipientPublicKey = base64UrlBytes(vectorString(vector, "recipient_public_key"));
    const info = base64UrlBytes(vectorString(vector, "info"));
    const aad = base64UrlBytes(vectorString(vector, "aad"));
    const plaintext = base64UrlBytes(vectorString(vector, "plaintext"));
    const encapsulatedKey = base64UrlBytes(vectorString(vector, "encapsulated_key"));
    const ciphertext = base64UrlBytes(vectorString(vector, "ciphertext"));

    assert.equal(recipientPublicKey.length, testCase.publicKeyLength);

    assert.deepEqual(
      ReallyMeCrypto.openHpke(
        testCase.suite,
        recipientSecretKey,
        encapsulatedKey,
        info,
        aad,
        ciphertext,
      ),
      plaintext,
    );

    const badTag = ciphertext.slice();
    badTag[badTag.length - 1] ^= 1;
    assert.throws(
      () => bundledWasm.hpkeOpenBase(
        testCase.wasmSuite, recipientSecretKey, encapsulatedKey, info, aad, badTag,
      ),
      (error) => error === 3, // WASM authentication failure status.
    );
    assert.throws(
      () => ReallyMeCrypto.openHpke(
        testCase.suite, recipientSecretKey, encapsulatedKey, info, aad, badTag,
      ),
      (error) => {
        assert.deepEqual(error, new ReallyMeCryptoError("authentication-failed"));
        assert.equal(Object.hasOwn(error, "cause"), false);
        return true;
      },
    );

    const randomized = ReallyMeCrypto.sealHpke(
      testCase.suite,
      recipientPublicKey,
      info,
      aad,
      plaintext,
    );
    assert.equal(randomized.encapsulatedKey.length, testCase.publicKeyLength);
    assert.equal(randomized.ciphertext.length, ciphertext.length);
    assert.deepEqual(
      ReallyMeCrypto.openHpke(
        testCase.suite,
        recipientSecretKey,
        randomized.encapsulatedKey,
        info,
        aad,
        randomized.ciphertext,
      ),
      plaintext,
    );
  }
});

test("HPKE accepts HKDF info beyond the former u16-sized boundary", () => {
  const vector = hpkeCase("x25519_sha256_chacha20poly1305");
  const recipientSecretKey = base64UrlBytes(vectorString(vector, "recipient_secret_key"));
  const recipientPublicKey = base64UrlBytes(vectorString(vector, "recipient_public_key"));
  const info = new Uint8Array(65_531).fill(0x4f);
  const sealed = ReallyMeHpke.sealBase(
    "DHKEM-X25519-HKDF-SHA256-HKDF-SHA256-CHACHA20-POLY1305",
    recipientPublicKey,
    info,
    new Uint8Array(),
    Uint8Array.of(0x42),
  );

  assert.deepEqual(
    ReallyMeHpke.openBase(
      "DHKEM-X25519-HKDF-SHA256-HKDF-SHA256-CHACHA20-POLY1305",
      recipientSecretKey,
      sealed.encapsulatedKey,
      info,
      new Uint8Array(),
      sealed.ciphertext,
    ),
    Uint8Array.of(0x42),
  );
});

test("hpke rejects malformed and tampered inputs through typed errors", () => {
  const vector = hpkeCase("p256_sha256_aes256gcm");
  const recipientSecretKey = base64UrlBytes(vectorString(vector, "recipient_secret_key"));
  const info = base64UrlBytes(vectorString(vector, "info"));
  const aad = base64UrlBytes(vectorString(vector, "aad"));
  const plaintext = base64UrlBytes(vectorString(vector, "plaintext"));
  const encapsulatedKey = base64UrlBytes(vectorString(vector, "encapsulated_key"));
  const tamperedCiphertext = base64UrlBytes(vectorString(vector, "tampered_ciphertext"));

  assert.throws(
    () =>
      ReallyMeCrypto.openHpke(
        "DHKEM-P256-HKDF-SHA256-HKDF-SHA256-AES-256-GCM",
        recipientSecretKey,
        encapsulatedKey.subarray(0, encapsulatedKey.length - 1),
        info,
        aad,
        base64UrlBytes(vectorString(vector, "ciphertext")),
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeCrypto.sealHpke(
        "DHKEM-P256-HKDF-SHA256-HKDF-SHA256-AES-256-GCM",
        new Uint8Array(64),
        info,
        aad,
        plaintext,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeCrypto.openHpke(
        "DHKEM-P256-HKDF-SHA256-HKDF-SHA256-AES-256-GCM",
        new Uint8Array(31),
        encapsulatedKey,
        info,
        aad,
        tamperedCiphertext,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeHpke.openBase(
        "DHKEM-P256-HKDF-SHA256-HKDF-SHA256-AES-256-GCM",
        recipientSecretKey,
        encapsulatedKey,
        info,
        aad,
        tamperedCiphertext,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "authentication-failed",
  );

  const x25519 = hpkeCase("x25519_sha256_chacha20poly1305");
  const wrongAad = base64UrlBytes(vectorString(x25519, "aad"));
  wrongAad[0] ^= 0x01;
  assertReallyMeError(
    () => ReallyMeCrypto.openHpke(
      "DHKEM-X25519-HKDF-SHA256-HKDF-SHA256-CHACHA20-POLY1305",
      base64UrlBytes(vectorString(x25519, "recipient_secret_key")),
      base64UrlBytes(vectorString(x25519, "encapsulated_key")),
      base64UrlBytes(vectorString(x25519, "info")),
      wrongAad,
      base64UrlBytes(vectorString(x25519, "ciphertext")),
    ),
    "authentication-failed",
  );
});

test("x-wing vectors derive, encapsulate, and decapsulate through WASM", () => {
  const cases = [
    {
      algorithm: "X-Wing-768",
      caseName: "x_wing_768",
      publicKeyLength: X_WING_768_PUBLIC_KEY_LENGTH,
      ciphertextLength: X_WING_768_CIPHERTEXT_LENGTH,
    },
  ];

  for (const testCase of cases) {
    const vector = xWingCase(testCase.caseName);
    const secretKey = base64UrlBytes(vectorString(vector, "secret_key"));
    const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
    const ciphertext = base64UrlBytes(vectorString(vector, "ciphertext"));
    const sharedSecret = base64UrlBytes(vectorString(vector, "shared_secret"));

    assert.equal(vectorNumber(vector, "public_key_length"), testCase.publicKeyLength);
    assert.equal(vectorNumber(vector, "ciphertext_length"), testCase.ciphertextLength);

    const keyPair = ReallyMeXWing.deriveKeyPair(testCase.algorithm, secretKey);
    assert.equal(keyPair.secretKey.length, X_WING_SECRET_KEY_LENGTH);
    assert.deepEqual(keyPair.secretKey, secretKey);
    assert.deepEqual(keyPair.publicKey, publicKey);

    const encapsulation = ReallyMeCrypto.encapsulate(testCase.algorithm, publicKey);
    assert.equal(encapsulation.ciphertext.length, testCase.ciphertextLength);
    assert.equal(encapsulation.sharedSecret.length, X_WING_SHARED_SECRET_LENGTH);
    assert.deepEqual(
      ReallyMeCrypto.decapsulate(testCase.algorithm, encapsulation.ciphertext, secretKey),
      encapsulation.sharedSecret,
    );

    assert.deepEqual(
      ReallyMeCrypto.decapsulate(testCase.algorithm, ciphertext, secretKey),
      sharedSecret,
    );
  }
});

test("x-wing rejects malformed inputs through typed errors", () => {
  const vector = xWingCase("x_wing_768");
  const secretKey = base64UrlBytes(vectorString(vector, "secret_key"));
  const ciphertext = base64UrlBytes(vectorString(vector, "ciphertext"));

  assert.throws(
    () => ReallyMeXWing.deriveKeyPair("X-Wing-768", new Uint8Array(31)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.encapsulate("X-Wing-768", new Uint8Array(1_215)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.decapsulate("X-Wing-768", ciphertext.subarray(0, ciphertext.length - 1), secretKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.decapsulate("X-Wing-768", ciphertext, new Uint8Array(31)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("ml-kem vectors decapsulate and roundtrip through WASM", () => {
  const cases = [
    {
      algorithm: "ML-KEM-512",
      publicKeyLength: ML_KEM_512_PUBLIC_KEY_LENGTH,
      ciphertextLength: ML_KEM_512_CIPHERTEXT_LENGTH,
    },
    {
      algorithm: "ML-KEM-768",
      publicKeyLength: ML_KEM_768_PUBLIC_KEY_LENGTH,
      ciphertextLength: ML_KEM_768_CIPHERTEXT_LENGTH,
    },
    {
      algorithm: "ML-KEM-1024",
      publicKeyLength: ML_KEM_1024_PUBLIC_KEY_LENGTH,
      ciphertextLength: ML_KEM_1024_CIPHERTEXT_LENGTH,
    },
  ];

  for (const testCase of cases) {
    const vector = mlKemCase(testCase.algorithm);
    const secretKey = base64UrlBytes(vectorString(vector, "secret_key"));
    const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
    const ciphertext = base64UrlBytes(vectorString(vector, "ciphertext"));
    const sharedSecret = base64UrlBytes(vectorString(vector, "shared_secret"));
    const tamperedCiphertext = base64UrlBytes(
      vectorString(vector, "tampered_ciphertext"),
    );
    const tamperedSharedSecret = base64UrlBytes(
      vectorString(vector, "tampered_shared_secret"),
    );

    assert.equal(vectorNumber(vector, "public_key_length"), testCase.publicKeyLength);
    assert.equal(publicKey.length, testCase.publicKeyLength);
    assert.equal(secretKey.length, ML_KEM_SECRET_KEY_LENGTH);
    assert.equal(ciphertext.length, testCase.ciphertextLength);

    assert.deepEqual(
      ReallyMeCrypto.decapsulate(testCase.algorithm, ciphertext, secretKey),
      sharedSecret,
    );
    assert.deepEqual(
      ReallyMeCrypto.decapsulate(testCase.algorithm, tamperedCiphertext, secretKey),
      tamperedSharedSecret,
    );

    const generated = ReallyMeCrypto.generateKemKeyPair(testCase.algorithm);
    assert.equal(generated.publicKey.length, testCase.publicKeyLength);
    assert.equal(generated.secretKey.length, ML_KEM_SECRET_KEY_LENGTH);

    const encapsulation = ReallyMeCrypto.encapsulate(testCase.algorithm, generated.publicKey);
    assert.equal(encapsulation.ciphertext.length, testCase.ciphertextLength);
    assert.equal(encapsulation.sharedSecret.length, ML_KEM_SHARED_SECRET_LENGTH);
    assert.deepEqual(
      ReallyMeCrypto.decapsulate(
        testCase.algorithm,
        encapsulation.ciphertext,
        generated.secretKey,
      ),
      encapsulation.sharedSecret,
    );
  }
});

test("ml-kem rejects malformed inputs through typed errors", () => {
  const vector = mlKemCase("ML-KEM-768");
  const secretKey = base64UrlBytes(vectorString(vector, "secret_key"));
  const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
  const ciphertext = base64UrlBytes(vectorString(vector, "ciphertext"));

  assert.throws(
    () => ReallyMeMlKem.encapsulate("ML-KEM-768", new Uint8Array(1_183)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.decapsulate("ML-KEM-768", ciphertext.subarray(0, ciphertext.length - 1), secretKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.decapsulate("ML-KEM-768", ciphertext, new Uint8Array(63)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.deepEqual(
    ReallyMeCrypto.decapsulate("ML-KEM-768", ciphertext, secretKey),
    ReallyMeMlKem.decapsulate("ML-KEM-768", ciphertext, secretKey),
  );
  assert.equal(publicKey.length, ML_KEM_768_PUBLIC_KEY_LENGTH);
});

test("ml-kem derives vector keypairs and verifies vector decapsulation through WASM", () => {
  const cases = [
    {
      algorithm: "ML-KEM-512",
      publicKeyLength: ML_KEM_512_PUBLIC_KEY_LENGTH,
      ciphertextLength: ML_KEM_512_CIPHERTEXT_LENGTH,
    },
    {
      algorithm: "ML-KEM-768",
      publicKeyLength: ML_KEM_768_PUBLIC_KEY_LENGTH,
      ciphertextLength: ML_KEM_768_CIPHERTEXT_LENGTH,
    },
    {
      algorithm: "ML-KEM-1024",
      publicKeyLength: ML_KEM_1024_PUBLIC_KEY_LENGTH,
      ciphertextLength: ML_KEM_1024_CIPHERTEXT_LENGTH,
    },
  ];

  for (const testCase of cases) {
    const vector = mlKemCase(testCase.algorithm);
    const secretKey = base64UrlBytes(vectorString(vector, "secret_key"));
    const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
    const ciphertext = base64UrlBytes(vectorString(vector, "ciphertext"));
    const sharedSecret = base64UrlBytes(vectorString(vector, "shared_secret"));
    const first = ReallyMeMlKem.deriveKeyPair(testCase.algorithm, secretKey);
    const second = ReallyMeMlKem.deriveKeyPair(testCase.algorithm, secretKey);

    assert.deepEqual(first, second);
    assert.equal(first.publicKey.length, testCase.publicKeyLength);
    assert.deepEqual(first.publicKey, publicKey);
    assert.deepEqual(first.secretKey, secretKey);
    assert.deepEqual(
      ReallyMeMlKem.decapsulate(
        testCase.algorithm,
        ciphertext,
        first.secretKey,
      ),
      sharedSecret,
    );
    const randomized = ReallyMeMlKem.encapsulate(testCase.algorithm, first.publicKey);
    assert.equal(randomized.ciphertext.length, testCase.ciphertextLength);
    assert.deepEqual(
      ReallyMeMlKem.decapsulate(testCase.algorithm, randomized.ciphertext, first.secretKey),
      randomized.sharedSecret,
    );
  }

  assert.throws(
    () => ReallyMeMlKem.deriveKeyPair("ML-KEM-768", new Uint8Array(63)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("ml-dsa vectors sign and verify through WASM", () => {
  const cases = [
    {
      algorithm: "ML-DSA-44",
      publicKeyLength: ML_DSA_44_PUBLIC_KEY_LENGTH,
      signatureLength: ML_DSA_44_SIGNATURE_LENGTH,
    },
    {
      algorithm: "ML-DSA-65",
      publicKeyLength: ML_DSA_65_PUBLIC_KEY_LENGTH,
      signatureLength: ML_DSA_65_SIGNATURE_LENGTH,
    },
    {
      algorithm: "ML-DSA-87",
      publicKeyLength: ML_DSA_87_PUBLIC_KEY_LENGTH,
      signatureLength: ML_DSA_87_SIGNATURE_LENGTH,
    },
  ];

  for (const testCase of cases) {
    const vector = mlDsaCase(testCase.algorithm);
    const secretKey = base64UrlBytes(vectorString(vector, "secret_key"));
    const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
    const message = base64UrlBytes(vectorString(vector, "message"));
    const signature = base64UrlBytes(vectorString(vector, "signature"));

    assert.equal(vectorNumber(vector, "public_key_length"), testCase.publicKeyLength);
    assert.equal(publicKey.length, testCase.publicKeyLength);
    assert.equal(secretKey.length, ML_DSA_SECRET_KEY_LENGTH);
    assert.equal(signature.length, testCase.signatureLength);

    assert.deepEqual(
      ReallyMeCrypto.sign(testCase.algorithm, message, secretKey),
      signature,
    );
    ReallyMeCrypto.verify(testCase.algorithm, signature, message, publicKey);

    const generated = ReallyMeCrypto.generateKeyPair(testCase.algorithm);
    assert.equal(generated.publicKey.length, testCase.publicKeyLength);
    assert.equal(generated.secretKey.length, ML_DSA_SECRET_KEY_LENGTH);
    const generatedSignature = ReallyMeCrypto.sign(
      testCase.algorithm,
      message,
      generated.secretKey,
    );
    assert.equal(generatedSignature.length, testCase.signatureLength);
    ReallyMeCrypto.verify(
      testCase.algorithm,
      generatedSignature,
      message,
      generated.publicKey,
    );
  }
});

test("ml-dsa derives vector keypairs from supplied seeds through WASM", () => {
  const cases = [
    {
      algorithm: "ML-DSA-44",
      publicKeyLength: ML_DSA_44_PUBLIC_KEY_LENGTH,
    },
    {
      algorithm: "ML-DSA-65",
      publicKeyLength: ML_DSA_65_PUBLIC_KEY_LENGTH,
    },
    {
      algorithm: "ML-DSA-87",
      publicKeyLength: ML_DSA_87_PUBLIC_KEY_LENGTH,
    },
  ];

  for (const testCase of cases) {
    const vector = mlDsaCase(testCase.algorithm);
    const seed = base64UrlBytes(vectorString(vector, "secret_key"));
    const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
    const first = ReallyMeMlDsa.deriveKeyPair(testCase.algorithm, seed);
    const second = ReallyMeMlDsa.deriveKeyPair(testCase.algorithm, seed);
    const facade = ReallyMeCrypto.deriveKeyPair(testCase.algorithm, seed);

    assert.deepEqual(first, second);
    assert.equal(first.publicKey.length, testCase.publicKeyLength);
    assert.deepEqual(first.publicKey, publicKey);
    assert.deepEqual(first.secretKey, seed);
    assert.deepEqual(facade.publicKey, publicKey);
    assert.deepEqual(facade.secretKey, seed);
  }

  assert.throws(
    () => ReallyMeMlDsa.deriveKeyPair("ML-DSA-65", new Uint8Array(31)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("ml-dsa rejects tampered and malformed inputs through typed errors", () => {
  const vector = mlDsaCase("ML-DSA-65");
  const secretKey = base64UrlBytes(vectorString(vector, "secret_key"));
  const publicKey = base64UrlBytes(vectorString(vector, "public_key"));
  const message = base64UrlBytes(vectorString(vector, "message"));
  const signature = base64UrlBytes(vectorString(vector, "signature"));
  const tamperedSignature = Uint8Array.from(signature);
  tamperedSignature[tamperedSignature.length - 1] ^= 0x01;

  assertReallyMeError(
    () => ReallyMeMlDsa.verify("ML-DSA-65", tamperedSignature, message, publicKey),
    "invalid-signature",
  );
  assert.throws(
    () => ReallyMeCrypto.sign("ML-DSA-65", message, new Uint8Array(31)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.verify("ML-DSA-65", signature, message, new Uint8Array(1_951)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.verify("ML-DSA-65", new Uint8Array(3_308), message, publicKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.deepEqual(
    ReallyMeMlDsa.sign("ML-DSA-65", message, secretKey),
    signature,
  );
});

test("all SLH-DSA suites reproduce independently generated vectors through WASM", () => {
  const corpus = JSON.parse(
    readFileSync(new URL("../../../vectors/slh_dsa_openssl_pure.json", import.meta.url), "utf8"),
  );
  const message = base64UrlBytes(corpus.message);
  assert.equal(new Set(corpus.vectors.map((vector) => vector.algorithm)).size, 12);
  for (const vector of corpus.vectors) {
    const algorithm = vector.algorithm;
    const publicKey = base64UrlBytes(vector.public_key);
    const signature = base64UrlBytes(vector.signature);
    ReallyMeCrypto.verify(algorithm, signature, message, publicKey);
    assert.throws(
      () => ReallyMeCrypto.verify(algorithm, signature.subarray(1), message, publicKey),
      (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
    );
    const seed = base64UrlBytes(vector.keygen_seeds);
    const secretKey = base64UrlBytes(vector.secret_key);
    const width = seed.length / 3;
    const keyPair = ReallyMeSlhDsa.deriveKeyPair(
      algorithm, seed.subarray(0, width), seed.subarray(width, 2 * width), seed.subarray(2 * width),
    );
    try {
      assert.deepEqual(keyPair.publicKey, publicKey);
      assert.deepEqual(keyPair.secretKey, secretKey);
      assert.deepEqual(ReallyMeCrypto.sign(algorithm, message, keyPair.secretKey), signature);
      if (algorithm === "SLH-DSA-SHA2-192s" || algorithm === "SLH-DSA-SHAKE-256f") {
        const generated = ReallyMeCrypto.generateKeyPair(algorithm);
        try {
          assert.equal(generated.publicKey.length, publicKey.length);
          assert.equal(generated.secretKey.length, keyPair.secretKey.length);
        } finally {
          generated.secretKey.fill(0);
        }
      }
    } finally {
      keyPair.secretKey.fill(0);
      secretKey.fill(0);
      seed.fill(0);
    }
    signature[0] ^= 1;
    assert.throws(
      () => ReallyMeCrypto.verify(algorithm, signature, message, publicKey),
      (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-signature",
    );
  }
});

test("slh-dsa vector derives, signs, and verifies through WASM", () => {
  const skSeed = base64UrlBytes(vectorString(slhDsaVector, "keygen_sk_seed"));
  const skPrf = base64UrlBytes(vectorString(slhDsaVector, "keygen_sk_prf"));
  const pkSeed = base64UrlBytes(vectorString(slhDsaVector, "keygen_pk_seed"));
  const secretKey = base64UrlBytes(vectorString(slhDsaVector, "secret_key"));
  const publicKey = base64UrlBytes(vectorString(slhDsaVector, "public_key"));
  const message = base64UrlBytes(vectorString(slhDsaVector, "message"));
  const signature = base64UrlBytes(vectorString(slhDsaVector, "signature"));

  assert.equal(skSeed.length, SLH_DSA_SHA2_128S_KEYGEN_SEED_LENGTH);
  assert.equal(skPrf.length, SLH_DSA_SHA2_128S_KEYGEN_SEED_LENGTH);
  assert.equal(pkSeed.length, SLH_DSA_SHA2_128S_KEYGEN_SEED_LENGTH);
  assert.equal(vectorNumber(slhDsaVector, "public_key_length"), publicKey.length);
  assert.equal(vectorNumber(slhDsaVector, "secret_key_length"), secretKey.length);
  assert.equal(vectorNumber(slhDsaVector, "signature_length"), signature.length);

  const derived = ReallyMeSlhDsa.deriveKeyPair("SLH-DSA-SHA2-128s", skSeed, skPrf, pkSeed);
  assert.deepEqual(derived.publicKey, publicKey);
  assert.deepEqual(derived.secretKey, secretKey);
  assert.equal(publicKey.length, SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH);
  assert.equal(secretKey.length, SLH_DSA_SHA2_128S_SECRET_KEY_LENGTH);
  assert.equal(signature.length, SLH_DSA_SHA2_128S_SIGNATURE_LENGTH);

  assert.deepEqual(
    ReallyMeCrypto.sign("SLH-DSA-SHA2-128s", message, secretKey),
    signature,
  );
  ReallyMeCrypto.verify("SLH-DSA-SHA2-128s", signature, message, publicKey);

  const generated = ReallyMeCrypto.generateKeyPair("SLH-DSA-SHA2-128s");
  assert.equal(generated.publicKey.length, SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH);
  assert.equal(generated.secretKey.length, SLH_DSA_SHA2_128S_SECRET_KEY_LENGTH);
  const generatedSignature = ReallyMeCrypto.sign(
    "SLH-DSA-SHA2-128s",
    message,
    generated.secretKey,
  );
  assert.equal(generatedSignature.length, SLH_DSA_SHA2_128S_SIGNATURE_LENGTH);
  ReallyMeCrypto.verify(
    "SLH-DSA-SHA2-128s",
    generatedSignature,
    message,
    generated.publicKey,
  );
});

test("slh-dsa rejects tampered and malformed inputs through typed errors", () => {
  const publicKey = base64UrlBytes(vectorString(slhDsaVector, "public_key"));
  const secretKey = base64UrlBytes(vectorString(slhDsaVector, "secret_key"));
  const message = base64UrlBytes(vectorString(slhDsaVector, "message"));
  const signature = base64UrlBytes(vectorString(slhDsaVector, "signature"));
  const tamperedSignature = Uint8Array.from(signature);
  tamperedSignature[0] ^= 0x01;

  assertReallyMeError(
    () =>
      ReallyMeSlhDsa.verify(
        "SLH-DSA-SHA2-128s",
        tamperedSignature,
        message,
        publicKey,
      ),
    "invalid-signature",
  );
  assert.throws(
    () => ReallyMeCrypto.sign("SLH-DSA-SHA2-128s", message, new Uint8Array(63)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeCrypto.verify(
        "SLH-DSA-SHA2-128s",
        signature,
        message,
        new Uint8Array(31),
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeCrypto.verify(
        "SLH-DSA-SHA2-128s",
        signature.subarray(0, signature.length - 1),
        message,
        publicKey,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeSlhDsa.deriveKeyPair(
        "SLH-DSA-SHA2-128s",
        new Uint8Array(15),
        new Uint8Array(16),
        new Uint8Array(16),
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.deepEqual(
    ReallyMeSlhDsa.sign("SLH-DSA-SHA2-128s", message, secretKey),
    signature,
  );
  // SLH-DSA derivation needs three FIPS seed components, so the facade's
  // single-secret deriveKeyPair deliberately reports it as unsupported.
  assertUnsupportedAlgorithm(() =>
    ReallyMeCrypto.deriveKeyPair("SLH-DSA-SHA2-128s", secretKey),
  );
});

test("generic facade returns typed unsupported algorithm", () => {
  assertUnsupportedAlgorithm(() => ReallyMeCrypto.generateKeyPair("RSA-PKCS1v15-SHA1"));
});

test("generic facade supported algorithm sets are explicit", () => {
  assert.deepEqual(
    [...REALLYME_HASH_ALGORITHMS],
    [
      "SHA2-256",
      "SHA2-384",
      "SHA2-512",
      "SHA3-224",
      "SHA3-256",
      "SHA3-384",
      "SHA3-512",
    ],
  );
  assert.deepEqual(
    [...REALLYME_MAC_ALGORITHMS],
    ["HMAC-SHA-256", "HMAC-SHA-384", "HMAC-SHA-512"],
  );
  assert.deepEqual(
    [...REALLYME_KEY_AGREEMENT_ALGORITHMS],
    ["X25519", "P-256-ECDH", "P-384-ECDH", "P-521-ECDH"],
  );
});

test("generic facade unsupported signatures are exhaustive", () => {
  const empty = new Uint8Array();
  const generateSupported = new Set([
    "Ed25519",
    "ECDSA-P256-SHA256",
    "ECDSA-P384-SHA384",
    "ECDSA-P521-SHA512",
    "ECDSA-secp256k1-SHA256",
    "BIP340-Schnorr-secp256k1-SHA256",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
  ]);
  const signSupported = new Set([
    "Ed25519",
    "ECDSA-P256-SHA256",
    "ECDSA-P384-SHA384",
    "ECDSA-P521-SHA512",
    "ECDSA-secp256k1-SHA256",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
  ]);
  const verifySupported = new Set([
    "Ed25519",
    "ECDSA-P256-SHA256",
    "ECDSA-P384-SHA384",
    "ECDSA-P521-SHA512",
    "ECDSA-secp256k1-SHA256",
    "BIP340-Schnorr-secp256k1-SHA256",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
  ]);

  for (const algorithm of REALLYME_SIGNATURE_ALGORITHMS) {
    if (!generateSupported.has(algorithm)) {
      assertUnsupportedAlgorithm(() => ReallyMeCrypto.generateKeyPair(algorithm));
    }
    if (!signSupported.has(algorithm)) {
      assertUnsupportedAlgorithm(() => ReallyMeCrypto.sign(algorithm, empty, empty));
    }
    if (!verifySupported.has(algorithm)) {
      assertUnsupportedAlgorithm(() => ReallyMeCrypto.verify(algorithm, empty, empty, empty));
    }
  }
});

test("generic facade unsupported reserved families are exhaustive", () => {
  const empty = new Uint8Array();
  const supportedKem = new Set([
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "X-Wing-768",
  ]);
  assert.deepEqual(
    [...REALLYME_AEAD_ALGORITHMS],
    [
      "AES-128-GCM",
      "AES-192-GCM",
      "AES-256-GCM",
      "AES-256-GCM-SIV",
      "ChaCha20-Poly1305",
      "XChaCha20-Poly1305",
    ],
  );

  for (const algorithm of REALLYME_KEM_ALGORITHMS) {
    if (!supportedKem.has(algorithm)) {
      assertUnsupportedAlgorithm(() => ReallyMeCrypto.generateKemKeyPair(algorithm));
      assertUnsupportedAlgorithm(() => ReallyMeCrypto.deriveKemKeyPair(algorithm, empty));
      assertUnsupportedAlgorithm(() => ReallyMeCrypto.encapsulate(algorithm, empty));
      assertUnsupportedAlgorithm(() => ReallyMeCrypto.decapsulate(algorithm, empty, empty));
    }
  }

  assert.deepEqual(
    [...REALLYME_KEY_WRAP_ALGORITHMS],
    ["AES-128-KW", "AES-192-KW", "AES-256-KW"],
  );

  assert.deepEqual(
    [...REALLYME_HPKE_SUITES],
    [
      "DHKEM-P256-HKDF-SHA256-HKDF-SHA256-AES-256-GCM",
      "DHKEM-X25519-HKDF-SHA256-HKDF-SHA256-CHACHA20-POLY1305",
    ],
  );
});

test("generic facade unsupported KDF routes are exhaustive", () => {
  const empty = new Uint8Array();
  const deriveKeySupported = new Set(["PBKDF2-HMAC-SHA-256", "PBKDF2-HMAC-SHA-512"]);
  const deriveHkdfSupported = new Set(["HKDF-SHA256", "HKDF-SHA384", "HKDF-SHA512"]);
  const deriveJwaConcatKdfSupported = new Set(["JWA-CONCAT-KDF-SHA256"]);
  const deriveKmacSupported = new Set(["KMAC256"]);

  for (const algorithm of REALLYME_KDF_ALGORITHMS) {
    if (!deriveKeySupported.has(algorithm)) {
      assertUnsupportedAlgorithm(() =>
        ReallyMeCrypto.deriveKey(algorithm, empty, empty, 1, 1),
      );
    }

    if (!deriveHkdfSupported.has(algorithm)) {
      assertUnsupportedAlgorithm(() =>
        ReallyMeCrypto.deriveHkdf(algorithm, empty, empty, empty, 1),
      );
    }

    if (!deriveJwaConcatKdfSupported.has(algorithm)) {
      assertUnsupportedAlgorithm(() =>
        ReallyMeCrypto.deriveJwaConcatKdfSha256(algorithm, empty, empty, empty, empty, 1),
      );
    }

    if (!deriveKmacSupported.has(algorithm)) {
      assertUnsupportedAlgorithm(() =>
        ReallyMeCrypto.deriveKmac256(algorithm, empty, empty, empty, 1),
      );
    }
  }
});

test("ed25519 derive public key known answer", () => {
  assert.deepEqual(
    ReallyMeEd25519.derivePublicKey(ed25519SecretKey),
    ed25519PublicKey,
  );

  const keyPair = ReallyMeCrypto.deriveKeyPair("Ed25519", ed25519SecretKey);
  assert.deepEqual(keyPair.publicKey, ed25519PublicKey);
  assert.deepEqual(keyPair.secretKey, ed25519SecretKey);
});

test("ed25519 sign is deterministic, cross-lane KAT, and verifies", () => {
  const first = ReallyMeEd25519.sign(ed25519Message, ed25519SecretKey);
  const second = ReallyMeEd25519.sign(ed25519Message, ed25519SecretKey);

  assert.deepEqual(first, second, "Ed25519 signatures must be deterministic");
  assert.equal(first.length, ED25519_SIGNATURE_LENGTH);
  assert.deepEqual(first, ed25519Signature);
  ReallyMeEd25519.verify(first, ed25519Message, ed25519PublicKey);
});

test("generic facade ed25519 known answer", () => {
  const signature = ReallyMeCrypto.sign(
    "Ed25519",
    ed25519Message,
    ed25519SecretKey,
  );

  assert.deepEqual(signature, ed25519Signature);
  ReallyMeCrypto.verify(
    "Ed25519",
    signature,
    ed25519Message,
    ed25519PublicKey,
  );
});

test("ed25519 rejects tampered signature and message", () => {
  const extended = new Uint8Array([...ed25519Message, 0x00]);
  assertReallyMeError(
    () => ReallyMeEd25519.verify(ed25519Signature, extended, ed25519PublicKey),
    "invalid-signature",
  );

  const flipped = Uint8Array.from(ed25519Signature);
  flipped[10] ^= 0xff;
  assertReallyMeError(
    () => ReallyMeEd25519.verify(flipped, ed25519Message, ed25519PublicKey),
    "invalid-signature",
  );
});

test("ed25519 rejects small-order and mixed-order signature points", () => {
  const message = bytes("7265616c6c796d652d6368616c6c656e6765");
  const cases = [
    ["ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c", "01000000000000000000000000000000000000000000000000000000000000003a50d26c7814a5fcb34c4ea20adafbadb92b9c07f44469adfefb9e2ac15fa806"],
    ["1f4f580e73ac208f06760190e9edc6f5916775dabd9c1cdca393175c2d6d1083", "ef4f62f8479733ad879cfaced3c89a9c39dd4fc795ef2efa1c3eafe4d729a0819283168b8f73c6b5a427b62c816c659fff3b0404fbbe2bebe86344da2b95fd03"],
    ["ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c", "37156422280c0dcab41e93fdf9b1a740fc984b3cd62c56a44bf59943120d20fbfc3b9d88fb1a799780803c1758fd35e5581539a1e51ef466206bf5e1926a2c09"],
  ];
  for (const [publicKey, signature] of cases) {
    assertReallyMeError(
      () => ReallyMeEd25519.verify(bytes(signature), message, bytes(publicKey)),
      "invalid-signature",
    );
  }

  // CCTV vector 4 is accepted by the ordinary cofactored equation. Its
  // low-order R must still be rejected by the package's strict verifier.
  const cofactoredPublicKey = bytes("10eb7c3acfb2bed3e0d6ab89bf5a3d6afddd1176ce4812e38d9fd485058fdb1f");
  const cofactoredSignature = bytes("00000000000000000000000000000000000000000000000000000000000000005e176f12cfb0d4e6eb6929b19ae4c998ef05c1c2cf628a9b1fa1c21312627108");
  const cofactoredMessage = new TextEncoder().encode("ed25519vectors 7");
  assert.equal(
    nobleEd25519.verify(cofactoredSignature, cofactoredMessage, cofactoredPublicKey, { zip215: false }),
    true,
  );
  assertReallyMeError(
    () => ReallyMeEd25519.verify(cofactoredSignature, cofactoredMessage, cofactoredPublicKey),
    "invalid-signature",
  );
});

test("ed25519 matches the strict CCTV acceptance set", () => {
  const vectors = JSON.parse(
    readFileSync(new URL("../../../vectors/external/cctv/ed25519/ed25519vectors.json", import.meta.url), "utf8"),
  );
  assert.ok(Array.isArray(vectors));
  assert.equal(vectors.length, 914);
  for (const vector of vectors) {
    assert.ok(vector !== null && typeof vector === "object");
    assert.ok(typeof vector.key === "string" && /^[0-9a-f]{64}$/u.test(vector.key));
    assert.ok(typeof vector.sig === "string" && /^[0-9a-f]{128}$/u.test(vector.sig));
    assert.equal(typeof vector.msg, "string");
    const flags = vector.flags ?? [];
    assert.ok(Array.isArray(flags) && flags.every((flag) => typeof flag === "string"));
    let accepted = false;
    try {
      ReallyMeEd25519.verify(bytes(vector.sig), new TextEncoder().encode(vector.msg), bytes(vector.key));
      accepted = true;
    } catch (error) {
      assert.ok(error instanceof ReallyMeCryptoError);
      assert.ok(error.code === "invalid-input" || error.code === "invalid-signature");
    }
    assert.equal(accepted, flags.length === 0, `CCTV vector ${vector.number}`);
  }
});

test("ed25519 reports valid-length CCTV 226 and 526 as signature failures", () => {
  const vectors = JSON.parse(
    readFileSync(new URL("../../../vectors/external/cctv/ed25519/ed25519vectors.json", import.meta.url), "utf8"),
  );
  for (const number of [226, 526]) {
    const vector = vectors.find((candidate) => candidate.number === number);
    assert.ok(vector);
    assertReallyMeError(
      () => ReallyMeEd25519.verify(bytes(vector.sig), new TextEncoder().encode(vector.msg), bytes(vector.key)),
      "invalid-signature",
    );
  }
});

test("ed25519 rejects malformed inputs", () => {
  assert.throws(
    () => ReallyMeEd25519.sign(ed25519Message, new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeEd25519.derivePublicKey(new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveKeyPair("Ed25519", new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeEd25519.verify(new Uint8Array(63), ed25519Message, ed25519PublicKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeEd25519.verify(ed25519Signature, ed25519Message, new Uint8Array(31)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("ed25519 generate keypair round trip", () => {
  const { publicKey, secretKey } = ReallyMeCrypto.generateKeyPair("Ed25519");
  assert.equal(secretKey.length, 32);
  assert.equal(publicKey.length, 32);

  const signature = ReallyMeCrypto.sign("Ed25519", ed25519Message, secretKey);
  ReallyMeCrypto.verify("Ed25519", signature, ed25519Message, publicKey);
});

test("x25519 derive public key known answer", () => {
  assert.deepEqual(
    ReallyMeX25519.derivePublicKey(x25519SecretKey),
    x25519PublicKey,
  );
  assert.deepEqual(
    ReallyMeX25519.derivePublicKey(x25519PeerSecretKey),
    x25519PeerPublicKey,
  );

  const keyPair = ReallyMeCrypto.deriveKeyAgreementKeyPair(
    "X25519",
    x25519SecretKey,
  );
  assert.deepEqual(keyPair.publicKey, x25519PublicKey);
  assert.deepEqual(keyPair.secretKey, x25519SecretKey);
});

test("x25519 derive shared secret known answer", () => {
  assert.deepEqual(
    ReallyMeX25519.deriveSharedSecret(x25519PeerPublicKey, x25519SecretKey),
    x25519SharedSecret,
  );
  assert.deepEqual(
    ReallyMeCrypto.deriveSharedSecret(
      "X25519",
      x25519PublicKey,
      x25519PeerSecretKey,
    ),
    x25519SharedSecret,
  );
});

test("x25519 rejects malformed inputs", () => {
  assert.throws(
    () => ReallyMeX25519.derivePublicKey(new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveKeyAgreementKeyPair("X25519", new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeX25519.deriveSharedSecret(new Uint8Array(31), x25519SecretKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeX25519.deriveSharedSecret(new Uint8Array(32), x25519SecretKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("x25519 generate keypair round trip", () => {
  const alice = ReallyMeX25519.generateKeyPair();
  const bob = ReallyMeX25519.generateKeyPair();
  const aliceSecret = ReallyMeCrypto.deriveSharedSecret(
    "X25519",
    bob.publicKey,
    alice.secretKey,
  );
  const bobSecret = ReallyMeCrypto.deriveSharedSecret(
    "X25519",
    alice.publicKey,
    bob.secretKey,
  );

  assert.equal(aliceSecret.length, X25519_SHARED_SECRET_LENGTH);
  assert.deepEqual(aliceSecret, bobSecret);
});

test("p256 ecdh known answer", () => {
  assert.deepEqual(
    ReallyMeP256Ecdh.derivePublicKey(p256EcdhSecretKey),
    p256EcdhPublicKey,
  );
  assert.deepEqual(
    ReallyMeP256Ecdh.deriveSharedSecret(
      p256EcdhPeerPublicKey,
      p256EcdhSecretKey,
    ),
    p256EcdhSharedSecret,
  );
  assert.deepEqual(
    ReallyMeCrypto.deriveSharedSecret(
      "P-256-ECDH",
      p256EcdhPublicKey,
      p256EcdhPeerSecretKey,
    ),
    p256EcdhSharedSecret,
  );

  const keyPair = ReallyMeCrypto.deriveKeyAgreementKeyPair(
    "P-256-ECDH",
    p256EcdhSecretKey,
  );
  assert.deepEqual(keyPair.publicKey, p256EcdhPublicKey);
  assert.deepEqual(keyPair.secretKey, p256EcdhSecretKey);
});

test("p256 ecdh rejects malformed inputs", () => {
  assert.throws(
    () => ReallyMeP256Ecdh.derivePublicKey(new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveKeyAgreementKeyPair("P-256-ECDH", new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeP256Ecdh.deriveSharedSecret(new Uint8Array(33), p256EcdhSecretKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("p256 ecdh generate keypair round trip", () => {
  const alice = ReallyMeP256Ecdh.generateKeyPair();
  const bob = ReallyMeP256Ecdh.generateKeyPair();
  const aliceSecret = ReallyMeCrypto.deriveSharedSecret(
    "P-256-ECDH",
    bob.publicKey,
    alice.secretKey,
  );
  const bobSecret = ReallyMeCrypto.deriveSharedSecret(
    "P-256-ECDH",
    alice.publicKey,
    bob.secretKey,
  );

  assert.equal(aliceSecret.length, P256_ECDH_SHARED_SECRET_LENGTH);
  assert.deepEqual(aliceSecret, bobSecret);
});

test("p384 ecdh known answer", () => {
  assert.deepEqual(
    ReallyMeP384Ecdh.derivePublicKey(p384EcdhSecretKey),
    p384EcdhPublicKey,
  );
  assert.deepEqual(
    ReallyMeP384Ecdh.deriveSharedSecret(
      p384EcdhPeerPublicKey,
      p384EcdhSecretKey,
    ),
    p384EcdhSharedSecret,
  );
  assert.deepEqual(
    ReallyMeCrypto.deriveSharedSecret(
      "P-384-ECDH",
      p384EcdhPublicKey,
      p384EcdhPeerSecretKey,
    ),
    p384EcdhSharedSecret,
  );

  const keyPair = ReallyMeCrypto.deriveKeyAgreementKeyPair(
    "P-384-ECDH",
    p384EcdhSecretKey,
  );
  assert.deepEqual(keyPair.publicKey, p384EcdhPublicKey);
  assert.deepEqual(keyPair.secretKey, p384EcdhSecretKey);
});

test("p384 ecdh rejects malformed inputs", () => {
  assert.throws(
    () => ReallyMeP384Ecdh.derivePublicKey(new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveKeyAgreementKeyPair("P-384-ECDH", new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeP384Ecdh.deriveSharedSecret(new Uint8Array(49), p384EcdhSecretKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("p384 ecdh generate keypair round trip", () => {
  const alice = ReallyMeP384Ecdh.generateKeyPair();
  const bob = ReallyMeP384Ecdh.generateKeyPair();
  const aliceSecret = ReallyMeCrypto.deriveSharedSecret(
    "P-384-ECDH",
    bob.publicKey,
    alice.secretKey,
  );
  const bobSecret = ReallyMeCrypto.deriveSharedSecret(
    "P-384-ECDH",
    alice.publicKey,
    bob.secretKey,
  );

  assert.equal(aliceSecret.length, P384_ECDH_SHARED_SECRET_LENGTH);
  assert.deepEqual(aliceSecret, bobSecret);
});

test("p521 ecdh known answer", () => {
  assert.deepEqual(
    ReallyMeP521Ecdh.derivePublicKey(p521EcdhSecretKey),
    p521EcdhPublicKey,
  );
  assert.deepEqual(
    ReallyMeP521Ecdh.deriveSharedSecret(
      p521EcdhPeerPublicKey,
      p521EcdhSecretKey,
    ),
    p521EcdhSharedSecret,
  );
  assert.deepEqual(
    ReallyMeCrypto.deriveSharedSecret(
      "P-521-ECDH",
      p521EcdhPublicKey,
      p521EcdhPeerSecretKey,
    ),
    p521EcdhSharedSecret,
  );

  const keyPair = ReallyMeCrypto.deriveKeyAgreementKeyPair(
    "P-521-ECDH",
    p521EcdhSecretKey,
  );
  assert.deepEqual(keyPair.publicKey, p521EcdhPublicKey);
  assert.deepEqual(keyPair.secretKey, p521EcdhSecretKey);
});

test("p521 ecdh rejects malformed inputs", () => {
  assert.throws(
    () => ReallyMeP521Ecdh.derivePublicKey(new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveKeyAgreementKeyPair("P-521-ECDH", new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeP521Ecdh.deriveSharedSecret(new Uint8Array(67), p521EcdhSecretKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("p521 ecdh generate keypair round trip", () => {
  const alice = ReallyMeP521Ecdh.generateKeyPair();
  const bob = ReallyMeP521Ecdh.generateKeyPair();
  const aliceSecret = ReallyMeCrypto.deriveSharedSecret(
    "P-521-ECDH",
    bob.publicKey,
    alice.secretKey,
  );
  const bobSecret = ReallyMeCrypto.deriveSharedSecret(
    "P-521-ECDH",
    alice.publicKey,
    bob.secretKey,
  );

  assert.equal(aliceSecret.length, P521_ECDH_SHARED_SECRET_LENGTH);
  assert.deepEqual(aliceSecret, bobSecret);
});

test("p256 ecdsa known answer and facade parity", () => {
  assert.deepEqual(
    ReallyMeP256Ecdsa.derivePublicKey(p256EcdhSecretKey),
    p256EcdhPublicKey,
  );
  assert.deepEqual(
    ReallyMeCrypto.deriveKeyPair("ECDSA-P256-SHA256", p256EcdhSecretKey).publicKey,
    p256EcdhPublicKey,
  );

  const signature = ReallyMeP256Ecdsa.sign(p256EcdsaMessage, p256EcdhSecretKey);
  assert.deepEqual(signature, p256EcdsaSignature);
  ReallyMeP256Ecdsa.verify(signature, p256EcdsaMessage, p256EcdhPublicKey);

  assert.deepEqual(
    ReallyMeCrypto.sign("ECDSA-P256-SHA256", p256EcdsaMessage, p256EcdhSecretKey),
    p256EcdsaSignature,
  );
  ReallyMeCrypto.verify(
    "ECDSA-P256-SHA256",
    p256EcdsaSignature,
    p256EcdsaMessage,
    p256EcdhPublicKey,
  );
});

test("p256 ecdsa rejects tampering and malformed inputs", () => {
  const tamperedMessage = new Uint8Array([...p256EcdsaMessage, 0x00]);
  assertReallyMeError(
    () =>
      ReallyMeP256Ecdsa.verify(
        p256EcdsaSignature,
        tamperedMessage,
        p256EcdhPublicKey,
      ),
    "invalid-signature",
  );

  const tamperedSignature = Uint8Array.from(p256EcdsaSignature);
  tamperedSignature[tamperedSignature.length - 1] ^= 0x01;
  assertReallyMeError(
    () =>
      ReallyMeP256Ecdsa.verify(
        tamperedSignature,
        p256EcdsaMessage,
        p256EcdhPublicKey,
      ),
    "invalid-signature",
  );

  assert.throws(
    () => ReallyMeP256Ecdsa.sign(p256EcdsaMessage, new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeP256Ecdsa.verify(new Uint8Array(7), p256EcdsaMessage, p256EcdhPublicKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  const invalidKey = Uint8Array.from(p256EcdhPublicKey);
  invalidKey[0] = 0x07;
  assert.throws(
    () =>
      ReallyMeP256Ecdsa.verify(
        p256EcdsaSignature,
        p256EcdsaMessage,
        invalidKey,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("p256 ecdsa normalizes canonical DER signatures to low-S", () => {
  const highS = bytes(
    "304502206e3038666f0655a681c1636c9191509227335c61527ff220426809a695e07ed7" +
      "022100a37377a349087a2446d5839c0db705caf20b9e42edc4b819892e4bbe866754c6",
  );
  const lowS = bytes(
    "304402206e3038666f0655a681c1636c9191509227335c61527ff220426809a695e07ed7" +
      "02205c8c885bb6f785dcb92a7c63f248fa34cadb5c6ab952e66b6a8b7f0475fbd08b",
  );

  const normalized = ReallyMeP256Ecdsa.normalizeDerSignatureLowS(highS);
  assert.deepEqual(normalized, lowS);
  assert.deepEqual(ReallyMeP256Ecdsa.normalizeDerSignatureLowS(normalized), lowS);

  const highJose = bytes(
    "6e3038666f0655a681c1636c9191509227335c61527ff220426809a695e07ed7" +
      "a37377a349087a2446d5839c0db705caf20b9e42edc4b819892e4bbe866754c6",
  );
  const lowJose = bytes(
    "6e3038666f0655a681c1636c9191509227335c61527ff220426809a695e07ed7" +
      "5c8c885bb6f785dcb92a7c63f248fa34cadb5c6ab952e66b6a8b7f0475fbd08b",
  );
  assert.deepEqual(ReallyMeP256Ecdsa.normalizeJoseSignatureLowS(highJose), lowJose);

  for (const malformed of [
    bytes("3006020100020101"),
    bytes("300702020001020101"),
    bytes(
      "3026020101022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    ),
    new Uint8Array(P256_ECDSA_DER_SIGNATURE_MAX_LENGTH + 1),
  ]) {
    assertReallyMeError(
      () => ReallyMeP256Ecdsa.normalizeDerSignatureLowS(malformed),
      "invalid-input",
    );
  }
  assertReallyMeError(
    () => ReallyMeP256Ecdsa.normalizeJoseSignatureLowS(new Uint8Array(63)),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeP256Ecdsa.normalizeJoseSignatureLowS(new Uint8Array(64)),
    "invalid-input",
  );
  assertReallyMeError(
    () =>
      ReallyMeP256Ecdsa.normalizeJoseSignatureLowS(
        bytes(
          "0000000000000000000000000000000000000000000000000000000000000001" +
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        ),
      ),
    "invalid-input",
  );
});

test("p256 ecdsa generate keypair round trip", () => {
  const { publicKey, secretKey } = ReallyMeP256Ecdsa.generateKeyPair();
  const message = new TextEncoder().encode("fresh p256 keypair");
  const signature = ReallyMeP256Ecdsa.sign(message, secretKey);

  assert.equal(publicKey.length, 33);
  assert.equal(secretKey.length, 32);
  assert.ok(signature.length <= P256_ECDSA_DER_SIGNATURE_MAX_LENGTH);
  ReallyMeP256Ecdsa.verify(signature, message, publicKey);
});

const assertNistEcdsaProvider = (testCase) => {
  const secretKey = base64UrlBytes(vectorString(testCase.vector, "secret_key"));
  const publicKey = base64UrlBytes(
    vectorString(testCase.vector, "public_key_compressed"),
  );
  const message = base64UrlBytes(vectorString(testCase.vector, "message"));
  const signature = base64UrlBytes(vectorString(testCase.vector, "signature_der"));

  assert.deepEqual(testCase.provider.derivePublicKey(secretKey), publicKey);
  assert.deepEqual(testCase.provider.deriveKeyPair(secretKey).publicKey, publicKey);
  assert.deepEqual(
    ReallyMeCrypto.deriveKeyPair(testCase.algorithm, secretKey).publicKey,
    publicKey,
  );
  assert.deepEqual(testCase.provider.sign(message, secretKey), signature);
  testCase.provider.verify(signature, message, publicKey);
  assert.deepEqual(
    ReallyMeCrypto.sign(testCase.algorithm, message, secretKey),
    signature,
  );
  ReallyMeCrypto.verify(testCase.algorithm, signature, message, publicKey);

  const tamperedSignature = Uint8Array.from(signature);
  tamperedSignature[tamperedSignature.length - 1] ^= 0x01;
  assertReallyMeError(
    () => testCase.provider.verify(tamperedSignature, message, publicKey),
    "invalid-signature",
  );

  assert.throws(
    () => testCase.provider.sign(message, new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => testCase.provider.verify(new Uint8Array(7), message, publicKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  const invalidKey = Uint8Array.from(publicKey);
  invalidKey[0] = 0x07;
  assert.throws(
    () => testCase.provider.verify(signature, message, invalidKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  const generated = testCase.provider.generateKeyPair();
  const generatedSignature = testCase.provider.sign(message, generated.secretKey);
  assert.equal(generated.publicKey.length, testCase.publicKeyLength);
  assert.equal(generated.secretKey.length, testCase.secretKeyLength);
  assert.ok(generatedSignature.length <= testCase.maxDerLength);
  testCase.provider.verify(generatedSignature, message, generated.publicKey);
};

test("p384 ecdsa known answer and facade parity", () => {
  assertNistEcdsaProvider({
    algorithm: "ECDSA-P384-SHA384",
    maxDerLength: P384_ECDSA_DER_SIGNATURE_MAX_LENGTH,
    provider: ReallyMeP384Ecdsa,
    publicKeyLength: 49,
    secretKeyLength: 48,
    vector: p384Vector,
  });
});

const nistEcdsaVerificationCases = [
  {
    vector: p256Vector,
    provider: ReallyMeP256Ecdsa,
    algorithm: "ECDSA-P256-SHA256",
    message: "ecdsa_message",
    signature: "ecdsa_signature_der",
  },
  {
    vector: p384Vector,
    provider: ReallyMeP384Ecdsa,
    algorithm: "ECDSA-P384-SHA384",
    message: "message",
    signature: "signature_der",
  },
  {
    vector: p521Vector,
    provider: ReallyMeP521Ecdsa,
    algorithm: "ECDSA-P521-SHA512",
    message: "message",
    signature: "signature_der",
  },
];

test("nist ecdsa verifies compressed and uncompressed SEC1 keys", () => {
  for (const item of nistEcdsaVerificationCases) {
    const signature = base64UrlBytes(vectorString(item.vector, item.signature));
    const message = base64UrlBytes(vectorString(item.vector, item.message));
    for (const field of ["public_key_compressed", "public_key_uncompressed"]) {
      const publicKey = base64UrlBytes(vectorString(item.vector, field));
      const original = new Uint8Array(publicKey);
      item.provider.verify(signature, message, publicKey);
      ReallyMeCrypto.verify(item.algorithm, signature, message, publicKey);
      assert.deepEqual(publicKey, original);
      const wrongMessage = new Uint8Array([...message, 1]);
      assertReallyMeError(
        () => item.provider.verify(signature, wrongMessage, publicKey),
        "invalid-signature",
      );
      assertReallyMeError(
        () => ReallyMeCrypto.verify(item.algorithm, signature, wrongMessage, publicKey),
        "invalid-signature",
      );
    }
  }
});

test("nist ecdsa rejects invalid SEC1 prefixes lengths and points", () => {
  for (const item of nistEcdsaVerificationCases) {
    const signature = base64UrlBytes(vectorString(item.vector, item.signature));
    const message = base64UrlBytes(vectorString(item.vector, item.message));
    const reject = (publicKey) => {
      assertReallyMeError(
        () => item.provider.verify(signature, message, publicKey),
        "invalid-input",
      );
      assertReallyMeError(
        () => ReallyMeCrypto.verify(item.algorithm, signature, message, publicKey),
        "invalid-input",
      );
    };
    for (const [field, prefixes] of [
      ["public_key_compressed", [0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0xff]],
      ["public_key_uncompressed", [0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0xff]],
    ]) {
      const publicKey = base64UrlBytes(vectorString(item.vector, field));
      for (const prefix of prefixes) {
        const alias = new Uint8Array(publicKey);
        alias[0] = prefix;
        reject(alias);
      }
      reject(publicKey.subarray(0, publicKey.length - 1));
      reject(new Uint8Array([...publicKey, 0]));
      const invalidPoint = new Uint8Array(publicKey.length).fill(0xff);
      invalidPoint[0] = publicKey[0];
      reject(invalidPoint);
      reject(new Uint8Array(publicKey.length));
    }
    for (const malformed of [
      new Uint8Array(0), null, undefined, "public key",
      new DataView(new ArrayBuffer(65)), new Uint16Array(33),
    ]) {
      reject(malformed);
    }
  }
});

test("nist ecdsa shared encoding vectors reject BER and hybrid keys", () => {
  for (const item of nistEcdsaVerificationCases) {
    const signature = base64UrlBytes(vectorString(item.vector, item.signature));
    const message = base64UrlBytes(vectorString(item.vector, item.message));
    const publicKey = base64UrlBytes(
      vectorString(item.vector, "public_key_compressed"),
    );
    item.provider.verify(signature, message, publicKey);
    for (const field of [
      "signature_der_nonminimal_sequence_length",
      "signature_der_indefinite_sequence_length",
      "signature_der_nonminimal_integer_length",
    ]) {
      const malformed = base64UrlBytes(vectorString(item.vector, field));
      assertReallyMeError(
        () => item.provider.verify(malformed, message, publicKey),
        "invalid-input",
      );
      assertReallyMeError(
        () => ReallyMeCrypto.verify(item.algorithm, malformed, message, publicKey),
        "invalid-input",
      );
    }
    for (const field of ["public_key_hybrid_even", "public_key_hybrid_odd"]) {
      const malformed = base64UrlBytes(vectorString(item.vector, field));
      assertReallyMeError(
        () => item.provider.verify(signature, message, malformed),
        "invalid-input",
      );
      assertReallyMeError(
        () => ReallyMeCrypto.verify(item.algorithm, signature, message, malformed),
        "invalid-input",
      );
    }
  }
});

test("p521 ecdsa known answer and facade parity", () => {
  assertNistEcdsaProvider({
    algorithm: "ECDSA-P521-SHA512",
    maxDerLength: P521_ECDSA_DER_SIGNATURE_MAX_LENGTH,
    provider: ReallyMeP521Ecdsa,
    publicKeyLength: 67,
    secretKeyLength: 66,
    vector: p521Vector,
  });
});

test("rsa verify known answers through WASM", () => {
  const publicKeyDer = base64UrlBytes(vectorString(rsaVector, "public_key_der"));
  const message = base64UrlBytes(vectorString(rsaVector, "message"));
  const cases = [
    ["RSA-PKCS1v15-SHA1", "pkcs1v15_sha1_signature"],
    ["RSA-PKCS1v15-SHA256", "pkcs1v15_sha256_signature"],
    ["RSA-PKCS1v15-SHA384", "pkcs1v15_sha384_signature"],
    ["RSA-PKCS1v15-SHA512", "pkcs1v15_sha512_signature"],
    ["RSA-PSS-SHA1-MGF1-SHA1", "pss_sha1_mgf1_sha1_signature"],
    ["RSA-PSS-SHA256-MGF1-SHA256", "pss_sha256_mgf1_sha256_signature"],
    ["RSA-PSS-SHA384-MGF1-SHA384", "pss_sha384_mgf1_sha384_signature"],
    ["RSA-PSS-SHA512-MGF1-SHA512", "pss_sha512_mgf1_sha512_signature"],
  ];

  for (const [algorithm, signatureField] of cases) {
    const signature = base64UrlBytes(vectorString(rsaVector, signatureField));
    ReallyMeRsa.verify(algorithm, signature, message, publicKeyDer, "PKCS1");
  }
});

test("rsa verify rejects tampering and malformed inputs through typed errors", () => {
  const publicKeyDer = base64UrlBytes(vectorString(rsaVector, "public_key_der"));
  const message = base64UrlBytes(vectorString(rsaVector, "message"));
  const signature = base64UrlBytes(
    vectorString(rsaVector, "pkcs1v15_sha256_signature"),
  );

  const tamperedSignature = Uint8Array.from(signature);
  tamperedSignature[tamperedSignature.length - 1] ^= 0x01;
  assertReallyMeError(
    () =>
      ReallyMeRsa.verify(
        "RSA-PKCS1v15-SHA256",
        tamperedSignature,
        message,
        publicKeyDer,
        "PKCS1",
      ),
    "invalid-signature",
  );

  const pssSignature = base64UrlBytes(
    vectorString(rsaVector, "pss_sha256_mgf1_sha256_signature"),
  );
  pssSignature[pssSignature.length - 1] ^= 0x01;
  assertReallyMeError(
    () => ReallyMeRsa.verify(
      "RSA-PSS-SHA256-MGF1-SHA256",
      pssSignature,
      message,
      publicKeyDer,
      "PKCS1",
    ),
    "invalid-signature",
  );

  assert.throws(
    () =>
      ReallyMeRsa.verify(
        "RSA-PKCS1v15-SHA256",
        new Uint8Array(),
        message,
        publicKeyDer,
        "PKCS1",
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeRsa.verify(
        "RSA-PKCS1v15-SHA256",
        signature,
        message,
        new Uint8Array(),
        "PKCS1",
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeRsa.verify(
        "ECDSA-P256-SHA256",
        signature,
        message,
        publicKeyDer,
        "PKCS1",
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "unsupported-algorithm",
  );
});

test("secp256k1 derive public key known answer", () => {
  assert.deepEqual(
    ReallyMeSecp256k1.derivePublicKey(vectorSecretKey),
    vectorPublicKey,
  );
  assert.deepEqual(
    ReallyMeCrypto.deriveKeyPair("ECDSA-secp256k1-SHA256", vectorSecretKey).publicKey,
    vectorPublicKey,
  );
});

test("secp256k1 sign is deterministic, cross-lane KAT, and verifies", () => {
  const message = new TextEncoder().encode("reallyme secp256k1 contract");

  const first = ReallyMeSecp256k1.sign(message, vectorSecretKey);
  const second = ReallyMeSecp256k1.sign(message, vectorSecretKey);
  assert.deepEqual(first, second, "RFC 6979 signatures must be deterministic");
  assert.equal(first.length, SECP256K1_SIGNATURE_LENGTH);

  // Cross-lane KAT: the same bytes libsecp256k1 (Swift lane) and
  // BouncyCastle (Kotlin lane) produce for this message and key.
  assert.equal(
    hex(first),
    "b94d52260da1d40bbc404432860437ac166781f2da4340086508a26db5e7d14d" +
      "371dfc9f3c1908fa0980a28182a75bc8d3b80cf53a58d0c8e179f966bb79b3ee",
  );

  ReallyMeSecp256k1.verify(first, message, vectorPublicKey);
});

test("generic facade secp256k1 known answer", () => {
  const message = new TextEncoder().encode("reallyme secp256k1 contract");
  const signature = ReallyMeCrypto.sign(
    "ECDSA-secp256k1-SHA256",
    message,
    vectorSecretKey,
  );

  assert.equal(
    hex(signature),
    "b94d52260da1d40bbc404432860437ac166781f2da4340086508a26db5e7d14d" +
      "371dfc9f3c1908fa0980a28182a75bc8d3b80cf53a58d0c8e179f966bb79b3ee",
  );
  ReallyMeCrypto.verify(
    "ECDSA-secp256k1-SHA256",
    signature,
    message,
    vectorPublicKey,
  );
});

test("secp256k1 rejects tampered signature and message", () => {
  const message = new TextEncoder().encode("tamper check");
  const signature = ReallyMeSecp256k1.sign(message, vectorSecretKey);

  const extended = new Uint8Array([...message, 0x00]);
  assertReallyMeError(
    () => ReallyMeSecp256k1.verify(signature, extended, vectorPublicKey),
    "invalid-signature",
  );

  const flipped = Uint8Array.from(signature);
  flipped[10] ^= 0xff;
  assertReallyMeError(
    () => ReallyMeSecp256k1.verify(flipped, message, vectorPublicKey),
    "invalid-signature",
  );
});

test("secp256k1 rejects high-S malleated twin", () => {
  const curveOrder = BigInt(
    "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
  );
  const message = new TextEncoder().encode("malleability check");
  const signature = ReallyMeSecp256k1.sign(message, vectorSecretKey);
  ReallyMeSecp256k1.verify(signature, message, vectorPublicKey);

  // (r, n - s) verifies under raw ECDSA but must be rejected (BIP 0062).
  const s = BigInt("0x" + hex(signature.slice(32)));
  const highS = (curveOrder - s).toString(16).padStart(64, "0");
  const malleated = new Uint8Array([...signature.slice(0, 32), ...bytes(highS)]);
  assertReallyMeError(
    () => ReallyMeSecp256k1.verify(malleated, message, vectorPublicKey),
    "invalid-signature",
  );
});

test("secp256k1 rejects malformed inputs", () => {
  const message = new TextEncoder().encode("shape check");

  assert.throws(
    () => ReallyMeSecp256k1.sign(message, new Uint8Array([1, 2])),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeSecp256k1.derivePublicKey(new Uint8Array(32)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () => ReallyMeCrypto.deriveKeyPair("ECDSA-secp256k1-SHA256", new Uint8Array(32)),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  assert.throws(
    () => ReallyMeSecp256k1.verify(new Uint8Array(63), message, vectorPublicKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );

  const invalidKey = Uint8Array.from(vectorPublicKey);
  invalidKey[0] = 0x07; // not a valid SEC1 compressed prefix
  assert.throws(
    () =>
      ReallyMeSecp256k1.verify(
        new Uint8Array(SECP256K1_SIGNATURE_LENGTH),
        message,
        invalidKey,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("secp256k1 generate keypair round trip", () => {
  const { publicKey, secretKey } = ReallyMeSecp256k1.generateKeyPair();
  assert.equal(secretKey.length, 32);
  assert.equal(publicKey.length, 33);

  const message = new TextEncoder().encode("fresh keypair");
  const signature = ReallyMeSecp256k1.sign(message, secretKey);
  ReallyMeSecp256k1.verify(signature, message, publicKey);
});

test("bip340 schnorr known answer and facade sign/verify", () => {
  assert.deepEqual(
    ReallyMeBip340Schnorr.derivePublicKey(bip340SchnorrSecretKey),
    bip340SchnorrPublicKey,
  );
  assert.deepEqual(
    ReallyMeCrypto.deriveKeyPair(
      "BIP340-Schnorr-secp256k1-SHA256",
      bip340SchnorrSecretKey,
    ).publicKey,
    bip340SchnorrPublicKey,
  );
  assert.deepEqual(
    ReallyMeBip340Schnorr.sign(
      bip340SchnorrMessage,
      bip340SchnorrSecretKey,
      bip340SchnorrAuxRand,
    ),
    bip340SchnorrSignature,
  );
  assert.deepEqual(
    ReallyMeCrypto.signBip340Schnorr(
      bip340SchnorrMessage,
      bip340SchnorrSecretKey,
      bip340SchnorrAuxRand,
    ),
    bip340SchnorrSignature,
  );
  ReallyMeBip340Schnorr.verify(
    bip340SchnorrSignature,
    bip340SchnorrMessage,
    bip340SchnorrPublicKey,
  );
  ReallyMeCrypto.verify(
    "BIP340-Schnorr-secp256k1-SHA256",
    bip340SchnorrSignature,
    bip340SchnorrMessage,
    bip340SchnorrPublicKey,
  );

  const generated = ReallyMeCrypto.generateKeyPair(
    "BIP340-Schnorr-secp256k1-SHA256",
  );
  assert.equal(generated.publicKey.length, 32);
  assert.equal(generated.secretKey.length, 32);
});

test("bip340 schnorr rejects malformed inputs and generic sign", () => {
  assertUnsupportedAlgorithm(() =>
    ReallyMeCrypto.sign(
      "BIP340-Schnorr-secp256k1-SHA256",
      bip340SchnorrMessage,
      bip340SchnorrSecretKey,
    ),
  );

  const tamperedSignature = Uint8Array.from(bip340SchnorrSignature);
  tamperedSignature[tamperedSignature.length - 1] ^= 0x01;
  assertReallyMeError(
    () =>
      ReallyMeBip340Schnorr.verify(
        tamperedSignature,
        bip340SchnorrMessage,
        bip340SchnorrPublicKey,
      ),
    "invalid-signature",
  );

  assert.throws(
    () =>
      ReallyMeBip340Schnorr.sign(
        new Uint8Array(31),
        bip340SchnorrSecretKey,
        bip340SchnorrAuxRand,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeBip340Schnorr.sign(
        bip340SchnorrMessage,
        bip340SchnorrSecretKey,
        new Uint8Array(31),
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
  assert.throws(
    () =>
      ReallyMeBip340Schnorr.verify(
        new Uint8Array(BIP340_SCHNORR_SIGNATURE_LENGTH - 1),
        bip340SchnorrMessage,
        bip340SchnorrPublicKey,
      ),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-input",
  );
});

test("facade fails closed for out-of-enum identifiers from JS callers", () => {
  // TypeScript unions can't stop a plain-JS caller passing an unknown string.
  // Every value-returning facade dispatcher must throw, never return undefined.
  const input = new TextEncoder().encode("x");
  const bad = "NOPE-not-an-algorithm";
  const cases = [
    () => ReallyMeCrypto.hash(bad, input),
    () => ReallyMeCrypto.authenticate(bad, input, input),
    () => ReallyMeCrypto.verifyMac(bad, input, input, input),
    () => ReallyMeCrypto.deriveKey(bad, input, input, 4096, 32),
    () => ReallyMeCrypto.deriveHkdf(bad, input, input, input, 32),
    () => ReallyMeCrypto.deriveJwaConcatKdfSha256(bad, input, input, input, input, 32),
    () => ReallyMeCrypto.deriveKeyPair(bad, input),
    () => ReallyMeCrypto.deriveSharedSecret(bad, input, input),
    () => ReallyMeCrypto.deriveKeyAgreementKeyPair(bad, input),
    () => ReallyMeCrypto.generateKemKeyPair(bad),
    () => ReallyMeCrypto.deriveKemKeyPair(bad, input),
    () => ReallyMeCrypto.encapsulate(bad, input),
    () => ReallyMeCrypto.decapsulate(bad, input, input),
    () => ReallyMeCrypto.seal(bad, input, input, input, input),
    () => ReallyMeCrypto.open(bad, input, input, input, input),
    () => ReallyMeCrypto.wrapKey(bad, input, input),
    () => ReallyMeCrypto.unwrapKey(bad, input, input),
    () => ReallyMeCrypto.sign(bad, input, input),
    () => ReallyMeCrypto.verify(bad, input, input, input),
    () => ReallyMeCrypto.generateKeyPair(bad),
    () => ReallyMeCrypto.sealHpke(bad, input, input, input, input),
    () => ReallyMeCrypto.openHpke(bad, input, input, input, input, input),
  ];
  for (const fn of cases) {
    assert.throws(
      fn,
      (e) => e instanceof ReallyMeCryptoError && e.code === "unsupported-algorithm",
    );
  }
});
