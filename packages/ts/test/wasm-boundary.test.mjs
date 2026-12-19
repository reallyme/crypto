// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  ReallyMeAead,
  ReallyMeArgon2id,
  ReallyMeCryptoError,
  ReallyMeEd25519,
  ReallyMeHpke,
  ReallyMeKmac,
  ReallyMeMlKem,
  ReallyMeP256Ecdsa,
  ReallyMeRsa,
  ReallyMeSecp256k1,
  ReallyMeX25519,
} from "../dist/index.js";
import { createReallyMeWasmProvider } from "../dist/index.js";
import { createWasmProviderFromModule } from "../dist/wasmProvider.js";
import {
  CryptoOperationRequestSchema,
  CryptoOperationResponseSchema,
  HpkeAeadId,
  HpkeKdfId,
  HpkeKemId,
  KdfAlgorithm,
  KeyAgreementAlgorithm,
  SignatureAlgorithm,
} from "../dist/proto.js";
import {
  initializeWasm,
  mlDsa44DeriveKeypair,
  mlKem512DeriveKeypair,
  processOperationResponse,
  wasmProviderModule,
} from "./wasm-provider-module.mjs";

const WASM_INVALID_INPUT = 1;
const WASM_AUTHENTICATION_FAILED = 3;
const WASM_UNSUPPORTED_ALGORITHM = 5;
const ML_KEM_512_PUBLIC_KEY_LENGTH = 800;
const ML_KEM_SEED_LENGTH = 64;

const wasmBytes = readFileSync(
  new URL("../dist/wasm/reallyme_crypto_wasm_bg.wasm", import.meta.url),
);
initializeWasm(wasmBytes);

test("WASM numeric parameters reject coercion before selecting suites or allocating output", () => {
  const empty = new Uint8Array();
  const key = new Uint8Array(32);
  const suite = SignatureAlgorithm.SLH_DSA_SHA2_128S;
  for (const value of [0, suite - 1, suite + 0.5, 2 ** 32 + suite, suite - 2 ** 32, NaN, Infinity, String(suite)]) {
    assert.throws(
      () => wasmProviderModule.slhDsaVerify(value, empty, empty, empty),
      error => error === WASM_UNSUPPORTED_ALGORITHM,
    );
  }

  const output = wasmProviderModule.kmac256Derive(key, empty, empty, 32);
  assert.equal(output.length, 32);
  output.fill(0);
  const noCoercion = { valueOf() { assert.fail("unexpected numeric coercion"); } };
  for (const value of [32.5, 2 ** 32 + 32, 32 - 2 ** 32, NaN, Infinity, "32", noCoercion]) {
    for (const operation of [
      () => wasmProviderModule.kmac256Derive(key, empty, empty, value),
      () => wasmProviderModule.argon2idDeriveKey(value, key, key),
      () => wasmProviderModule.hpkeSealBase(value, key, empty, empty, key),
      () => wasmProviderModule.rsaVerifyPss(key, 1, 1, 1, value, empty, key),
    ]) {
      assert.throws(operation, error => error === WASM_INVALID_INPUT);
    }
  }
});

const packageProvider = createReallyMeWasmProvider(wasmProviderModule);

test("provider bindings forward exactly the wasm-bindgen arguments in order", () => {
  assert.deepEqual(Object.keys(packageProvider).sort(), Object.keys(wasmProviderModule).sort());
  const observed = [];
  const hooks = Object.fromEntries(Object.keys(wasmProviderModule).map(name => [
    name, (...args) => observed.push([name, ...args]),
  ]));
  const provider = createWasmProviderFromModule(hooks);
  for (const [name, wasm] of Object.entries(wasmProviderModule)) {
    assert.equal(provider[name].length, wasm.length, name);
    const args = Array.from({ length: wasm.length }, (_, index) => new Uint8Array([index]));
    provider[name](...args, "extra");
    assert.deepEqual(observed.splice(0), [[name, ...args]], name);
  }
});

const assertReallyMeError = (operation, code) => {
  assert.throws(
    operation,
    (error) => error instanceof ReallyMeCryptoError && error.code === code,
  );
};

test("package-global AEAD requires an installed WASM provider", () => {
  assertReallyMeError(
    () => ReallyMeAead.seal(
      "AES-256-GCM-SIV",
      new Uint8Array(32),
      new Uint8Array(12),
      new Uint8Array(),
      new Uint8Array(),
    ),
    "provider-failure",
  );
});

test("low-level WASM adapter preserves a disabled algorithm's typed status", () => {
  const restrictedProvider = createWasmProviderFromModule({
    ...wasmProviderModule,
    aes256GcmSivOpen: () => {
      throw WASM_UNSUPPORTED_ALGORITHM;
    },
  });
  assertReallyMeError(
    () => restrictedProvider.aes256GcmSivOpen(
      new Uint8Array(32),
      new Uint8Array(12),
      new Uint8Array(),
      new Uint8Array(16),
    ),
    "unsupported-algorithm",
  );
});

test("raw WASM and TypeScript AEAD opens expose only a typed error for unauthenticated records", () => {
  const cases = [
    ["AES-128-GCM", "aes128Gcm", 16, 12],
    ["AES-192-GCM", "aes192Gcm", 24, 12],
    ["AES-256-GCM", "aes256Gcm", 32, 12],
    ["AES-256-GCM-SIV", "aes256GcmSiv", 32, 12],
    ["ChaCha20-Poly1305", "chacha20Poly1305", 32, 12],
    ["XChaCha20-Poly1305", "xchacha20Poly1305", 32, 24],
  ];
  const aad = Uint8Array.of(0x63);
  const plaintext = Uint8Array.of(0x12, 0x34, 0x56, 0x78);
  for (const [algorithm, symbol, keyLength, nonceLength] of cases) {
    const key = new Uint8Array(keyLength).fill(0x21);
    const nonce = new Uint8Array(nonceLength).fill(0x42);
    const record = wasmProviderModule[`${symbol}Seal`](key, nonce, aad, plaintext);
    const rawOpen = wasmProviderModule[`${symbol}Open`];
    assert.deepEqual(rawOpen(key, nonce, aad, record), plaintext);
    assert.deepEqual(
      ReallyMeAead.openWithProvider(packageProvider, algorithm, key, nonce, aad, record),
      plaintext,
    );

    const badCiphertext = record.slice();
    badCiphertext[0] ^= 1;
    const badTag = record.slice();
    badTag[badTag.length - 1] ^= 1;
    for (const [input, context] of [
      [badCiphertext, aad], [badTag, aad], [record, Uint8Array.of(0x64)],
    ]) {
      const original = input.slice();
      assert.throws(
        () => rawOpen(key, nonce, context, input),
        (error) => error === WASM_AUTHENTICATION_FAILED,
        algorithm,
      );
      assert.throws(
        () => ReallyMeAead.openWithProvider(packageProvider, algorithm, key, nonce, context, input),
        (error) => {
          assert.deepEqual(error, new ReallyMeCryptoError("authentication-failed"));
          assert.equal(Object.hasOwn(error, "cause"), false);
          return true;
        },
        algorithm,
      );
      assert.deepEqual(input, original);
    }
  }
});

const processOperation = (operation, expectedResultCase) => {
  const request = create(CryptoOperationRequestSchema, { operation });
  const response = fromBinary(
    CryptoOperationResponseSchema,
    processOperationResponse(toBinary(CryptoOperationRequestSchema, request)),
  );
  assert.equal(response.outcome.case, "result");
  assert.equal(response.outcome.value.result.case, expectedResultCase);
  return response.outcome.value.result.value;
};

const signatureIdentifier = (algorithm) => ({
  algorithm: { case: "signature", value: algorithm },
});

test("structured WASM operations compile classical derivation without semantic host imports", () => {
  const secretKey = new Uint8Array(32);
  secretKey[31] = 1;

  for (const [algorithm, expectedPublicKey] of [
    [SignatureAlgorithm.ED25519, ReallyMeEd25519.derivePublicKey(secretKey)],
    [SignatureAlgorithm.ECDSA_P256_SHA256, ReallyMeP256Ecdsa.derivePublicKey(secretKey)],
    [
      SignatureAlgorithm.ECDSA_SECP256K1_SHA256,
      ReallyMeSecp256k1.derivePublicKey(secretKey),
    ],
  ]) {
    const keyPair = processOperation(
      {
        case: "signatureDeriveKeyPair",
        value: {
          algorithm: signatureIdentifier(algorithm),
          secretKey,
        },
      },
      "signatureDeriveKeyPair",
    );
    assert.deepEqual(keyPair.publicKey, expectedPublicKey);
    assert.deepEqual(keyPair.secretKey, secretKey);
    keyPair.secretKey.fill(0);
  }

  const x25519KeyPair = processOperation(
    {
      case: "keyAgreementDeriveKeyPair",
      value: {
        algorithm: {
          algorithm: {
            case: "keyAgreement",
            value: KeyAgreementAlgorithm.X25519,
          },
        },
        secretKey,
      },
    },
    "keyAgreementDeriveKeyPair",
  );
  assert.deepEqual(x25519KeyPair.publicKey, ReallyMeX25519.derivePublicKey(secretKey));
  assert.deepEqual(x25519KeyPair.secretKey, secretKey);
  x25519KeyPair.secretKey.fill(0);
  secretKey.fill(0);
});

test("structured WASM operations dispatch HPKE, KMAC, PBKDF2, and JWA Concat KDF", () => {
  const hpkeAlgorithm = {
    algorithm: {
      case: "hpkeSuite",
      value: {
        kem: HpkeKemId.DHKEM_X25519_HKDF_SHA256,
        kdf: HpkeKdfId.HKDF_SHA256,
        aead: HpkeAeadId.AES_256_GCM,
      },
    },
  };
  const hpkeKeyPair = processOperation(
    {
      case: "hpkeGenerateKeyPair",
      value: { algorithm: hpkeAlgorithm },
    },
    "hpkeGenerateKeyPair",
  );
  assert.equal(hpkeKeyPair.publicKey.length, 32);
  assert.equal(hpkeKeyPair.secretKey.length, 32);

  const plaintext = new Uint8Array([1, 2, 3, 4]);
  const info = new Uint8Array([9, 8]);
  const aad = new Uint8Array([7]);
  const sealed = processOperation(
    {
      case: "hpkeSeal",
      value: {
        algorithm: hpkeAlgorithm,
        recipientPublicKey: hpkeKeyPair.publicKey,
        info,
        aad,
        plaintext,
      },
    },
    "hpkeSeal",
  );
  const opened = processOperation(
    {
      case: "hpkeOpen",
      value: {
        algorithm: hpkeAlgorithm,
        recipientSecretKey: hpkeKeyPair.secretKey,
        encapsulatedKey: sealed.encapsulatedKey,
        info,
        aad,
        ciphertext: sealed.ciphertext,
      },
    },
    "hpkeOpen",
  );
  assert.deepEqual(opened.plaintext, plaintext);
  opened.plaintext.fill(0);
  hpkeKeyPair.secretKey.fill(0);

  const kmacKey = new Uint8Array(32).fill(0x2a);
  const kmacResult = processOperation(
    {
      case: "kmac256Derive",
      value: {
        algorithm: { algorithm: { case: "kdf", value: KdfAlgorithm.KMAC_256 } },
        key: kmacKey,
        context: new Uint8Array([1, 2]),
        customization: new Uint8Array([3, 4]),
        outputLength: 32,
      },
    },
    "kmac256Derive",
  );
  assert.equal(kmacResult.derivedKey.length, 32);
  kmacResult.derivedKey.fill(0);
  kmacKey.fill(0);

  const password = new Uint8Array([0x70, 0x61, 0x73, 0x73]);
  const salt = new Uint8Array(16).fill(0x11);
  const pbkdf2Result = processOperation(
    {
      case: "kdfDeriveKey",
      value: {
        algorithm: {
          algorithm: { case: "kdf", value: KdfAlgorithm.PBKDF2_HMAC_SHA256 },
        },
        password,
        salt,
        iterations: 600_000,
        outputLength: 32,
      },
    },
    "kdfDeriveKey",
  );
  assert.equal(pbkdf2Result.derivedKey.length, 32);
  pbkdf2Result.derivedKey.fill(0);
  password.fill(0);
  salt.fill(0);

  const sharedSecret = new Uint8Array(32).fill(0x5c);
  const concatResult = processOperation(
    {
      case: "jwaConcatKdfSha256Derive",
      value: {
        algorithm: {
          algorithm: { case: "kdf", value: KdfAlgorithm.JWA_CONCAT_KDF_SHA256 },
        },
        sharedSecret,
        algorithmId: new Uint8Array([0x41, 0x32, 0x35, 0x36, 0x47, 0x43, 0x4d]),
        partyUInfo: new Uint8Array(),
        partyVInfo: new Uint8Array(),
        outputLength: 32,
      },
    },
    "jwaConcatKdfSha256Derive",
  );
  assert.equal(concatResult.derivedKey.length, 32);
  concatResult.derivedKey.fill(0);
  sharedSecret.fill(0);
});

test("fixed-size WASM inputs reject malformed lengths before copying", () => {
  const oversized = new Uint8Array(2 * 1_048_576);
  const validSlhSeed = new Uint8Array(16);

  for (const invalidSeed of [new Uint8Array(31), new Uint8Array(33), oversized]) {
    assert.throws(
      () => mlDsa44DeriveKeypair(invalidSeed),
      (error) => error === WASM_INVALID_INPUT,
    );
  }
  for (const invalidSeed of [new Uint8Array(63), new Uint8Array(65), oversized]) {
    assert.throws(
      () => mlKem512DeriveKeypair(invalidSeed),
      (error) => error === WASM_INVALID_INPUT,
    );
  }
  for (const invalidSeed of [new Uint8Array(15), new Uint8Array(17), oversized]) {
    assert.throws(
      () => wasmProviderModule.slhDsaDeriveKeypair(SignatureAlgorithm.SLH_DSA_SHA2_128S, invalidSeed, validSlhSeed, validSlhSeed),
      (error) => error === WASM_INVALID_INPUT,
    );
  }
  oversized.fill(0);
  validSlhSeed.fill(0);
});

test("variable-length WASM inputs reject oversized buffers before provider dispatch", () => {
  const oversized = new Uint8Array(1_048_577);
  const key = new Uint8Array(32);
  const nonce = new Uint8Array(12);
  const salt = new Uint8Array(16);
  const p256PublicKey = new Uint8Array(65);
  const empty = new Uint8Array();

  for (const operation of [
    () => wasmProviderModule.aes256GcmSivSeal(key, nonce, empty, oversized),
    () => wasmProviderModule.argon2idDeriveKey(1, oversized, salt),
    () => wasmProviderModule.hpkeSealBase(1, p256PublicKey, empty, empty, oversized),
    () => wasmProviderModule.mlDsa44Sign(key, oversized),
    () => wasmProviderModule.slhDsaSign(SignatureAlgorithm.SLH_DSA_SHA2_128S, new Uint8Array(64), oversized),
  ]) {
    assert.throws(operation, (error) => error === WASM_INVALID_INPUT);
  }

  assertReallyMeError(
    () =>
      ReallyMeAead.sealWithProvider(
        packageProvider,
        "AES-256-GCM-SIV",
        key,
        nonce,
        empty,
        oversized,
      ),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeArgon2id.deriveKeyWithProvider(packageProvider, 1, oversized, salt),
    "invalid-input",
  );
  assertReallyMeError(
    () =>
      ReallyMeHpke.sealBaseWithProvider(
        packageProvider,
        "DHKEM-P256-HKDF-SHA256-HKDF-SHA256-AES-256-GCM",
        p256PublicKey,
        empty,
        empty,
        oversized,
      ),
    "invalid-input",
  );

  oversized.fill(0);
  key.fill(0);
  salt.fill(0);
});

test("custom seed-derived providers cannot bypass package ownership", () => {
  const seed = new Uint8Array(ML_KEM_SEED_LENGTH).fill(0x37);
  const packageKeyPair = ReallyMeMlKem.deriveKeyPairWithProvider(packageProvider, "ML-KEM-512", seed);
  let providerCalls = 0;
  const customProvider = createWasmProviderFromModule({
    ...wasmProviderModule,
    mlKem512DeriveKeypair: () => {
      providerCalls += 1;
      return { publicKey: new Uint8Array(ML_KEM_512_PUBLIC_KEY_LENGTH), secretKey: seed };
    },
  });
  assertReallyMeError(
    () => ReallyMeMlKem.deriveKeyPairWithProvider(customProvider, "ML-KEM-512", seed),
    "provider-failure",
  );
  assert.equal(providerCalls, 0);
  packageKeyPair.secretKey.fill(0);
  seed.fill(0);
});

test("facades reject raw-WASM numeric truncation candidates before dispatch", () => {
  const rejectingProvider = packageProvider;
  const key = new Uint8Array(32);
  const salt = new Uint8Array(16);
  const wrapsToSupportedU32 = 2 ** 32 + 1;

  assertReallyMeError(
    () => ReallyMeArgon2id.deriveKeyWithProvider(rejectingProvider, wrapsToSupportedU32, key, salt),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeKmac.deriveKmac256WithProvider(rejectingProvider, key, key, key, 2 ** 32 + 32),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeHpke.sealBaseWithProvider(rejectingProvider, wrapsToSupportedU32, key, key, key, key),
    "invalid-input",
  );
  assertReallyMeError(
    () => ReallyMeRsa.verifyWithProvider(rejectingProvider, 2 ** 32 + 410, key, key, key, "SPKI"),
    "unsupported-algorithm",
  );
  key.fill(0);
  salt.fill(0);
});

test("all provider status categories reject coercion and unknown values", () => {
  const cases = [
    [1, "invalid-input"],
    [2, "invalid-signature"],
    [3, "authentication-failed"],
    [4, "provider-failure"],
    [5, "unsupported-algorithm"],
    [0, "provider-failure"],
    [6, "provider-failure"],
    ["2", "provider-failure"],
    [{ valueOf: () => 2 }, "provider-failure"],
  ];
  for (const [status, expected] of cases) {
    const provider = createWasmProviderFromModule({
      ...wasmProviderModule,
      processOperationResponse: () => { throw status; },
    });
    assertReallyMeError(() => provider.processOperationResponse(new Uint8Array()), expected);
  }
});

test("WASM numeric error codes map to typed SDK errors without untyped strings", () => {
  const key = new Uint8Array(32);
  const salt = new Uint8Array(16);
  const numericProvider = createWasmProviderFromModule({
    ...wasmProviderModule,
    argon2idDeriveKey: () => {
      throw WASM_INVALID_INPUT;
    },
  });
  const stringErrorProvider = createWasmProviderFromModule({
    ...wasmProviderModule,
    argon2idDeriveKey: () => {
      throw "invalid-input";
    },
  });

  assertReallyMeError(
    () => numericProvider.argon2idDeriveKey(1, key, salt),
    "invalid-input",
  );
  assertReallyMeError(
    () => stringErrorProvider.argon2idDeriveKey(1, key, salt),
    "provider-failure",
  );
  key.fill(0);
  salt.fill(0);
});

test("WASM RuntimeError quarantine resists Symbol.hasInstance tampering", () => {
  const originalHasInstance = Object.getOwnPropertyDescriptor(WebAssembly.RuntimeError, Symbol.hasInstance);
  let calls = 0;
  const provider = createWasmProviderFromModule({
    ...wasmProviderModule,
    processOperationResponse: () => {
      calls += 1;
      throw new WebAssembly.RuntimeError("unreachable");
    },
  });
  Object.defineProperty(WebAssembly.RuntimeError, Symbol.hasInstance, {
    value: () => false,
    configurable: true,
  });
  try {
    assertReallyMeError(() => provider.processOperationResponse(new Uint8Array()), "provider-failure");
    assertReallyMeError(() => provider.processOperationResponse(new Uint8Array()), "provider-failure");
    assert.equal(calls, 1);
  } finally {
    if (originalHasInstance !== undefined) {
      Object.defineProperty(WebAssembly.RuntimeError, Symbol.hasInstance, originalHasInstance);
    } else {
      delete WebAssembly.RuntimeError[Symbol.hasInstance];
    }
  }
});

test("TypeScript proto adapters reject unknown protobuf fields", async () => {
  const proto = await import("../dist/proto.js");
  const keyPair = create(proto.CryptoKeyPairSchema, {
    algorithm: signatureIdentifier(SignatureAlgorithm.ED25519),
    publicKey: new Uint8Array(32).fill(1),
    secretKey: new Uint8Array(32).fill(2),
  });
  keyPair.$unknown = [{ no: 99, wireType: 0, data: new Uint8Array([1]) }];
  assertReallyMeError(() => proto.signatureKeyPairFromProto(keyPair), "invalid-input");

  const capability = create(proto.CryptoProviderCapabilitySchema, {
    algorithm: signatureIdentifier(SignatureAlgorithm.ED25519),
    family: proto.CryptoAlgorithmFamily.SIGNATURE,
    usesRust: false,
    providerNames: ["noble"],
    status: proto.CryptoProviderSupportStatus.SUPPORTED,
  });
  capability.$unknown = [{ no: 99, wireType: 0, data: new Uint8Array([1]) }];
  assertReallyMeError(() => proto.providerCapabilityFromProto(capability), "invalid-input");

  const capabilitySet = create(proto.CryptoProviderCapabilitySetSchema, { capabilities: [] });
  capabilitySet.$unknown = [{ no: 99, wireType: 0, data: new Uint8Array([1]) }];
  assertReallyMeError(() => proto.providerCapabilitySetFromProto(capabilitySet), "invalid-input");

  const jwkSet = create(proto.JsonWebKeySetSchema, { keys: [] });
  jwkSet.$unknown = [{ no: 99, wireType: 0, data: new Uint8Array([1]) }];
  assertReallyMeError(() => proto.jsonWebKeySetFromProto(jwkSet), "invalid-input");
});
