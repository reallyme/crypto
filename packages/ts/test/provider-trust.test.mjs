// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  ReallyMeEd25519, ReallyMeSecp256k1, ReallyMeAead, ReallyMeAesKw, ReallyMeArgon2id, ReallyMeCryptoError,
  ReallyMeHpke, ReallyMeKmac, ReallyMeMlDsa, ReallyMeMlKem, ReallyMeRsa,
  ReallyMeSlhDsa, ReallyMeXWing, bestEffortClear, createReallyMeCrypto, createReallyMeWasmProvider, installReallyMeWasmProvider,
} from "../dist/index.js";
import { createWasmProviderFromModule } from "../dist/wasmProvider.js";
import { createReallyMeCryptoFacade } from "../dist/gen/cryptoFacade.js";
import { REALLYME_SIGNATURE_ALGORITHMS } from "../dist/gen/algorithms.js";
import { postQuantumSignatureApi } from "../dist/gen/latticeApi.js";
import { kemOperations } from "../dist/kemOperations.js";
import { mlKemSuiteWithProvider, xWingSuiteWithProvider } from "../dist/gen/latticeSuites.js";
import { signatureOperations } from "../dist/signatureOperations.js";
import { bindOperationResponses } from "../dist/gen/operationResponse.js";
import { ensureByteArrayAtMost, ensureBytes, readIndependentByteArrayProperty, readIndependentProviderBytes } from "../dist/validateBytes.js";
import { initializeWasm, wasmProviderModule } from "./wasm-provider-module.mjs";

initializeWasm(readFileSync(new URL("../dist/wasm/reallyme_crypto_wasm_bg.wasm", import.meta.url)));
const trustedProvider = createReallyMeWasmProvider(wasmProviderModule);
const empty = new Uint8Array();
const bytes = (length) => new Uint8Array(length);
const assertError = (operation, code = "provider-failure", label) => {
  assert.throws(operation, (error) => error instanceof ReallyMeCryptoError && error.code === code, label);
};

const routes = [];
const add = (name, call) => routes.push({ name, call });
for (const [algorithm, keyLength, nonceLength] of [
  ["AES-128-GCM", 16, 12], ["AES-192-GCM", 24, 12], ["AES-256-GCM", 32, 12],
  ["AES-256-GCM-SIV", 32, 12], ["ChaCha20-Poly1305", 32, 12], ["XChaCha20-Poly1305", 32, 24],
]) {
  add("Aead.sealWithProvider", (provider) => ReallyMeAead.sealWithProvider(provider, algorithm, bytes(keyLength), bytes(nonceLength), empty, empty));
  add("Aead.openWithProvider", (provider) => ReallyMeAead.openWithProvider(provider, algorithm, bytes(keyLength), bytes(nonceLength), empty, bytes(16)));
}
for (const [algorithm, keyLength] of [["AES-128-KW", 16], ["AES-192-KW", 24], ["AES-256-KW", 32]]) {
  add("AesKw.wrapKeyWithProvider", (provider) => ReallyMeAesKw.wrapKeyWithProvider(algorithm, provider, bytes(keyLength), bytes(16)));
  add("AesKw.unwrapKeyWithProvider", (provider) => ReallyMeAesKw.unwrapKeyWithProvider(algorithm, provider, bytes(keyLength), bytes(24)));
}
add("Argon2id.deriveKeyWithProvider", (provider) => ReallyMeArgon2id.deriveKeyWithProvider(provider, 1, bytes(32), bytes(16)));
add("Kmac.deriveKmac256WithProvider", (provider) => ReallyMeKmac.deriveKmac256WithProvider(provider, bytes(32), empty, empty, 32));
const hpkeSuite = "DHKEM-X25519-HKDF-SHA256-HKDF-SHA256-CHACHA20-POLY1305";
add("Hpke.sealBaseWithProvider", (provider) => ReallyMeHpke.sealBaseWithProvider(provider, hpkeSuite, bytes(32), empty, empty, empty));
add("Hpke.openBaseWithProvider", (provider) => ReallyMeHpke.openBaseWithProvider(provider, hpkeSuite, bytes(32), bytes(32), empty, empty, bytes(16)));
for (const [algorithm, publicLength, signatureLength] of [["ML-DSA-44", 1312, 2420], ["ML-DSA-65", 1952, 3309], ["ML-DSA-87", 2592, 4627]]) {
  add("MlDsa.generateKeyPairWithProvider", (provider) => ReallyMeMlDsa.generateKeyPairWithProvider(provider, algorithm));
  add("MlDsa.deriveKeyPairWithProvider", (provider) => ReallyMeMlDsa.deriveKeyPairWithProvider(provider, algorithm, bytes(32)));
  add("MlDsa.signWithProvider", (provider) => ReallyMeMlDsa.signWithProvider(provider, algorithm, empty, bytes(32)));
  add("MlDsa.verifyWithProvider", (provider) => ReallyMeMlDsa.verifyWithProvider(provider, algorithm, bytes(signatureLength), empty, bytes(publicLength)));
}
for (const [algorithm, publicLength, ciphertextLength] of [["ML-KEM-512", 800, 768], ["ML-KEM-768", 1184, 1088], ["ML-KEM-1024", 1568, 1568]]) {
  add("MlKem.generateKeyPairWithProvider", (provider) => ReallyMeMlKem.generateKeyPairWithProvider(provider, algorithm));
  add("MlKem.deriveKeyPairWithProvider", (provider) => ReallyMeMlKem.deriveKeyPairWithProvider(provider, algorithm, bytes(64)));
  add("MlKem.encapsulateWithProvider", (provider) => ReallyMeMlKem.encapsulateWithProvider(provider, algorithm, bytes(publicLength)));
  add("MlKem.decapsulateWithProvider", (provider) => ReallyMeMlKem.decapsulateWithProvider(provider, algorithm, bytes(ciphertextLength), bytes(64)));
}
add("SlhDsa.generateKeyPairWithProvider", (provider) => ReallyMeSlhDsa.generateKeyPairWithProvider(provider, "SLH-DSA-SHA2-128s"));
add("SlhDsa.signWithProvider", (provider) => ReallyMeSlhDsa.signWithProvider(provider, "SLH-DSA-SHA2-128s", empty, bytes(64)));
add("SlhDsa.verifyWithProvider", (provider) => ReallyMeSlhDsa.verifyWithProvider(provider, "SLH-DSA-SHA2-128s", bytes(7856), empty, bytes(32)));
add("SlhDsa.deriveKeyPairWithProvider", (provider) => ReallyMeSlhDsa.deriveKeyPairWithProvider(provider, "SLH-DSA-SHA2-192s", bytes(24), bytes(24), bytes(24)));
add("SlhDsa.deriveKeyPairWithProvider", (provider) => ReallyMeSlhDsa.deriveKeyPairWithProvider(provider, "SLH-DSA-SHA2-128s", bytes(16), bytes(16), bytes(16)));
add("XWing.generateKeyPairWithProvider", (provider) => ReallyMeXWing.generateKeyPairWithProvider(provider, "X-Wing-768"));
add("XWing.deriveKeyPairWithProvider", (provider) => ReallyMeXWing.deriveKeyPairWithProvider(provider, "X-Wing-768", bytes(32)));
add("XWing.encapsulateWithProvider", (provider) => ReallyMeXWing.encapsulateWithProvider(provider, "X-Wing-768", bytes(1216)));
add("XWing.decapsulateWithProvider", (provider) => ReallyMeXWing.decapsulateWithProvider(provider, "X-Wing-768", bytes(1120), bytes(32)));
for (const algorithm of [
  "RSA-PKCS1v15-SHA1", "RSA-PKCS1v15-SHA256", "RSA-PKCS1v15-SHA384", "RSA-PKCS1v15-SHA512",
  "RSA-PSS-SHA1-MGF1-SHA1", "RSA-PSS-SHA256-MGF1-SHA256", "RSA-PSS-SHA384-MGF1-SHA384", "RSA-PSS-SHA512-MGF1-SHA512",
]) {
  add("Rsa.verifyWithProvider", (provider) => ReallyMeRsa.verifyWithProvider(provider, algorithm, bytes(256), empty, bytes(256), "SPKI"));
}
add("Operations.binary", (provider) => bindOperationResponses(() => provider).processOperationResponse(bytes(1)));
add("Operations.json", (provider) => bindOperationResponses(() => provider).processOperationResponseJson(bytes(1)));

test("every explicit provider method has trust-boundary coverage", () => {
  const covered = new Set(routes.map(({ name }) => name));
  for (const [name, api] of Object.entries({ Aead: ReallyMeAead, AesKw: ReallyMeAesKw, Argon2id: ReallyMeArgon2id, Hpke: ReallyMeHpke, Kmac: ReallyMeKmac, MlDsa: ReallyMeMlDsa, MlKem: ReallyMeMlKem, Rsa: ReallyMeRsa, SlhDsa: ReallyMeSlhDsa, XWing: ReallyMeXWing })) {
    for (const method of Object.keys(api).filter((key) => key.endsWith("WithProvider"))) {
      assert.equal(covered.has(`${name}.${method}`), true, `${name}.${method}`);
    }
  }
});

test("all explicit provider routes reject fabricated identities before reading hooks", () => {
  let hookReads = 0;
  let hookCalls = 0;
  const noOpVerifier = () => { hookCalls += 1; };
  const forgedProvider = createWasmProviderFromModule({
    ...wasmProviderModule,
    mlDsa44Verify: noOpVerifier, mlDsa65Verify: noOpVerifier, mlDsa87Verify: noOpVerifier,
    slhDsaVerify: noOpVerifier, rsaVerifyPkcs1v15: noOpVerifier, rsaVerifyPss: noOpVerifier,
  });
  const trappingProvider = new Proxy({}, { get() { hookReads += 1; return noOpVerifier; } });
  for (const provider of [undefined, null, 0, {}, Object.create(trustedProvider), { ...trustedProvider }, forgedProvider, trappingProvider]) {
    for (const { name, call } of routes) assertError(() => call(provider), "provider-failure", name);
  }
  assert.equal(hookReads, 0);
  assert.equal(hookCalls, 0);
});

const vector = (file) => JSON.parse(readFileSync(new URL(`../../../vectors/${file}`, import.meta.url), "utf8"));
const decode = (encoded) => Uint8Array.from(Buffer.from(encoded, "base64url"));
for (const [algorithm, file, api] of [
  ["ML-DSA-44", "ml_dsa_44.json", ReallyMeMlDsa],
  ["ML-DSA-65", "ml_dsa_65.json", ReallyMeMlDsa],
  ["ML-DSA-87", "ml_dsa_87.json", ReallyMeMlDsa],
  ["SLH-DSA-SHA2-128s", "slh_dsa_sha2_128s.json", ReallyMeSlhDsa],
]) {
  test(`trusted explicit ${algorithm} verification preserves valid and invalid results`, () => {
    const data = vector(file);
    const signature = decode(data.signature);
    const message = decode(data.message);
    const publicKey = decode(data.public_key);
    api.verifyWithProvider(trustedProvider, algorithm, signature, message, publicKey);
    signature[0] ^= 1;
    assertError(() => api.verifyWithProvider(trustedProvider, algorithm, signature, message, publicKey), "invalid-signature");
  });
}

test("provider byte readers accept owned outputs and wipe malformed independent outputs", () => {
  const input = bytes(32).fill(0x51);
  const valid = bytes(32).fill(0x62);
  assert.equal(readIndependentProviderBytes(valid, 32, [input]), valid);
  for (const length of [0, 31, 33]) {
    const output = bytes(length).fill(0x73);
    assertError(() => readIndependentProviderBytes(output, 32, [input]));
    assert.deepEqual(output, bytes(length));
  }
  const before = input.slice();
  for (const alias of [input, input.subarray(0, 31)]) {
    assertError(() => readIndependentProviderBytes(alias, 32, [input]));
    assert.deepEqual(input, before);
  }
  for (const malformed of [undefined, null, {}, []]) assertError(() => readIndependentProviderBytes(malformed, 32, [input]));
});

test("composite provider readers reject overlapping, malformed and throwing properties", () => {
  const input = bytes(64).fill(0x51);
  const publicKey = bytes(32).fill(0x62);
  const secretKey = bytes(32).fill(0x73);
  const pair = { publicKey, secretKey };
  assert.equal(readIndependentByteArrayProperty(pair, "secretKey", 32, [input, publicKey]), secretKey);
  for (const alias of [input.subarray(0, 32), publicKey]) {
    assertError(() => readIndependentByteArrayProperty({ secretKey: alias }, "secretKey", 32, [input, publicKey]));
  }
  assert.deepEqual(input, bytes(64).fill(0x51));
  assert.deepEqual(publicKey, bytes(32).fill(0x62));
  const storage = bytes(64).fill(0x73);
  const overlappingPair = { publicKey: storage.subarray(0, 32), secretKey: storage.subarray(16, 48) };
  const first = readIndependentByteArrayProperty(overlappingPair, "publicKey", 32, [input]);
  assertError(() => readIndependentByteArrayProperty(overlappingPair, "secretKey", 32, [input, first]));
  assert.deepEqual(storage, bytes(64).fill(0x73));
  const malformed = bytes(31).fill(0x84);
  assertError(() => readIndependentByteArrayProperty({ secretKey: malformed }, "secretKey", 32, []));
  assert.deepEqual(new Uint8Array(malformed), bytes(31));
  const throwing = Object.defineProperty(Object.create(null), "secretKey", { get() { throw 1; } });
  for (const object of [undefined, null, {}, { secretKey: [] }, throwing]) {
    assertError(() => readIndependentByteArrayProperty(object, "secretKey", 32, []));
  }
});

test("byte limits and provider cleanup use the actual backing view", () => {
  const input = bytes(32).fill(7);
  const alias = input.subarray(0, 8);
  Object.defineProperty(alias, "buffer", { value: new ArrayBuffer(8) });
  assertError(() => readIndependentProviderBytes(alias, 32, [input]));
  assert.deepEqual(input, bytes(32).fill(7));

  for (const name of ["length", "byteLength", "byteOffset"]) {
    const forged = bytes(64).fill(7);
    const actual = new Uint8Array(forged.buffer);
    Object.defineProperty(forged, name, { value: 8 });
    assertError(() => ensureByteArrayAtMost(forged, 8), "invalid-input");
    assertError(() => ensureBytes(forged, 8), "invalid-input");
    assertError(() => readIndependentProviderBytes(forged, 8, [input]));
    assert.deepEqual(actual, bytes(64));
  }
  const shared = new Uint8Array(new SharedArrayBuffer(32)).fill(7);
  const clone = new Uint8Array(structuredClone(shared.buffer));
  assertError(() => readIndependentProviderBytes(clone, 31, [shared]));
  assert.deepEqual(new Uint8Array(shared), bytes(32).fill(7));

  const malformed = bytes(31).fill(7);
  malformed.fill = () => { throw new Error("shadowed fill"); };
  assertError(() => readIndependentProviderBytes(malformed, 32, [input]));
  assert.deepEqual(new Uint8Array(malformed), bytes(31));
});

test("SLH-DSA rejects output storage shared with any seed component without clearing caller bytes", () => {
  for (const index of [0, 1, 2]) {
    const storage = bytes(64).fill(7);
    const seeds = [bytes(16), bytes(16), bytes(16)];
    seeds[index] = storage.subarray(0, 16);
    const suite = {
      seedLength: 16, publicKeyLength: 32, secretKeyLength: 64,
      deriveKeyPair: () => ({ publicKey: bytes(32), secretKey: storage }),
    };
    assertError(() => signatureOperations.deriveSlhKeyPair(suite, ...seeds));
    assert.deepEqual(storage, bytes(64).fill(7));
  }
});

test("KEM bindings reject cross-family selectors and aliased decapsulation outputs", () => {
  for (const [bind, algorithm, other] of [
    [mlKemSuiteWithProvider, "ML-KEM-512", "X-Wing-768"],
    [mlKemSuiteWithProvider, "ML-KEM-768", "X-Wing-768"],
    [mlKemSuiteWithProvider, "ML-KEM-1024", "X-Wing-768"],
    [xWingSuiteWithProvider, "X-Wing-768", "ML-KEM-768"],
  ]) {
    assertError(() => bind(other, trustedProvider), "unsupported-algorithm");
    assertError(() => bind("unknown", trustedProvider), "unsupported-algorithm");
    const suite = bind(algorithm, trustedProvider);
    const ciphertext = bytes(suite.ciphertextLength).fill(3);
    const secretKey = bytes(suite.secretKeyLength).fill(7);
    for (const input of [ciphertext, secretKey]) {
      const before = input.slice();
      const decapsulate = () => input.subarray(0, suite.sharedSecretLength);
      assertError(() => kemOperations.decapsulate({ ...suite, decapsulate }, ciphertext, secretKey));
      assert.deepEqual(input, before);
    }
    const malformed = bytes(suite.sharedSecretLength + 1).fill(9);
    assertError(() => kemOperations.decapsulate({ ...suite, decapsulate: () => malformed }, ciphertext, secretKey));
    assert.deepEqual(malformed, bytes(malformed.length));
  }
});

test("KEM facade rejects unknown selectors before resolving a provider", () => {
  let resolutions = 0;
  const api = createReallyMeCryptoFacade(() => {
    resolutions += 1;
    return trustedProvider;
  });
  for (const unknown of ["ML-KEM-999", "X-Wing-999", "__proto__", null]) {
    assertError(() => api.generateKemKeyPair(unknown), "unsupported-algorithm");
    assertError(() => api.deriveKemKeyPair(unknown, empty), "unsupported-algorithm");
    assertError(() => api.encapsulate(unknown, empty), "unsupported-algorithm");
    assertError(() => api.decapsulate(unknown, empty, empty), "unsupported-algorithm");
  }
  assert.equal(resolutions, 0);
});

test("post-quantum signature routing preserves the separate SLH-DSA seed contract", () => {
  let resolutions = 0;
  const api = createReallyMeCryptoFacade(() => {
    resolutions += 1;
    return trustedProvider;
  });
  for (const algorithm of REALLYME_SIGNATURE_ALGORITHMS) {
    if (algorithm.startsWith("ML-DSA-")) {
      assert.equal(postQuantumSignatureApi(algorithm), ReallyMeMlDsa);
    } else if (algorithm.startsWith("SLH-DSA-")) {
      assert.equal(postQuantumSignatureApi(algorithm), ReallyMeSlhDsa);
      assertError(() => api.deriveKeyPair(algorithm, bytes(32)), "unsupported-algorithm");
    } else {
      assertError(() => postQuantumSignatureApi(algorithm), "unsupported-algorithm");
    }
  }
  assertError(() => api.sign("ML-DSA-999", empty, empty), "unsupported-algorithm");
  assert.equal(resolutions, 0);
});

test("AEAD rejects unknown selectors before resolving a provider", () => {
  let resolutions = 0;
  const api = createReallyMeCryptoFacade(() => {
    resolutions += 1;
    return trustedProvider;
  });
  for (const unknown of ["AES-512-GCM", "__proto__", null, 0]) {
    for (const method of ["seal", "open"]) {
      assertError(() => api[method](unknown, empty, empty, empty, empty), "unsupported-algorithm");
      assertError(() => ReallyMeAead[method](unknown, empty, empty, empty, empty), "unsupported-algorithm");
    }
  }
  assert.equal(resolutions, 0);
});

test("cleanup retains the original fill intrinsic after module initialization", () => {
  const secret = new Uint8Array([1, 2, 3]);
  const fill = Uint8Array.prototype.fill;
  try {
    Uint8Array.prototype.fill = function () { return this; };
    bestEffortClear(secret.subarray(1));
  } finally {
    Uint8Array.prototype.fill = fill;
  }
  assert.deepEqual([...secret], [1, 0, 0]);
});

test("caller cleanup ignores forged methods and clears only the supplied view", () => {
  const original = bytes(6).fill(7);
  const secret = original.subarray(1, 5);
  for (const name of ["fill", "buffer", "byteOffset", "byteLength", "length"]) {
    Object.defineProperty(secret, name, { get() { assert.fail("cleanup accessed a shadowed property"); } });
  }
  bestEffortClear(secret);
  assert.deepEqual([...original], [7, 0, 0, 0, 0, 7]);
  const words = new Uint16Array([99]);
  Object.defineProperty(words, Symbol.toStringTag, { value: "Uint8Array" });
  assertError(() => bestEffortClear(words), "invalid-input");
  assert.equal(words[0], 99);
  const detached = bytes(8);
  structuredClone(detached.buffer, { transfer: [detached.buffer] });
  assertError(() => bestEffortClear(detached), "invalid-input");
  assertError(() => readIndependentProviderBytes(detached, 0, []));
});

test("HPKE and RSA share selector admission before resolving a trusted provider", () => {
  let resolutions = 0;
  const api = createReallyMeCryptoFacade(() => {
    resolutions += 1;
    return {};
  });
  for (const unknown of ["__proto__", -1, undefined, "Ed25519"]) {
    assertError(() => api.sealHpke(unknown, empty, empty, empty, empty), "unsupported-algorithm");
    assertError(() => api.openHpke(unknown, empty, empty, empty, empty, empty), "unsupported-algorithm");
    assertError(() => api.verifyRsa(unknown, empty, empty, empty, "SPKI"), "unsupported-algorithm");
    assertError(() => ReallyMeHpke.sealBase(unknown, empty, empty, empty, empty), "invalid-input");
    assertError(() => ReallyMeHpke.openBase(unknown, empty, empty, empty, empty, empty), "invalid-input");
  }
  assert.equal(resolutions, 0);
  assertError(() => api.sealHpke(hpkeSuite, bytes(32), empty, empty, empty));
  assertError(() => api.openHpke(hpkeSuite, bytes(32), bytes(32), empty, empty, bytes(16)));
  assertError(() => api.verifyRsa("RSA-PKCS1v15-SHA256", bytes(256), empty, bytes(256), "SPKI"));
  assert.equal(resolutions, 3);
});

test("isolated facades reject inherited, accessor and throwing provider options", () => {
  let reads = 0;
  const accessor = { get wasmProvider() { reads += 1; return trustedProvider; } };
  const throwing = new Proxy({}, { getOwnPropertyDescriptor() { throw new TypeError(); } });
  for (const options of [null, 1, [], accessor, Object.create(accessor), throwing]) {
    assertError(() => createReallyMeCrypto(options), "provider-failure");
  }
  assert.equal(reads, 0);
  assert.ok(Object.isFrozen(createReallyMeCrypto(Object.create(null))));
});

test("a module getter cannot install a provider inside a failed installation", () => {
  let nestedFailure;
  const invalid = {
    ...wasmProviderModule,
    get aes128GcmOpen() {
      try {
        installReallyMeWasmProvider(wasmProviderModule);
      } catch (error) {
        nestedFailure = error;
      }
      return undefined;
    },
  };
  assertError(() => installReallyMeWasmProvider(invalid), "provider-failure");
  assert.ok(nestedFailure instanceof ReallyMeCryptoError);
  assert.equal(nestedFailure.code, "provider-failure");
  installReallyMeWasmProvider(wasmProviderModule);
  assertError(() => installReallyMeWasmProvider(wasmProviderModule), "provider-failure");
});

test("AES key wrap rejects unknown selectors before provider resolution", () => {
  let resolutions = 0;
  const api = createReallyMeCryptoFacade(() => {
    resolutions += 1;
    return trustedProvider;
  });
  for (const method of ["wrapKey", "unwrapKey"]) {
    for (const unknown of ["AES-512-KW", "__proto__", null, 0]) {
      assertError(() => api[method](unknown, empty, empty), "unsupported-algorithm");
      assertError(() => ReallyMeAesKw[method](unknown, empty, empty), "invalid-input");
    }
    assert.equal(resolutions, 0);
  }
  const untrusted = createReallyMeCryptoFacade(() => ({}));
  assertError(() => untrusted.wrapKey("AES-128-KW", empty, empty), "provider-failure");
  assertError(() => untrusted.unwrapKey("AES-128-KW", empty, empty), "provider-failure");
});

test("provider trust and trap quarantine survive later WeakSet method replacement", () => {
  const module = {
    ...wasmProviderModule,
    argon2idDeriveKey() { throw new WebAssembly.RuntimeError("trap"); },
    mlDsa44GenerateKeypair() { return {}; },
  };
  const first = createWasmProviderFromModule(module);
  const second = createWasmProviderFromModule(module);
  const { has, add } = WeakSet.prototype;
  let admissionFailure;
  let trapFailure;
  let quarantineFailure;
  try {
    WeakSet.prototype.has = () => true;
    try { createReallyMeCrypto({ wasmProvider: {} }); } catch (error) { admissionFailure = error; }
    WeakSet.prototype.has = () => false;
    WeakSet.prototype.add = function () { return this; };
    try { first.argon2idDeriveKey(1, empty, empty); } catch (error) { trapFailure = error; }
    try { second.mlDsa44GenerateKeypair(); } catch (error) { quarantineFailure = error; }
  } finally {
    WeakSet.prototype.has = has;
    WeakSet.prototype.add = add;
  }
  for (const failure of [admissionFailure, trapFailure, quarantineFailure]) {
    assert.ok(failure instanceof ReallyMeCryptoError);
    assert.equal(failure.code, "provider-failure");
  }
});

test("a module getter cannot replace the provider during registration", () => {
  const freeze = Object.freeze;
  const substitute = {};
  const module = {
    ...wasmProviderModule,
    get aes128GcmOpen() {
      Object.freeze = () => substitute;
      return wasmProviderModule.aes128GcmOpen;
    },
  };
  let provider;
  try {
    provider = createReallyMeWasmProvider(module);
  } finally {
    Object.freeze = freeze;
  }
  assert.notEqual(provider, substitute);
  assert.ok(Object.isFrozen(provider));
  assertError(() => createReallyMeCrypto({ wasmProvider: substitute }));
});

test("AES key wrap and RSA validate each input length once before dispatch", async () => {
  const { aesKwOperations } = await import("../dist/aesKw.js");
  const { verifyRsa } = await import("../dist/rsa.js");
  function singleRead(length) {
    let reads = 0;
    return Object.defineProperty(bytes(length), "length", {
      get() {
        assert.equal(++reads, 1);
        return length;
      },
    });
  }
  const suite = { length: 16, wrap: "aes128KwWrapKey", unwrap: "aes128KwUnwrapKey" };
  const provider = {
    aes128KwWrapKey: () => bytes(24),
    aes128KwUnwrapKey: () => bytes(16),
    rsaVerifyPkcs1v15: () => undefined,
  };
  assert.equal(aesKwOperations.wrap(suite, bytes(16), singleRead(16), provider).length, 24);
  assert.equal(aesKwOperations.unwrap(suite, bytes(16), singleRead(24), provider).length, 16);
  verifyRsa(() => provider, "RSA-PKCS1v15-SHA256", singleRead(256), empty, singleRead(256), "SPKI");
  assertError(() => aesKwOperations.wrap(suite, bytes(16), singleRead(17), provider), "invalid-input");
  assertError(() => verifyRsa(() => provider, "RSA-PKCS1v15-SHA256", singleRead(0), empty, bytes(256), "SPKI"), "invalid-input");
});

test("response transports validate the request before consulting the provider", () => {
  let resolutions = 0;
  const responses = bindOperationResponses(() => {
    resolutions += 1;
    return Object.create(null);
  });
  for (const execute of [responses.processOperationResponse, responses.processOperationResponseJson]) {
    assertError(() => execute(new Uint16Array(1)), "invalid-input");
    assert.equal(resolutions, 0);
  }
  assertError(() => responses.processOperationResponse(empty), "provider-failure");
  assert.equal(resolutions, 1);
});

test("signature verification reads the supplied bytes without calling caller slice methods", () => {
  for (const api of [ReallyMeEd25519, ReallyMeSecp256k1]) {
    const secret = new Uint8Array(32).fill(1);
    const message = Uint8Array.of(1, 2, 3);
    const key = api.derivePublicKey(secret);
    const signature = api.sign(message, secret);
    const original = new Uint8Array(signature);
    let calls = 0;
    signature.subarray = (...args) => {
      calls++;
      return original.subarray(...args);
    };
    api.verify(signature, message, key);
    signature.fill(0);
    assertError(() => api.verify(signature, message, key), "invalid-signature");
    assert.equal(calls, 0);
  }
});

test("signature snapshots precede metadata access on other arguments", () => {
  for (const api of [ReallyMeEd25519, ReallyMeSecp256k1]) {
    const secret = new Uint8Array(32).fill(1);
    const message = Uint8Array.of(1, 2, 3);
    const key = api.derivePublicKey(secret);
    const signature = api.sign(message, secret);
    Object.defineProperty(message, "length", {
      get() {
        signature.fill(0);
        return 3;
      },
    });
    api.verify(signature, message, key);
    assert.deepEqual(signature, new Uint8Array(signature.length));
  }
});
