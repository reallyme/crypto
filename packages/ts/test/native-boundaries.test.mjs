// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { MAX_CRYPTO_PROTO_MESSAGE_BYTES } from "../dist/gen/wireLimits.js";
import assert from "node:assert/strict";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { ensureBytes } from "../dist/validateBytes.js";
import { bindPrimeKeys } from "../dist/primeKeys.js";
import { bindPrimeSignature } from "../dist/primeSignature.js";
import { bindPrimeAgreement } from "../dist/primeAgreement.js";
import { bindArgon2id } from "../dist/gen/argon2id.js";
import { bindPbkdf2 } from "../dist/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  ReallyMeBip340Schnorr,
  ReallyMeCrypto,
  ReallyMeCryptoError,
  ReallyMeDigest,
  ReallyMeEd25519,
  ReallyMeJwaConcatKdf,
  ReallyMeJwk,
  ReallyMeP256Ecdh,
  ReallyMeP256Ecdsa,
  ReallyMeP384Ecdh,
  ReallyMeP384Ecdsa,
  ReallyMeP521Ecdh,
  ReallyMeP521Ecdsa,
  ReallyMePbkdf2,
  ReallyMeSecp256k1,
  ReallyMeX25519,
} from "../dist/index.js";
import {
  CryptoAlgorithmFamily,
  CryptoErrorReason,
  cryptoWireErrorFromProtoBytes,
  cryptoWireErrorToProtoBytes,
  CryptoProviderSupportStatus,
  CryptoVerificationStatus,
  providerCapabilityFromProto,
  providerCapabilitySetFromProto,
  providerCapabilitySetToProto,
  providerCapabilityToProto,
  signatureKeyPairFromProto,
  signatureKeyPairFromProtoBytes,
  signatureKeyPairToProto,
  signatureKeyPairToProtoBytes,
  verificationErrorToProto,
  verificationResultFromProtoBytes,
  verificationResultToProto,
  verificationResultToProtoBytes,
} from "../dist/proto.js";

const invalidInput = (error) =>
  error instanceof ReallyMeCryptoError && error.code === "invalid-input";
const authenticationFailed = (error) =>
  error instanceof ReallyMeCryptoError && error.code === "authentication-failed";
const bytes = new Uint8Array([1]);
const empty = new Uint8Array();
const keyFacades = [
  [ReallyMeEd25519, 32],
  [ReallyMeX25519, 32],
  [ReallyMeP256Ecdh, 32],
  [ReallyMeP384Ecdh, 48],
  [ReallyMeP521Ecdh, 66],
  [ReallyMeP256Ecdsa, 32],
  [ReallyMeP384Ecdsa, 48],
  [ReallyMeP521Ecdsa, 66],
  [ReallyMeSecp256k1, 32],
  [ReallyMeBip340Schnorr, 32],
];

test("imported keys own their bytes for Uint8Array and Node Buffer inputs", () => {
  for (const [facade, length] of keyFacades) {
    for (const input of [new Uint8Array(length), Buffer.alloc(length)]) {
      input[length - 1] = 1;
      const expected = new Uint8Array(input);
      const imported = facade.deriveKeyPair(input);
      assert.notEqual(imported.secretKey.buffer, input.buffer);
      input.fill(0);
      assert.deepEqual(new Uint8Array(imported.secretKey), expected);
      assert.deepEqual(facade.derivePublicKey(imported.secretKey), imported.publicKey);
      input.set(expected);
      imported.secretKey.fill(0);
      assert.deepEqual(new Uint8Array(input), expected);
    }
  }
});

test("native crypto boundaries reject non-byte arrays with typed errors", () => {
  const detached = new Uint8Array(1);
  structuredClone(detached.buffer, { transfer: [detached.buffer] });
  const malformed = [
    null, undefined, "secret", [1], { length: 1, 0: 1 },
    new Uint16Array([1]), new Uint8ClampedArray([1]), new Int8Array([1]),
    new DataView(new ArrayBuffer(1)),
    Object.create(Uint8Array.prototype), detached,
  ];
  const calls = [
    ...Object.values(ReallyMeDigest).map((digest) => (value) => digest(value)),
    (value) => ReallyMeCrypto.authenticate("HMAC-SHA-256", value, bytes),
    (value) => ReallyMeCrypto.authenticate("HMAC-SHA-384", bytes, value),
    (value) => ReallyMeCrypto.authenticate("HMAC-SHA-512", value, bytes),
    (value) => ReallyMeCrypto.deriveHkdf("HKDF-SHA256", value, empty, empty, 32),
    (value) => ReallyMeCrypto.deriveHkdf("HKDF-SHA384", bytes, value, empty, 32),
    (value) => ReallyMeCrypto.deriveHkdf("HKDF-SHA256", bytes, empty, value, 32),
    (value) => ReallyMePbkdf2.deriveHmacSha256(value, bytes, 100_000, 32),
    (value) => ReallyMePbkdf2.deriveHmacSha512(bytes, value, 100_000, 32),
    (value) => ReallyMeJwaConcatKdf.deriveSha256(value, bytes, empty, empty, 32),
    (value) => ReallyMeJwaConcatKdf.deriveSha256(bytes, value, empty, empty, 32),
    (value) => ReallyMeJwaConcatKdf.deriveSha256(bytes, bytes, value, empty, 32),
    (value) => ReallyMeJwaConcatKdf.deriveSha256(bytes, bytes, empty, value, 32),
  ];
  for (const [facade, length] of keyFacades) {
    const secretKey = new Uint8Array(length);
    secretKey[length - 1] = 1;
    const publicKey = facade.derivePublicKey(secretKey);
    calls.push((value) => facade.deriveKeyPair(value));
    if (facade.deriveSharedSecret) {
      calls.push((value) => facade.deriveSharedSecret(value, secretKey));
      calls.push((value) => facade.deriveSharedSecret(publicKey, value));
    } else {
      const message = new Uint8Array(32);
      const aux = new Uint8Array(32);
      const signature = facade.sign(message, secretKey, aux);
      calls.push((value) => facade.sign(value, secretKey, aux));
      calls.push((value) => facade.sign(message, value, aux));
      calls.push((value) => facade.verify(value, message, publicKey));
      calls.push((value) => facade.verify(signature, value, publicKey));
      calls.push((value) => facade.verify(signature, message, value));
    }
  }
  for (const value of malformed) {
    for (const call of calls) assert.throws(() => call(value), invalidInput);
    // undefined is the supported default for optional BIP-340 auxiliary entropy.
    if (value !== undefined) {
      assert.throws(
        () => ReallyMeBip340Schnorr.sign(new Uint8Array(32), new Uint8Array(32).fill(1), value),
        invalidInput,
      );
    }
  }
});

test("HMAC rejects shape-only tags and ignores overridden iterators", () => {
  for (const [algorithm, length] of [
    ["HMAC-SHA-256", 32],
    ["HMAC-SHA-384", 48],
    ["HMAC-SHA-512", 64],
  ]) {
    const tag = ReallyMeCrypto.authenticate(algorithm, bytes, empty);
    const verify = (...args) => ReallyMeCrypto.verifyMac(algorithm, ...args);
    assert.doesNotThrow(() => verify(tag, bytes, empty));
    assert.throws(() => verify({ length, entries: () => [] }, bytes, empty), invalidInput);
    assert.throws(() => verify(Array.from(tag), bytes, empty), invalidInput);
    tag[0] ^= 1;
    tag.entries = () => [];
    assert.throws(() => verify(tag, bytes, empty), authenticationFailed);
  }
});

test("native byte boundaries preserve cross-realm Uint8Array interoperability", () => {
  const foreignBytes = runInNewContext("new Uint8Array([1, 2, 3])");
  const localBytes = new Uint8Array([1, 2, 3]);
  for (const digest of Object.values(ReallyMeDigest)) {
    assert.deepEqual(digest(foreignBytes), digest(localBytes));
  }
  assert.deepEqual(
    ReallyMeCrypto.authenticate("HMAC-SHA-256", foreignBytes, foreignBytes),
    ReallyMeCrypto.authenticate("HMAC-SHA-256", localBytes, localBytes),
  );
  for (const [facade, length] of keyFacades) {
    const input = runInNewContext("const key = new Uint8Array(length); key[length - 1] = 1; key", { length });
    const expected = facade.derivePublicKey(new Uint8Array(input));
    const imported = facade.deriveKeyPair(input);
    assert.deepEqual(imported.publicKey, expected);
    assert.notEqual(imported.secretKey.buffer, input.buffer);
    input.fill(0);
    assert.deepEqual(facade.derivePublicKey(imported.secretKey), expected);
  }
});

test("typed-array branding cannot be spoofed by element kind or toStringTag", () => {
  const impostor = new Int8Array([1, 2, 3]);
  Object.defineProperty(impostor, Symbol.toStringTag, { value: "Uint8Array" });
  assert.throws(() => ReallyMeDigest.sha256(impostor), invalidInput);
  const foreignWords = runInNewContext("new Uint16Array([1, 2, 3])");
  assert.throws(() => ReallyMeDigest.sha256(foreignWords), invalidInput);
});

test("HMAC compares every byte position without using a caller iterator", () => {
  const expected = ReallyMeCrypto.authenticate("HMAC-SHA-512", bytes, empty);
  for (let position = 0; position < expected.length; position += 1) {
    const changed = new Uint8Array(expected);
    changed[position] ^= 1;
    assert.throws(() => ReallyMeCrypto.verifyMac("HMAC-SHA-512", changed, bytes, empty), authenticationFailed);
  }
});

test("provider capabilities reject absent identifiers and unknown selectors without coercion", () => {
  const { algorithm } = signatureKeyPairToProto("Ed25519", {
    publicKey: new Uint8Array([1]),
    secretKey: new Uint8Array([2]),
  });
  const input = { algorithm, family: CryptoAlgorithmFamily.SIGNATURE, providerNames: ["rust"], usesRust: true };
  for (const [status, wire] of [
    ["supported", CryptoProviderSupportStatus.SUPPORTED],
    ["provider-aware", CryptoProviderSupportStatus.PROVIDER_AWARE],
    ["partial", CryptoProviderSupportStatus.PARTIAL],
    ["unsupported", CryptoProviderSupportStatus.UNSUPPORTED],
  ]) {
    const capability = providerCapabilityToProto({ ...input, status });
    assert.equal(capability.status, wire);
    assert.equal(providerCapabilityFromProto(capability).status, status);
  }
  const hostile = { toString() { assert.fail("status coercion"); } };
  for (const invalid of [
    { algorithm: undefined },
    { algorithm: { algorithm: { case: undefined } } },
    { algorithm: { algorithm: { case: "signature", value: 0 } } },
    { algorithm: { algorithm: { case: "signature", value: 999999 } } },
    { algorithm: { algorithm: { case: "hpkeSuite", value: { kem: 32, kdf: 1, aead: 0 } } } },
    { usesRust: "false" },
    { providerNames: "rust" },
    { providerNames: new Array(2) },
    { providerNames: ["rust", hostile] },
    { family: CryptoAlgorithmFamily.KEM },
    { family: CryptoAlgorithmFamily.PLATFORM_KEY },
    ...[0, -1, 999, "1", hostile].map((family) => ({ family })),
  ]) {
    assert.throws(() => providerCapabilityToProto({ ...input, ...invalid, status: "supported" }), invalidInput);
    assert.throws(() => providerCapabilityFromProto({
      ...input, ...invalid, status: CryptoProviderSupportStatus.SUPPORTED,
    }), invalidInput);
  }
  for (const status of [undefined, null, hostile, "1", "SUPPORTED", 1, "__proto__", "unspecified"]) {
    assert.throws(() => providerCapabilityToProto({ ...input, status }), invalidInput);
  }
  for (const status of [0, -1, 999, "1", hostile]) {
    assert.throws(() => providerCapabilityFromProto({ ...input, status }), invalidInput);
  }
});

test("wire errors enforce the standalone limit and reject unknown fields at both levels", () => {
  // Repeated scalar fields are valid protobuf. The last reason wins, so the
  // larger envelope would be accepted if only the decoded size were checked.
  const padding = Array.from({ length: 509 }, () => [8, 100]).flat();
  const exact = Uint8Array.of(10, 253, 7, ...padding, 8, 199, 1);
  assert.equal(exact.length, 1024);
  assert.equal(cryptoWireErrorFromProtoBytes(exact).reasonCode, 199);
  for (const bytes of [
    Uint8Array.of(10, 254, 7, ...padding, 8, 100, 8, 100),
    Uint8Array.of(10, 2, 8, 100, 32, 1),
    Uint8Array.of(10, 4, 8, 100, 16, 1),
  ]) {
    assert.equal(cryptoWireErrorFromProtoBytes(bytes).reason, CryptoErrorReason.PRIMITIVE_MALFORMED_PROTOBUF);
  }
});

test("wire error encoding validates branch and reason before serialization", () => {
  for (const [branch, reason] of [["primitive", 199], ["provider", 299], ["backend", 399]]) {
    const decoded = cryptoWireErrorFromProtoBytes(cryptoWireErrorToProtoBytes({ branch, reason }));
    assert.deepEqual(decoded, { branch, reason, reasonCode: reason });
  }
  for (const error of [
    { branch: "primitive", reason: 200 },
    { branch: "provider", reason: 0 },
    { branch: "backend", reason: 400 },
    { branch: "unknown", reason: 100 },
    { branch: "primitive", reason: 100, reasonCode: 101 },
    { branch: "primitive", reason: "100" },
    { branch: "primitive", reason: 100.5 },
  ]) {
    assert.throws(() => cryptoWireErrorToProtoBytes(error), invalidInput);
  }
});

test("verification rejects mismatched error branches but preserves a valid malformed-protobuf report", () => {
  const { algorithm } = signatureKeyPairToProto("Ed25519", {
    publicKey: new Uint8Array([1]),
    secretKey: new Uint8Array([2]),
  });
  const result = verificationErrorToProto(algorithm, new ReallyMeCryptoError("invalid-input"));
  const decode = () => verificationResultFromProtoBytes(verificationResultToProtoBytes(result));
  result.error.error.value.reason = CryptoErrorReason.PROVIDER_UNAVAILABLE;
  assert.throws(decode, invalidInput);
  result.error.error.value.reason = CryptoErrorReason.PRIMITIVE_MALFORMED_PROTOBUF;
  assert.equal(decode().error.error.value.reason, CryptoErrorReason.PRIMITIVE_MALFORMED_PROTOBUF);
});

test("Concat KDF clears the completed block and destroys a failing second hash", (context) => {
  const sample = sha256.create();
  const prototype = Object.getPrototypeOf(sample);
  const digest = sample.digest;
  const destroy = sample.destroy;
  sample.destroy();
  let completed;
  let failed;
  const destroyed = new Set();
  context.mock.method(prototype, "destroy", function () {
    destroyed.add(this);
    return destroy.call(this);
  });
  context.mock.method(prototype, "digest", function () {
    if (completed) {
      failed = this;
      throw new RangeError("provider failure fixture");
    }
    completed = digest.call(this);
    return completed;
  });
  const secret = new Uint8Array([7, 8, 9]);
  const empty = new Uint8Array();
  assert.throws(
    () => ReallyMeJwaConcatKdf.deriveSha256(secret, new Uint8Array([1]), empty, empty, 33),
    (error) => error instanceof ReallyMeCryptoError && error.code === "provider-failure",
  );
  assert.deepEqual(completed, new Uint8Array(32));
  assert.ok(destroyed.has(failed));
  assert.deepEqual(secret, new Uint8Array([7, 8, 9]));
});

test("SDK errors never coerce or retain untrusted JavaScript error codes", () => {
  const hostile = { [Symbol.toPrimitive]() { assert.fail("unexpected coercion"); } };
  for (const code of [hostile, bytes, null, undefined, "__proto__", "arbitrary text", 1]) {
    const error = new ReallyMeCryptoError(code);
    assert.equal(error.code, "invalid-input");
    assert.equal(error.message, "invalid-input");
    assert.equal(Reflect.set(error, "code", hostile), false);
    assert.equal(error.code, "invalid-input");
  }
  for (const code of ["invalid-signature", "authentication-failed", "provider-failure", "unsupported-algorithm"]) {
    const error = new ReallyMeCryptoError(code);
    assert.equal(error.code, code);
    assert.equal(error.message, code);
  }
});

test("PBKDF2 rejects a mismatched digest width before invoking the provider", () => {
  let calls = 0;
  const hash = { outputLen: 64, create() { calls++; assert.fail("unexpected dispatch"); } };
  const derive = bindPbkdf2(hash, 32);
  assert.throws(() => derive(bytes, bytes, 100_000, 32),
    (error) => error instanceof ReallyMeCryptoError && error.code === "provider-failure");
  assert.equal(calls, 0);
});

test("ECDH copies Buffer coordinates and wipes only independent provider storage", () => {
  const failed = (error) => error instanceof ReallyMeCryptoError && error.code === "provider-failure";
  const publicKey = new Uint8Array(33).fill(2);
  const secretKey = new Uint8Array(32).fill(1);
  const fresh = new Uint8Array(32).fill(3);
  let point = Buffer.alloc(65, 7);
  point[0] = 4;
  const api = bindPrimeAgreement({
    getSharedSecret: () => point,
    utils: { randomSecretKey: () => fresh },
    getPublicKey: () => { throw new RangeError(); },
  }, { secret: 32, compressed: 33, shared: 32 });
  const derive = () => api.deriveSharedSecret(publicKey, secretKey);
  assert.deepEqual(derive(), new Uint8Array(32).fill(7));
  assert.deepEqual(point, Buffer.alloc(65));
  for (const length of [64, 65, 66]) {
    point = Buffer.alloc(length, 7);
    assert.throws(derive, failed);
    assert.deepEqual(point, Buffer.alloc(length));
  }
  for (const input of [publicKey, secretKey]) {
    const before = input.slice();
    point = input;
    assert.throws(derive, failed);
    assert.deepEqual(input, before);
  }
  assert.throws(api.generateKeyPair, failed);
  assert.deepEqual(fresh, new Uint8Array(32));
});

test("ECDSA wipes the single message digest even on provider failure", () => {
  const message = new Uint8Array([1, 2, 3]);
  const secret = new Uint8Array(32).fill(2);
  const digest = new Uint8Array(32).fill(4);
  const api = bindPrimeSignature({
    sign: () => { throw new RangeError(); },
  }, Object.assign(() => digest, { outputLen: 32 }), { secret: 32, compressed: 33, uncompressed: 65, derMax: 72 });
  assert.throws(() => api.sign(message, secret), invalidInput);
  assert.deepEqual(digest, new Uint8Array(32));
  assert.deepEqual(message, new Uint8Array([1, 2, 3]));
  assert.deepEqual(secret, new Uint8Array(32).fill(2));
});

test("generated prime curve exports expose only their declared operations", () => {
  const keys = ["generateKeyPair", "deriveKeyPair", "derivePublicKey"];
  const signatures = [...keys, "sign", "verify"];
  const normalization = ["normalizeDerSignatureLowS", "normalizeJoseSignatureLowS"];
  for (const api of [ReallyMeX25519, ReallyMeP256Ecdh, ReallyMeP384Ecdh, ReallyMeP521Ecdh]) {
    assert.deepEqual(Reflect.ownKeys(api).sort(), [...keys, "deriveSharedSecret"].sort());
  }
  for (const api of [ReallyMeEd25519, ReallyMeSecp256k1, ReallyMeP384Ecdsa, ReallyMeP521Ecdsa]) {
    assert.deepEqual(Reflect.ownKeys(api).sort(), [...signatures].sort());
  }
  assert.deepEqual(Reflect.ownKeys(ReallyMeP256Ecdsa).sort(), [...signatures, ...normalization].sort());
});

test("provider capability lists admit only dense arrays and never call an input map", () => {
  const { algorithm } = signatureKeyPairToProto("Ed25519", {
    publicKey: new Uint8Array([1]),
    secretKey: new Uint8Array([2]),
  });
  const item = { algorithm, family: CryptoAlgorithmFamily.SIGNATURE, providerNames: ["rust"], usesRust: true, status: "supported" };
  const map = () => assert.fail("caller-controlled map");
  const source = Object.assign([item], { map });
  const encoded = providerCapabilitySetToProto(source);
  assert.deepEqual(providerCapabilitySetFromProto(Object.assign(encoded, {
    capabilities: Object.assign(encoded.capabilities, { map }),
  })), [item]);
  const inherited = Object.setPrototypeOf(new Array(1), [item]);
  const accessor = Object.defineProperty([], 0, {
    get() { assert.fail("caller-controlled getter"); },
  });
  for (const invalid of [null, undefined, { map }, new Array(2), inherited, accessor, [undefined]]) {
    assert.throws(() => providerCapabilitySetToProto(invalid), invalidInput);
    assert.throws(() => providerCapabilitySetFromProto({ capabilities: invalid }), invalidInput);
    assert.throws(() => providerCapabilityToProto({ ...item, providerNames: invalid }), invalidInput);
  }
  assert.deepEqual(providerCapabilitySetFromProto(providerCapabilitySetToProto([])), []);
});

test("key adapters reject non-byte fields before typed array construction", () => {
  const pair = { publicKey: new Uint8Array([1]), secretKey: new Uint8Array([2]) };
  const wire = signatureKeyPairToProto("Ed25519", pair);
  for (const invalid of [null, undefined, 42, [1], new Uint16Array(2), new Uint8Array(1_048_577)]) {
    for (const field of ["publicKey", "secretKey"]) {
      assert.throws(() => signatureKeyPairToProto("Ed25519", { ...pair, [field]: invalid }), invalidInput);
      assert.throws(() => signatureKeyPairFromProto({ ...wire, [field]: invalid }), invalidInput);
    }
  }
});

test("key adapter wire limit includes framing and never clears borrowed input", () => {
  const maximum = 1_048_576;
  const encode = (secretKey) => signatureKeyPairToProtoBytes("Ed25519", { publicKey: new Uint8Array([1]), secretKey });
  const sample = new Uint8Array(maximum / 2);
  const overhead = encode(sample).length - sample.length;
  const secret = new Uint8Array(maximum - overhead + 1).fill(7);
  const encoded = encode(secret.subarray(1));
  assert.equal(encoded.length, maximum);
  const decoded = signatureKeyPairFromProtoBytes(encoded);
  encoded.fill(0);
  assert.deepEqual(decoded.keyPair.secretKey, secret.subarray(1));
  assert.throws(() => encode(secret), invalidInput);
  assert.ok(secret.every(byte => byte === 7));
});

test("Argon2id rejects invalid profiles and byte ranges before resolving a provider", () => {
  let resolutions = 0;
  const derive = bindArgon2id(() => { resolutions++; return undefined; });
  const secret = new Uint8Array(1);
  const salt = new Uint8Array(16);
  for (const version of [0, 3, 1.5, "1", NaN]) {
    assert.throws(() => derive(version, secret, salt), invalidInput);
  }
  for (const version of [1, 2]) {
    for (const length of [0, 1_048_577]) {
      assert.throws(() => derive(version, new Uint8Array(length), salt), invalidInput);
    }
    for (const length of [15, 33]) {
      assert.throws(() => derive(version, secret, new Uint8Array(length)), invalidInput);
    }
    const disguisedSalt = Object.defineProperty(new Uint8Array(15), "length", { value: 16 });
    assert.throws(() => derive(version, secret, disguisedSalt), invalidInput);
  }
  assert.equal(resolutions, 0);
});

test("identity key generation clears rejected secrets without wiping imported keys", () => {
  for (const widths of [{ secret: 32, publicKey: 32 }, { secret: 32, compressed: 33 }]) {
    for (const getPublicKey of [
      () => { throw new RangeError(); },
      () => new Uint8Array(31),
      secret => secret.subarray(),
    ]) {
      const secret = new Uint8Array(32).fill(7);
      const keys = bindPrimeKeys({ utils: { randomSecretKey: () => secret }, getPublicKey }, widths);
      assert.throws(() => keys.generateKeyPair(), error =>
        error instanceof ReallyMeCryptoError && error.code === "provider-failure");
      assert.deepEqual(secret, new Uint8Array(32));
      const input = new Uint8Array(32).fill(9);
      assert.throws(() => keys.deriveKeyPair(input), ReallyMeCryptoError);
      assert.deepEqual(input, new Uint8Array(32).fill(9));
    }
  }
});

test("verification serializes only the admitted status and selector snapshot", () => {
  const { algorithm } = signatureKeyPairToProto("Ed25519", { publicKey: bytes, secretKey: bytes });
  const result = verificationResultToProto(algorithm, false);
  const original = algorithm.algorithm.value;
  algorithm.algorithm.value = 0;
  assert.equal(result.algorithm.algorithm.value, original);
  let statusReads = 0;
  let selectorReads = 0;
  Object.defineProperty(result, "status", {
    get: () => ++statusReads === 1 ? CryptoVerificationStatus.INVALID : CryptoVerificationStatus.VALID,
  });
  Object.defineProperty(result.algorithm.algorithm, "value", {
    get: () => ++selectorReads === 1 ? original : 0,
  });
  const received = verificationResultFromProtoBytes(verificationResultToProtoBytes(result));
  assert.equal(received.status, CryptoVerificationStatus.INVALID);
  assert.equal(received.algorithm.algorithm.value, original);
  assert.equal(statusReads, 1);
  assert.equal(selectorReads, 1);
});

test("verification snapshots nested errors and rejects unreviewed fields", () => {
  const { algorithm } = signatureKeyPairToProto("Ed25519", { publicKey: bytes, secretKey: bytes });
  const result = verificationErrorToProto(algorithm, new ReallyMeCryptoError("invalid-input"));
  const expected = result.error.error.value.reason;
  let reads = 0;
  Object.defineProperty(result.error.error.value, "reason", {
    get: () => ++reads === 1 ? expected : CryptoErrorReason.PROVIDER_UNAVAILABLE,
  });
  const received = verificationResultFromProtoBytes(verificationResultToProtoBytes(result));
  assert.equal(received.error.error.value.reason, expected);
  assert.equal(reads, 1);
  for (const target of [received, received.algorithm, received.error, received.error.error.value]) {
    target.$unknown = [{ no: 999, wireType: 0, data: Uint8Array.of(1) }];
    assert.throws(() => verificationResultToProtoBytes(received), invalidInput);
    delete target.$unknown;
  }
});

test("JWK validation never invokes caller-owned key slicing methods", () => {
  const noncanonical = new Uint8Array(32).fill(0xff);
  noncanonical[0] = 0xed;
  noncanonical[31] = 0x7f;
  let calls = 0;
  noncanonical.subarray = () => {
    calls += 1;
    return Uint8Array.of(0);
  };
  assert.throws(() => ReallyMeJwk.toJwk("X25519", noncanonical), invalidInput);
  assert.equal(calls, 0);
});

test("fixed-width validation rejects a resize during metadata inspection", () => {
  for (const resized of [1, 33]) {
    const storage = new ArrayBuffer(32, { maxByteLength: 33 });
    const view = new Uint8Array(storage);
    Object.defineProperty(view, "byteOffset", {
      get() {
        storage.resize(resized);
        return 0;
      },
    });
    assert.throws(() => ensureBytes(view, 32), invalidInput);
  }
});

test("HMAC verifies an owned fixed-width tag and leaves the caller's tag intact", () => {
  const key = Uint8Array.of(1, 2, 3);
  const message = Uint8Array.of(4, 5);
  for (const algorithm of ["HMAC-SHA-256", "HMAC-SHA-384", "HMAC-SHA-512"]) {
    const tag = ReallyMeCrypto.authenticate(algorithm, key, message);
    const original = tag.slice();
    let reads = 0;
    Object.defineProperty(tag, "length", { get() {
      reads += 1;
      return original.length;
    } });
    ReallyMeCrypto.verifyMac(algorithm, tag, key, message);
    assert.equal(reads, 1);
    assert.deepEqual(new Uint8Array(tag), original);
    tag[0] ^= 1;
    assert.throws(() => ReallyMeCrypto.verifyMac(algorithm, tag, key, message), authenticationFailed);
    assert.equal(reads, 2);
  }
});

test("capability projections contain errors from record and collection access", () => {
  const { algorithm } = signatureKeyPairToProto("Ed25519", {
    publicKey: new Uint8Array([1]), secretKey: new Uint8Array([2]),
  });
  const input = { algorithm, family: CryptoAlgorithmFamily.SIGNATURE, providerNames: ["rust"], usesRust: true, status: "supported" };
  const wire = providerCapabilityToProto(input);
  for (const failure of [new RangeError("caller"), new ReallyMeCryptoError("provider-failure")]) {
    const fail = () => { throw failure; };
    for (const key of Object.keys(input)) {
      const record = Object.defineProperty({ ...input }, key, { get: fail });
      const message = Object.defineProperty({ ...wire }, key, { get: fail });
      assert.throws(() => providerCapabilityToProto(record), invalidInput);
      assert.throws(() => providerCapabilityFromProto(message), invalidInput);
    }
    assert.throws(() => providerCapabilitySetFromProto({ get capabilities() { return fail(); } }), invalidInput);
    const trapped = new Proxy([input], { getOwnPropertyDescriptor: fail });
    assert.throws(() => providerCapabilitySetToProto(trapped), invalidInput);
    assert.throws(() => providerCapabilityToProto({ ...input, providerNames: trapped }), invalidInput);
  }
});

test("HPKE identifiers snapshot each component and reject gaps in sparse enum values", () => {
  const suite = { kem: 32, kdf: 1, aead: 1 };
  const identifier = value => ({ algorithm: { case: "hpkeSuite", value } });
  for (const field of Object.keys(suite)) {
    let reads = 0;
    const input = Object.defineProperty({ ...suite }, field, {
      get() { return ++reads === 1 ? suite[field] : 0; },
    });
    const result = verificationResultToProto(identifier(input), true);
    assert.equal(result.algorithm.algorithm.value[field], suite[field]);
    assert.equal(reads, 1);
    for (const invalid of [0, 9, "1", NaN]) {
      assert.throws(() => verificationResultToProto(identifier({ ...suite, [field]: invalid }), true), invalidInput);
    }
  }
});

test("capability projections share the generated size budget across all records and names", () => {
  const { algorithm } = signatureKeyPairToProto("Ed25519", {
    publicKey: new Uint8Array([1]), secretKey: new Uint8Array([2]),
  });
  const name = "a".repeat(MAX_CRYPTO_PROTO_MESSAGE_BYTES / 2);
  const item = { algorithm, family: CryptoAlgorithmFamily.SIGNATURE, providerNames: [name], usesRust: true, status: "supported" };
  const wire = providerCapabilityToProto(item);
  assert.deepEqual(providerCapabilityFromProto(wire), item);
  assert.throws(() => providerCapabilityToProto({ ...item, providerNames: [name, name] }), invalidInput);
  assert.throws(() => providerCapabilitySetToProto([item, item]), invalidInput);
  assert.throws(() => providerCapabilitySetFromProto({ capabilities: [wire, wire] }), invalidInput);
  let visited = false;
  const oversized = new Proxy(new Array(MAX_CRYPTO_PROTO_MESSAGE_BYTES + 1), {
    getOwnPropertyDescriptor() { visited = true; throw new RangeError(); },
  });
  assert.throws(() => providerCapabilitySetToProto(oversized), invalidInput);
  assert.throws(() => providerCapabilityToProto({ ...item, providerNames: oversized }), invalidInput);
  assert.equal(visited, false);
});

test("fixed-curve operations reject metadata changes with typed input errors", () => {
  for (const api of [ReallyMeEd25519, ReallyMeSecp256k1, ReallyMeX25519]) {
    const key = new Uint8Array(32).fill(1);
    let reads = 0;
    Object.defineProperty(key, "length", {
      get() {
        if (++reads > 1) throw new RangeError();
        return 32;
      },
    });
    const invoke = api === ReallyMeX25519
      ? () => api.deriveSharedSecret(new Uint8Array(32).fill(9), key)
      : () => api.sign(new Uint8Array(1), key);
    assert.throws(invoke, invalidInput);
  }
});

test("JWKS counts extension names without reading their values", () => {
  const array = Object.assign([], { keys: [] });
  assert.throws(() => ReallyMeJwk.fromJwks(array), invalidInput);
  const set = { keys: [] };
  let reads = 0;
  for (let index = 0; index < 15; index += 1) {
    Object.defineProperty(set, "x-" + index, { enumerable: true, get() { reads += 1; return null; } });
  }
  assert.deepEqual(ReallyMeJwk.fromJwks(set).keys, []);
  assert.equal(reads, 0);
  set.extra = null;
  assert.throws(() => ReallyMeJwk.fromJwks(set), invalidInput);
  assert.equal(reads, 0);
});

test("NIST DER readers use the supplied bytes without invoking array overrides", () => {
  const message = Uint8Array.of(1, 2, 3);
  for (const [api, width] of [
    [ReallyMeP256Ecdsa, 32],
    [ReallyMeP384Ecdsa, 48],
    [ReallyMeP521Ecdsa, 66],
  ]) {
    const key = new Uint8Array(width);
    key[width - 1] = 1;
    const publicKey = api.derivePublicKey(key);
    const signature = api.sign(message, key);
    const original = new Uint8Array(signature);
    let calls = 0;
    const override = () => { calls += 1; throw new RangeError(); };
    Object.assign(signature, { slice: override, subarray: override, [Symbol.iterator]: override });
    api.verify(signature, message, publicKey);
    if (api === ReallyMeP256Ecdsa) {
      assert.deepEqual(api.normalizeDerSignatureLowS(signature), api.normalizeDerSignatureLowS(original));
    }
    assert.equal(calls, 0);
    assert.deepEqual(new Uint8Array(signature), original);
    assert.throws(() => api.verify(Uint8Array.of(0x30, 6, 2, 1, 0, 2, 1, 1), message, publicKey), invalidInput);
  }
});

test("P-256 distinguishes an out-of-group signature from malformed DER", () => {
  const key = new Uint8Array(32);
  key[31] = 1;
  const publicKey = ReallyMeP256Ecdsa.derivePublicKey(key);
  const signature = Buffer.from(
    "3026020101022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    "hex",
  );
  assert.throws(
    () => ReallyMeP256Ecdsa.verify(signature, Uint8Array.of(1), publicKey),
    (error) => error instanceof ReallyMeCryptoError && error.code === "invalid-signature",
  );
  assert.throws(() => ReallyMeP256Ecdsa.normalizeDerSignatureLowS(signature), invalidInput);
});

test("ECDSA rejects aliased digests and signatures without clearing caller storage", () => {
  const message = new Uint8Array(32).fill(1);
  const key = new Uint8Array(32).fill(2);
  const widths = { secret: 32, compressed: 33, uncompressed: 65, derMax: 72 };
  const failed = (error) => error instanceof ReallyMeCryptoError && error.code === "provider-failure";
  for (const input of [message, key]) {
    const hash = Object.assign(() => input.subarray(), { outputLen: 32 });
    const badHash = bindPrimeSignature({ sign: () => assert.fail("aliased digest reached sign") }, hash, widths);
    assert.throws(() => badHash.sign(message, key), failed);
    const digest = new Uint8Array(32).fill(3);
    const independent = Object.assign(() => digest, { outputLen: 32 });
    const badOutput = bindPrimeSignature({ sign: () => input.subarray(1) }, independent, widths);
    assert.throws(() => badOutput.sign(message, key), failed);
    assert.deepEqual(digest, new Uint8Array(32));
    assert.deepEqual(message, new Uint8Array(32).fill(1));
    assert.deepEqual(key, new Uint8Array(32).fill(2));
  }
});

test("ECDSA verifies the public key snapshot admitted before hashing", () => {
  const key = new Uint8Array(33).fill(2);
  const digest = new Uint8Array(32).fill(4);
  const hash = Object.assign(() => {
    key.fill(0);
    return digest;
  }, { outputLen: 32 });
  let admitted;
  const api = bindPrimeSignature({
    Point: { fromBytes(value) { admitted = value; } },
    verify(_signature, _digest, publicKey) {
      return publicKey === admitted && publicKey.every(byte => byte === 2);
    },
  }, hash, { secret: 32, compressed: 33, uncompressed: 65, derMax: 72 });
  api.verify(Uint8Array.of(0x30, 6, 2, 1, 1, 2, 1, 1), Uint8Array.of(1), key);
  assert.notEqual(admitted.buffer, key.buffer);
  assert.deepEqual(digest, new Uint8Array(32));
});

test("Concat KDF uses one cleared snapshot for all output blocks", (context) => {
  const secret = Uint8Array.of(7, 8, 9);
  const algorithm = Uint8Array.of(1);
  const empty = new Uint8Array();
  const derive = () => ReallyMeJwaConcatKdf.deriveSha256(secret, algorithm, empty, empty, 65);
  const expected = derive();
  const sample = sha256.create();
  const prototype = Object.getPrototypeOf(sample);
  const update = sample.update;
  sample.destroy();
  const snapshots = [];
  let reads = 0;
  Object.defineProperty(algorithm, "length", { get() { return ++reads; } });
  context.mock.method(prototype, "update", function (input) {
    if (input.length === 3) {
      snapshots.push(input);
      secret.fill(0);
    }
    return update.call(this, input);
  });
  assert.deepEqual(derive(), expected);
  assert.equal(reads, 1);
  assert.equal(snapshots.length, 3);
  for (const snapshot of snapshots) {
    assert.notEqual(snapshot.buffer, secret.buffer);
    assert.equal(snapshot, snapshots[0]);
    assert.deepEqual(snapshot, new Uint8Array(3));
  }
});

test("Concat KDF clears the secret copy if a later field fails admission", (context) => {
  const secret = Uint8Array.of(7, 8, 9);
  const empty = new Uint8Array();
  const set = Uint8Array.prototype.set;
  let owned;
  context.mock.method(Uint8Array.prototype, "set", function (input, offset) {
    if (input === secret) owned = this;
    return set.call(this, input, offset);
  });
  assert.throws(() => ReallyMeJwaConcatKdf.deriveSha256(secret, empty, empty, empty, 32), invalidInput);
  assert.deepEqual(owned, new Uint8Array(3));
  assert.deepEqual(secret, Uint8Array.of(7, 8, 9));
});
