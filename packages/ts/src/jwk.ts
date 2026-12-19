// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { fromJson, toJsonString } from "@bufbuild/protobuf";
import { PublicJwkJsonFieldsSchema } from "./proto/generated/reallyme/crypto/v1/crypto_pb.js";
import { MAX_JWK_MEMBER_COUNT, privateJwkMemberNames, findJwkSpec, type JwkSpec, type ReallyMeJwk, type ReallyMeJwkAlgorithm, jwkNames, makeAkpJwk, makeEcJwk, makeOkpJwk } from "./gen/jwk-contract.js";
import { p256 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  base64urlDecode as codecBase64urlDecodeValue,
  base64urlEncode as codecBase64urlEncodeValue,
  canonicalizeJsonText,
  ReallyMeCodecError,
} from "@reallyme/codec";
import { ReallyMeCryptoError } from "./errors.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import type { ReallyMeJwkKey } from "./gen/sdk-models.js";
import { ensureBytes } from "./validateBytes.js";

const withJwkBoundaryErrors = <T>(operation: () => T): T => {
  try {
    return operation();
  } catch (error: unknown) {
    if (error instanceof ReallyMeCryptoError) {
      throw error;
    }
    throw new ReallyMeCryptoError("invalid-input");
  }
};

const jwkSpec = (name: string): JwkSpec => {
  const spec = findJwkSpec(name);
  if (spec === undefined) {
    throw new ReallyMeCryptoError("unsupported-algorithm");
  }
  return spec;
};

const readString = (value: unknown, name: string): string => {
  if (typeof value !== "object" || value === null) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const descriptor = Object.getOwnPropertyDescriptor(value, name);
  if (
    descriptor === undefined ||
    !Object.hasOwn(descriptor, "value") ||
    typeof descriptor.value !== "string"
  ) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  return descriptor.value;
};

const ensureExactMembers = (
  value: unknown,
  allowedNames: ReadonlyArray<string>,
): void => {
  if (typeof value !== "object" || value === null) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const names = Reflect.ownKeys(value);
  if (names.length > MAX_JWK_MEMBER_COUNT) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  for (const name of names) {
    if (typeof name !== "string" ||
      (!allowedNames.includes(name) && name !== jwkNames.kid && !name.startsWith(jwkNames.extensionPrefix))) {
      throw new ReallyMeCryptoError("invalid-input");
    }
  }
  optionalString(value, jwkNames.kid);
};

const optionalString = (value: unknown, name: string): void => {
  if (typeof value !== "object" || value === null) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const descriptor = Object.getOwnPropertyDescriptor(value, name);
  if (descriptor !== undefined &&
    (!Object.hasOwn(descriptor, "value") || (descriptor.value !== null && typeof descriptor.value !== "string"))) {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

const rejectPrivateKeyMaterial = (value: unknown): void => {
  if (typeof value !== "object" || value === null) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  for (const name of privateJwkMemberNames) {
    if (Reflect.has(value, name)) {
      throw new ReallyMeCryptoError("invalid-input");
    }
  }
};

const optionalStringMatches = (
  value: unknown,
  name: string,
  expected: string,
): void => {
  if (typeof value !== "object" || value === null) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const descriptor = Object.getOwnPropertyDescriptor(value, name);
  if (
    descriptor !== undefined &&
    (!Object.hasOwn(descriptor, "value") || (descriptor.value !== null && descriptor.value !== expected))
  ) {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

function ecCurve(spec: JwkSpec): "P-256" | "secp256k1" {
  if (spec.crv === "P-256" || spec.crv === "secp256k1") return spec.crv;
  throw new ReallyMeCryptoError("unsupported-algorithm");
}

const decompressEc = (
  algorithm: "P-256" | "secp256k1",
  publicKey: Uint8Array,
): Uint8Array => {
  try {
    const point =
      algorithm === "P-256"
        ? p256.Point.fromBytes(publicKey)
        : secp256k1.Point.fromBytes(publicKey);
    const decoded = point.toBytes(false);
    ensureBytes(decoded, 2 * publicKey.length - 1);
    if (decoded[0] !== 4) throw new ReallyMeCryptoError("invalid-input");
    return decoded;
  } catch {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

const compressEc = (
  algorithm: "P-256" | "secp256k1",
  x: Uint8Array,
  y: Uint8Array,
): Uint8Array => {
  const width = jwkSpec(algorithm).publicKeyLength;
  ensureBytes(x, width - 1);
  ensureBytes(y, width - 1);
  const uncompressed = new Uint8Array(2 * width - 1);
  uncompressed[0] = 0x04;
  uncompressed.set(x, 1);
  uncompressed.set(y, width);
  try {
    const point =
      algorithm === "P-256"
        ? p256.Point.fromBytes(uncompressed)
        : secp256k1.Point.fromBytes(uncompressed);
    return point.toBytes(true);
  } catch {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

const mapCodecError = (error: unknown): ReallyMeCryptoError => {
  if (error instanceof ReallyMeCodecError && error.code === "provider-failure") {
    return new ReallyMeCryptoError("provider-failure");
  }
  return new ReallyMeCryptoError("invalid-input");
};

const codecBase64urlEncode = (bytes: Uint8Array): string => {
  try {
    return codecBase64urlEncodeValue(bytes);
  } catch (error: unknown) {
    throw mapCodecError(error);
  }
};

const codecBase64urlDecode = (encoded: string): Uint8Array => {
  try {
    return codecBase64urlDecodeValue(encoded);
  } catch (error: unknown) {
    throw mapCodecError(error);
  }
};

const codecBase64urlDecodeCanonical = (encoded: string, spec: JwkSpec): Uint8Array => {
  if (encoded.length !== spec.encodedMemberLength) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const bytes = codecBase64urlDecode(encoded);
  if (codecBase64urlEncode(bytes) !== encoded) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  return bytes;
};

const canonicalJwkKey = (jwk: ReallyMeJwk): Readonly<{ key: ReallyMeJwkKey; jcs: string }> => {
  const key = jwkProvider.fromJwk(jwk);
  try {
    const fields = fromJson(PublicJwkJsonFieldsSchema, { ...key.jwk });
    return { key, jcs: canonicalizeJsonText(toJsonString(PublicJwkJsonFieldsSchema, fields)) };
  } catch (error: unknown) {
    throw mapCodecError(error);
  }
};

/** Require one canonical prime-subgroup encoding for an Ed25519 identity. */
const validateEd25519PublicKeyIdentity = (publicKey: Uint8Array): void => {
  try {
    const point = ed25519.Point.fromBytes(publicKey, false);
    const canonical = point.toBytes();
    if (
      !point.isTorsionFree() ||
      point.isSmallOrder() ||
      canonical.some((byte, index) => byte !== publicKey[index])
    ) {
      throw new ReallyMeCryptoError("invalid-input");
    }
  } catch {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

const CURVE25519_LOW_ORDER_POINTS: ReadonlyArray<Uint8Array> = [
  new Uint8Array(32),
  new Uint8Array([1, ...new Array<number>(31).fill(0)]),
  new Uint8Array([
    0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
    0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
    0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
    0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
  ]),
  new Uint8Array([
    0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24,
    0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
    0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86,
    0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
  ]),
  new Uint8Array([0xec, ...new Array<number>(30).fill(0xff), 0x7f]),
];

const ML_KEM_MODULUS = 3329;

const bytesEqual = (left: Uint8Array, right: Uint8Array): boolean => {
  if (left.length !== right.length) return false;
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
};

const isCanonicalX25519Identity = (publicKey: Uint8Array): boolean => {
  if (publicKey.length !== 32) return false;
  const highByte = publicKey.at(-1);
  const lowByte = publicKey[0];
  if (highByte === undefined || lowByte === undefined || highByte > 0x7f) {
    return false;
  }
  // RFC 7748 agreement accepts non-canonical u-coordinates. JWK identifiers
  // reject p through 2^255-1 and low-order points so identities are unique and contributory.
  const canonical = highByte !== 0x7f
    || publicKey.subarray(1, -1).some((byte) => byte !== 0xff)
    || lowByte < 0xed;
  if (!canonical) return false;
  if (CURVE25519_LOW_ORDER_POINTS.some((point) => bytesEqual(publicKey, point))) return false;
  return true;
};

const validateMlKemModulus = (ek: Uint8Array): void => {
  const vectorBytes = ek.length - 32;
  if (vectorBytes <= 0 || vectorBytes % 3 !== 0) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  for (let offset = 0; offset < vectorBytes; offset += 3) {
    const b0 = ek[offset] ?? 0;
    const b1 = ek[offset + 1] ?? 0;
    const b2 = ek[offset + 2] ?? 0;
    const t0 = b0 | ((b1 & 0x0f) << 8);
    const t1 = (b1 >> 4) | (b2 << 4);
    if (t0 >= ML_KEM_MODULUS || t1 >= ML_KEM_MODULUS) {
      throw new ReallyMeCryptoError("invalid-input");
    }
  }
};

export const jwkProvider = Object.freeze({
  canonicalJwkKey,
  withJwkBoundaryErrors,

  toJwk(algorithm: ReallyMeJwkAlgorithm, input: Uint8Array): ReallyMeJwk {
    const spec = jwkSpec(algorithm);
    ensureBytes(input, spec.publicKeyLength);
    // Read typed-array storage directly. Caller overrides must never influence
    // point validation or change the bytes passed to the encoder afterwards.
    const publicKey = new Uint8Array(spec.publicKeyLength);
    publicKey.set(input);
    if (algorithm === "Ed25519") {
      validateEd25519PublicKeyIdentity(publicKey);
    }
    if (algorithm === "X25519" && !isCanonicalX25519Identity(publicKey)) {
      throw new ReallyMeCryptoError("invalid-input");
    }
    if (spec.kty === "EC") {
      const ecAlgorithm = ecCurve(spec);
      const uncompressed = decompressEc(ecAlgorithm, publicKey);
      return makeEcJwk(
        spec.alg,
        ecAlgorithm,
        codecBase64urlEncode(uncompressed.subarray(1, spec.publicKeyLength)),
        codecBase64urlEncode(uncompressed.subarray(spec.publicKeyLength)),
      );
    }
    if (spec.kty === "AKP") {
      if (algorithm === "ML-KEM-512" || algorithm === "ML-KEM-768" || algorithm === "ML-KEM-1024") {
        validateMlKemModulus(publicKey);
      } else if (algorithm === "X-Wing-768") {
        validateMlKemModulus(publicKey.subarray(0, 1184));
        if (!isCanonicalX25519Identity(publicKey.subarray(1184))) {
          throw new ReallyMeCryptoError("invalid-input");
        }
      }
      return makeAkpJwk(spec.alg, spec.use, codecBase64urlEncode(publicKey));
    }

    const crv = spec.crv;
    if (crv !== "Ed25519" && crv !== "X25519") {
      throw new ReallyMeCryptoError("unsupported-algorithm");
    }
    return makeOkpJwk(spec.alg, spec.use, crv, codecBase64urlEncode(publicKey));
  },

  fromJwk(value: unknown): ReallyMeJwkKey {
    return withJwkBoundaryErrors(() => {
      rejectPrivateKeyMaterial(value);
      const kty = readString(value, jwkNames.kty);
      const spec = jwkSpec(readString(value, kty === "AKP" ? jwkNames.alg : jwkNames.crv));
      if ((kty === "AKP") !== (spec.kty === "AKP")) {
        throw new ReallyMeCryptoError("unsupported-algorithm");
      }
      if (kty !== spec.kty) {
        throw new ReallyMeCryptoError("invalid-input");
      }

      if (spec.kty === "EC") {
        ensureExactMembers(value, jwkNames.ec);
        optionalStringMatches(value, jwkNames.alg, spec.alg);
        optionalStringMatches(value, jwkNames.usage, spec.use);
        const ecAlgorithm = ecCurve(spec);
        const x = codecBase64urlDecodeCanonical(readString(value, jwkNames.x), spec);
        const y = codecBase64urlDecodeCanonical(readString(value, jwkNames.y), spec);
        const publicKey = compressEc(ecAlgorithm, x, y);
        ensureBytes(publicKey, spec.publicKeyLength);
        const jwk = jwkProvider.toJwk(ecAlgorithm, publicKey);
        return { algorithm: ecAlgorithm, publicKey, jwk };
      }

      if (spec.kty === "OKP") {
        ensureExactMembers(value, jwkNames.okp);
        optionalStringMatches(value, jwkNames.alg, spec.alg);
        optionalStringMatches(value, jwkNames.usage, spec.use);
        const crv = spec.crv;
        if (crv !== "Ed25519" && crv !== "X25519") {
          throw new ReallyMeCryptoError("unsupported-algorithm");
        }
        const publicKey = codecBase64urlDecodeCanonical(readString(value, jwkNames.x), spec);
        ensureBytes(publicKey, spec.publicKeyLength);
        const jwk = jwkProvider.toJwk(crv, publicKey);
        return { algorithm: crv, publicKey, jwk };
      }

      ensureExactMembers(value, jwkNames.akp);
      optionalStringMatches(value, jwkNames.usage, spec.use);
      const publicKey = codecBase64urlDecodeCanonical(readString(value, jwkNames.publicKey), spec);
      ensureBytes(publicKey, spec.publicKeyLength);
      const jwk = jwkProvider.toJwk(spec.name, publicKey);
      return { algorithm: spec.name, publicKey, jwk };
    });
  },
});
