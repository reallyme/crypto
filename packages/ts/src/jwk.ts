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

const isCanonicalX25519Identity = (publicKey: Uint8Array): boolean => {
  const highByte = publicKey.at(-1);
  const lowByte = publicKey[0];
  if (highByte === undefined || lowByte === undefined || highByte > 0x7f) {
    return false;
  }
  // RFC 7748 agreement accepts non-canonical u-coordinates. JWK identifiers
  // reject p through 2^255-1 so one field element has one encoding.
  return highByte !== 0x7f
    || publicKey.subarray(1, -1).some((byte) => byte !== 0xff)
    || lowByte < 0xed;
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
