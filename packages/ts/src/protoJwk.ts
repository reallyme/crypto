// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { create } from "@bufbuild/protobuf";
import { ReallyMeCryptoError } from "./errors.js";
import type {
  ReallyMeJwkKey,
} from "./gen/sdk-models.js";
import { jwkAlgorithmFromProto, jwkAlgorithmToProto } from "./gen/jwkIdentifiers.js";
import { findJwkSpec, MAX_JWK_CANONICAL_JCS_LENGTH, type ReallyMeJwkAlgorithm } from "./gen/jwk-contract.js";
import { canonicalJwkKey, ReallyMeJwk } from "./jwk.js";
import {
  ensureByteArrayAtMost,
  ensureBytes,
} from "./validateBytes.js";
import {
  JsonWebKeySchema,
} from "./proto/generated/reallyme/crypto/v1/crypto_pb.js";
import type {
  JsonWebKey,
} from "./proto/generated/reallyme/crypto/v1/crypto_pb.js";

// Reject wrong-width keys before allocating a snapshot or processing JCS.
function ensurePublicKey(algorithm: ReallyMeJwkAlgorithm, bytes: Uint8Array): void {
  const spec = findJwkSpec(algorithm);
  if (spec === undefined) throw new ReallyMeCryptoError("invalid-input");
  ensureBytes(bytes, spec.publicKeyLength);
}

const asciiToBytes = (value: string): Uint8Array => {
  if (value.length > MAX_JWK_CANONICAL_JCS_LENGTH) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const bytes = new Uint8Array(value.length);
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit > 0x7f) {
      throw new ReallyMeCryptoError("invalid-input");
    }
    bytes[index] = codeUnit;
  }
  return bytes;
};

const asciiFromBytes = (value: Uint8Array): string => {
  const characters: string[] = [];
  for (const byte of value) {
    if (byte > 0x7f) {
      throw new ReallyMeCryptoError("invalid-input");
    }
    characters.push(String.fromCharCode(byte));
  }
  return characters.join("");
};

export const withJwkProtoBoundaryErrors = <T>(operation: () => T): T => {
  try {
    return operation();
  } catch (error: unknown) {
    if (error instanceof ReallyMeCryptoError) {
      throw error;
    }
    throw new ReallyMeCryptoError("invalid-input");
  }
};

export const jsonWebKeyToProto = (key: ReallyMeJwkKey): JsonWebKey =>
  withJwkProtoBoundaryErrors(() => {
    const { algorithm, publicKey, jwk } = key;
    ensurePublicKey(algorithm, publicKey);
    const canonical = canonicalJwkKey(jwk);
    // Use the validated snapshot so caller mutation cannot change the
    // identity after the public bytes and JCS have been compared.
    if (
      canonical.key.algorithm !== algorithm ||
      canonical.key.publicKey.length !== publicKey.length ||
      !canonical.key.publicKey.every((byte, index) => byte === publicKey[index])
    ) {
      throw new ReallyMeCryptoError("invalid-input");
    }
    return create(JsonWebKeySchema, {
      algorithm: jwkAlgorithmToProto(algorithm),
      publicKey: canonical.key.publicKey,
      canonicalJcs: asciiToBytes(canonical.jcs),
    });
  });

export const jsonWebKeyFromProto = (value: JsonWebKey): ReallyMeJwkKey =>
  withJwkProtoBoundaryErrors(() => {
    // Read each field once so a hostile message proxy cannot change values
    // between validation and construction.
    const algorithmValue = value.algorithm;
    const sourceKey = value.publicKey;
    const canonicalJcs = value.canonicalJcs;
    const algorithm = algorithmValue === undefined
      ? undefined
      : jwkAlgorithmFromProto(algorithmValue);
    if (algorithm === undefined) {
      throw new ReallyMeCryptoError("invalid-input");
    }
    ensurePublicKey(algorithm, sourceKey);
    ensureByteArrayAtMost(canonicalJcs, MAX_JWK_CANONICAL_JCS_LENGTH);
    // Binary protobuf readers can return subarrays of the input. Validate
    // owned snapshots so reusing the input cannot change a validated identity.
    const publicKey = new Uint8Array(sourceKey);
    const canonicalBytes = new Uint8Array(canonicalJcs);
    const jwk = ReallyMeJwk.toJwk(algorithm, publicKey);
    if (canonicalBytes.length > 0) {
      const expected = ReallyMeJwk.toJcs(jwk);
      if (asciiFromBytes(canonicalBytes) !== expected) {
        throw new ReallyMeCryptoError("invalid-input");
      }
    }
    return { algorithm, publicKey, jwk };
  });
