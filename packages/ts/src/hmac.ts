// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import {
  HMAC_MAX_KEY_LENGTH,
  HMAC_SHA256_TAG_LENGTH,
  HMAC_SHA384_TAG_LENGTH,
  HMAC_SHA512_TAG_LENGTH,
} from "./gen/primitiveWidths.js";
import type { ReallyMeMacAlgorithm } from "./gen/algorithms.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { ReallyMeCryptoError } from "./errors.js";
import { ensureByteArray } from "./validateBytes.js";

function provider(algorithm: ReallyMeMacAlgorithm): Readonly<{ hash: typeof sha256 | typeof sha384 | typeof sha512; length: number }> {
  switch (algorithm) {
    case "HMAC-SHA-256":
      return { hash: sha256, length: HMAC_SHA256_TAG_LENGTH };
    case "HMAC-SHA-384":
      return { hash: sha384, length: HMAC_SHA384_TAG_LENGTH };
    case "HMAC-SHA-512":
      return { hash: sha512, length: HMAC_SHA512_TAG_LENGTH };
    default:
      throw new ReallyMeCryptoError("unsupported-algorithm");
  }
}

function authenticate(algorithm: ReallyMeMacAlgorithm, key: Uint8Array, message: Uint8Array): Uint8Array {
  const { hash } = provider(algorithm);
  validateKey(key);
  ensureByteArray(message);
  return hmac(hash, key, message);
}

function verifyMac(algorithm: ReallyMeMacAlgorithm, tag: Uint8Array, key: Uint8Array, message: Uint8Array): void {
  const { hash, length } = provider(algorithm);
  ensureByteArray(tag);
  if (tag.length !== length) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  validateKey(key);
  ensureByteArray(message);
  verifyAndClearExpectedTag(tag, hmac(hash, key, message));
}

export const ReallyMeHmac = Object.freeze({ authenticate, verifyMac });

function validateKey(key: Uint8Array): void {
  ensureByteArray(key);
  if (key.length === 0 || key.length > HMAC_MAX_KEY_LENGTH) {
    throw new ReallyMeCryptoError("invalid-input");
  }
}

function constantTimeEquals(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    const leftByte = left[index];
    const rightByte = right[index];
    if (leftByte === undefined || rightByte === undefined) {
      return false;
    }
    difference |= leftByte ^ rightByte;
  }
  return difference === 0;
}

function verifyAndClearExpectedTag(tag: Uint8Array, expectedTag: Uint8Array): void {
  try {
    if (!constantTimeEquals(tag, expectedTag)) {
      // Verification must fail even when a caller ignores the return value.
      throw new ReallyMeCryptoError("authentication-failed");
    }
  } finally {
    // Noble returns a new typed array. Clear it immediately so verification
    // does not retain key-derived authentication material until a GC cycle.
    expectedTag.fill(0);
  }
}
