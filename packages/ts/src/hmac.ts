// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { HMAC_MAX_KEY_LENGTH } from "./gen/primitiveWidths.js";
import { selectMacDigest } from "./gen/sha2Providers.js";
import type { SymmetricOperations } from "./gen/operations.js";
import { hmac } from "@noble/hashes/hmac.js";
import { ReallyMeCryptoError } from "./errors.js";
import { bestEffortClear, ensureByteArray, ensureByteArrayInRange, ensureBytes } from "./validateBytes.js";

const authenticate: SymmetricOperations["authenticate"] = (algorithm, key, message) => {
  const hash = selectMacDigest(algorithm);
  validateKey(key);
  ensureByteArray(message);
  try {
    return hmac(hash, key, message);
  } catch {
    throw new ReallyMeCryptoError("provider-failure");
  }
};

const verifyMac: SymmetricOperations["verifyMac"] = (algorithm, tag, key, message) => {
  const hash = selectMacDigest(algorithm);
  ensureBytes(tag, hash.outputLen);
  // The provider and comparison must see a fixed-width tag even if another
  // input shares storage or exposes caller-controlled metadata getters.
  const supplied = new Uint8Array(hash.outputLen);
  try {
    supplied.set(tag);
    validateKey(key);
    ensureByteArray(message);
    let expectedTag: Uint8Array;
    try {
      expectedTag = hmac(hash, key, message);
    } catch {
      throw new ReallyMeCryptoError("provider-failure");
    }
    verifyAndClearExpectedTag(supplied, expectedTag);
  } finally {
    bestEffortClear(supplied);
  }
};

export const ReallyMeHmac = Object.freeze({ authenticate, verifyMac });

function validateKey(key: Uint8Array): void {
  ensureByteArrayInRange(key, 1, HMAC_MAX_KEY_LENGTH);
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
    bestEffortClear(expectedTag);
  }
}
