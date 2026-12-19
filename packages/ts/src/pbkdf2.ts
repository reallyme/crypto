// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import type { sha256, sha512 } from "@noble/hashes/sha2.js";
import { ReallyMeCryptoError } from "./errors.js";
import { ensureByteArray } from "./validateBytes.js";
import {
  PBKDF2_MIN_INPUT_LENGTH,
  PBKDF2_MAX_INPUT_LENGTH,
  PBKDF2_MIN_ITERATIONS,
  PBKDF2_MAX_ITERATIONS,
  PBKDF2_MIN_OUTPUT_LENGTH,
  PBKDF2_MAX_OUTPUT_LENGTH,
  PBKDF2_MAX_HMAC_EVALUATIONS,
} from "./gen/pbkdf2Limits.js";

/**
 * OWASP Password Storage Cheat Sheet minimum iteration counts for deriving a
 * *new* password key.
 * These stronger profile recommendations remain above the enforced public
 * baseline and should be selected when protocol latency budgets permit.
 */
export const PBKDF2_RECOMMENDED_MIN_ITERATIONS_SHA256 = 600_000;
export const PBKDF2_RECOMMENDED_MIN_ITERATIONS_SHA512 = 220_000;

type Derive = (password: Uint8Array, salt: Uint8Array, iterations: number, outputLength: number) => Uint8Array;

export function bindPbkdf2(hash: typeof sha256 | typeof sha512, expectedLength: number): Derive {
  return (password, salt, iterations, outputLength) => {
    const digestLength = hash.outputLen;
    if (digestLength !== expectedLength) throw new ReallyMeCryptoError("provider-failure");
    validate(password, salt, iterations, outputLength, digestLength);
    try {
      return pbkdf2(hash, password, salt, { c: iterations, dkLen: outputLength });
    } catch {
      throw new ReallyMeCryptoError("provider-failure");
    }
  };
}

function validate(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  outputLength: number,
  digestLength: number,
): void {
  ensureByteArray(password);
  ensureByteArray(salt);
  if (
    password.length < PBKDF2_MIN_INPUT_LENGTH ||
    password.length > PBKDF2_MAX_INPUT_LENGTH ||
    salt.length < PBKDF2_MIN_INPUT_LENGTH ||
    salt.length > PBKDF2_MAX_INPUT_LENGTH ||
    !Number.isInteger(iterations) ||
    iterations < PBKDF2_MIN_ITERATIONS ||
    iterations > PBKDF2_MAX_ITERATIONS ||
    !Number.isInteger(outputLength) ||
    outputLength < PBKDF2_MIN_OUTPUT_LENGTH ||
    outputLength > PBKDF2_MAX_OUTPUT_LENGTH
  ) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const blockCount = Math.ceil(outputLength / digestLength);
  const evaluations = iterations * blockCount;
  if (!Number.isSafeInteger(evaluations) || evaluations > PBKDF2_MAX_HMAC_EVALUATIONS) {
    throw new ReallyMeCryptoError("invalid-input");
  }
}
