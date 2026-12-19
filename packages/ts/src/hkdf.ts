// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { ReallyMeHkdfAlgorithm } from "./gen/algorithms.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { selectHkdfDigest } from "./gen/sha2Providers.js";
import { ReallyMeCryptoError } from "./errors.js";
import { ensureByteArrayAtMost, ensureByteArrayInRange } from "./validateBytes.js";

import {
  HKDF_MIN_INPUT_KEY_MATERIAL_LENGTH,
  HKDF_MAX_INPUT_LENGTH,
  HKDF_MIN_OUTPUT_LENGTH,
  HKDF_MAX_OUTPUT_LENGTH,
} from "./gen/primitiveWidths.js";

function deriveHkdf(
  algorithm: ReallyMeHkdfAlgorithm,
  inputKeyMaterial: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  outputLength: number,
): Uint8Array {
  const hash = selectHkdfDigest(algorithm);
  validate(inputKeyMaterial, salt, info, outputLength);
  return hkdf(hash, inputKeyMaterial, salt, info, outputLength);
}

export const ReallyMeHkdf = Object.freeze({ deriveHkdf });

function validate(
  inputKeyMaterial: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  outputLength: number,
): void {
  ensureByteArrayInRange(inputKeyMaterial, HKDF_MIN_INPUT_KEY_MATERIAL_LENGTH, HKDF_MAX_INPUT_LENGTH);
  ensureByteArrayAtMost(salt, HKDF_MAX_INPUT_LENGTH);
  ensureByteArrayAtMost(info, HKDF_MAX_INPUT_LENGTH);
  if (
    !Number.isInteger(outputLength) ||
    outputLength < HKDF_MIN_OUTPUT_LENGTH ||
    outputLength > HKDF_MAX_OUTPUT_LENGTH
  ) {
    throw new ReallyMeCryptoError("invalid-input");
  }
}
