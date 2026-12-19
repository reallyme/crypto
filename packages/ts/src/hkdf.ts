// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { ReallyMeHkdfAlgorithm } from "./gen/algorithms.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { ReallyMeCryptoError } from "./errors.js";
import { ensureByteArray } from "./validateBytes.js";

import {
  HKDF_MIN_INPUT_KEY_MATERIAL_LENGTH,
  HKDF_MAX_INPUT_LENGTH,
  HKDF_MIN_OUTPUT_LENGTH,
  HKDF_MAX_OUTPUT_LENGTH,
} from "./gen/primitiveWidths.js";

function digest(algorithm: ReallyMeHkdfAlgorithm): typeof sha256 | typeof sha384 | typeof sha512 {
  switch (algorithm) {
    case "HKDF-SHA256":
      return sha256;
    case "HKDF-SHA384":
      return sha384;
    case "HKDF-SHA512":
      return sha512;
    default:
      throw new ReallyMeCryptoError("unsupported-algorithm");
  }
}

function deriveHkdf(
  algorithm: ReallyMeHkdfAlgorithm,
  inputKeyMaterial: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  outputLength: number,
): Uint8Array {
  const hash = digest(algorithm);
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
  ensureByteArray(inputKeyMaterial);
  ensureByteArray(salt);
  ensureByteArray(info);
  if (
    inputKeyMaterial.length < HKDF_MIN_INPUT_KEY_MATERIAL_LENGTH ||
    inputKeyMaterial.length > HKDF_MAX_INPUT_LENGTH ||
    salt.length > HKDF_MAX_INPUT_LENGTH ||
    info.length > HKDF_MAX_INPUT_LENGTH ||
    !Number.isInteger(outputLength) ||
    outputLength < HKDF_MIN_OUTPUT_LENGTH ||
    outputLength > HKDF_MAX_OUTPUT_LENGTH
  ) {
    throw new ReallyMeCryptoError("invalid-input");
  }
}
