// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { p256 } from "@noble/curves/nist.js";
import { DER } from "@noble/curves/abstract/weierstrass.js";
import { concatBytes, numberToBytesBE } from "@noble/curves/utils.js";
import { ReallyMeCryptoError } from "./errors.js";
import { bindPrimeKeys } from "./primeKeys.js";
import {
  bestEffortClear,
  ensureByteArray,
  ensureByteArrayAtMost,
  ensureBytes,
  readIndependentProviderBytes,
  readIndependentProviderBytesInRange,
} from "./validateBytes.js";
import { ensureStandardSec1PublicKey } from "./validateSec1PublicKey.js";

// Match the Rust vectors. Hash once and leave low-S conversion to callers
// whose protocol requires it.
const options = { lowS: false, prehash: false } as const;

function encodeEcdsaDerSignature(
  curve: typeof p256,
  digest: Uint8Array,
  secretKey: Uint8Array,
  message: Uint8Array,
  maximum: number,
): Uint8Array {
  let signature: Uint8Array;
  try {
    signature = curve.sign(digest, secretKey, { ...options, format: "der" });
  } catch {
    throw new ReallyMeCryptoError("invalid-input");
  }
  // The shortest sequence contains two one-byte positive INTEGERs.
  const minimumDerLength = 8;
  return readIndependentProviderBytesInRange(signature, minimumDerLength, maximum, [digest, secretKey, message]);
}

function decodeEcdsaDerSignature(signature: Uint8Array, width: number, maximum: number): Uint8Array {
  ensureByteArrayAtMost(signature, maximum);
  // Parse a snapshot so caller-defined subarray methods cannot supply different
  // bytes. DER may add one sign byte. The compact form must fit the exact width.
  const { r, s } = DER.toSig(new Uint8Array(signature), width + 1);
  if (r === 0n || s === 0n) throw new ReallyMeCryptoError("invalid-input");
  // Leave group membership to verify so a well-formed, out-of-range scalar
  // retains the distinct invalid-signature result.
  return concatBytes(numberToBytesBE(r, width), numberToBytesBE(s, width));
}

export function bindPrimeSignature(
  curve: typeof p256,
  hash: ((message: Uint8Array) => Uint8Array) & { readonly outputLen: number },
  widths: Readonly<{ secret: number; compressed: number; uncompressed: number; derMax: number }>,
) {
  function hashMessage(message: Uint8Array, inputs: readonly Uint8Array[]): Uint8Array {
    try {
      return readIndependentProviderBytes(hash(message), hash.outputLen, [message, ...inputs]);
    } catch {
      throw new ReallyMeCryptoError("provider-failure");
    }
  }

  return {
    ...bindPrimeKeys(curve, widths),

    sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
      ensureByteArray(message);
      ensureBytes(secretKey, widths.secret);
      const digest = hashMessage(message, [secretKey]);
      try {
        return encodeEcdsaDerSignature(curve, digest, secretKey, message, widths.derMax);
      } finally {
        bestEffortClear(digest);
      }
    },

    verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): void {
      ensureByteArray(message);
      ensureStandardSec1PublicKey(publicKey, widths.compressed, widths.uncompressed);
      let compact: Uint8Array;
      try {
        curve.Point.fromBytes(publicKey);
        compact = decodeEcdsaDerSignature(signature, widths.secret, widths.derMax);
      } catch {
        throw new ReallyMeCryptoError("invalid-input");
      }
      const digest = hashMessage(message, [signature, publicKey]);
      let valid: boolean;
      try {
        valid = curve.verify(compact, digest, publicKey, options);
      } catch {
        throw new ReallyMeCryptoError("invalid-signature");
      } finally {
        bestEffortClear(digest);
      }
      if (!valid) throw new ReallyMeCryptoError("invalid-signature");
    },
  } as const;
}
