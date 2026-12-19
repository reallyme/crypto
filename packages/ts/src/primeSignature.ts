// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { p256 } from "@noble/curves/nist.js";
import { decodeEcdsaDerSignature, encodeEcdsaDerSignature } from "./encodeEcdsaDer.js";
import { ReallyMeCryptoError } from "./errors.js";
import { bestEffortClear } from "./memory.js";
import { bindPrimeKeys } from "./primeKeys.js";
import { ensureByteArray, ensureBytes } from "./validateBytes.js";
import { ensureStandardSec1PublicKey } from "./validateSec1PublicKey.js";

// Match the Rust vectors. Hash once and leave low-S conversion to callers
// whose protocol requires it.
const options = { lowS: false, prehash: false } as const;

export function bindPrimeSignature(
  curve: typeof p256,
  hash: (message: Uint8Array) => Uint8Array,
  widths: Readonly<{ secret: number; compressed: number; uncompressed: number; derMax: number }>,
) {
  return {
    ...bindPrimeKeys(curve, widths),

    sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
      ensureByteArray(message);
      ensureBytes(secretKey, widths.secret);
      let digest: Uint8Array | undefined;
      try {
        digest = hash(message);
        return encodeEcdsaDerSignature(curve.sign(digest, secretKey, options), widths.secret);
      } catch {
        throw new ReallyMeCryptoError("invalid-input");
      } finally {
        if (digest !== undefined) bestEffortClear(digest);
      }
    },

    verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): void {
      ensureByteArray(signature);
      ensureByteArray(message);
      ensureStandardSec1PublicKey(publicKey, widths.compressed, widths.uncompressed);
      let compact: Uint8Array;
      try {
        curve.Point.fromBytes(publicKey);
        compact = decodeEcdsaDerSignature(signature, widths.secret, widths.derMax);
      } catch {
        throw new ReallyMeCryptoError("invalid-input");
      }
      let digest: Uint8Array | undefined;
      let valid: boolean;
      try {
        digest = hash(message);
        valid = curve.verify(compact, digest, publicKey, options);
      } catch {
        throw new ReallyMeCryptoError("invalid-signature");
      } finally {
        if (digest !== undefined) bestEffortClear(digest);
      }
      if (!valid) throw new ReallyMeCryptoError("invalid-signature");
    },
  } as const;
}
