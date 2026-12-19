// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { p256 } from "@noble/curves/nist.js";
import {
  P256_ECDSA_COMPACT_SIGNATURE_LENGTH,
  P256_ECDSA_DER_SIGNATURE_MAX_LENGTH,
} from "./gen/curveWidths.js";
import { ReallyMeCryptoError } from "./errors.js";
import { ensureByteArrayAtMost, ensureBytes } from "./validateBytes.js";

// The provider validates both public scalars against the same order used for
// verification. Only the representation changes, never the signed message.
function normalize(signature: Uint8Array, format: "compact" | "der"): Uint8Array {
  try {
    const parsed = p256.Signature.fromBytes(new Uint8Array(signature), format);
    const canonical = parsed.hasHighS()
      ? new p256.Signature(parsed.r, p256.Point.Fn.ORDER - parsed.s)
      : parsed;
    return canonical.toBytes(format);
  } catch {
    throw new ReallyMeCryptoError("invalid-input");
  }
}

export const p256Normalization = {
  /**
   * Returns the canonical low-S form of a canonical DER signature.
   *
   * This is a representation transform for signatures returned by HSMs and
   * platform keystores. It does not verify authenticity; callers must still
   * verify the signature against the exact message that was signed.
   */
  normalizeDerSignatureLowS(signature: Uint8Array): Uint8Array {
    ensureByteArrayAtMost(signature, P256_ECDSA_DER_SIGNATURE_MAX_LENGTH);
    return normalize(signature, "der");
  },

  /** Returns the low-S form of an exact 64-byte JOSE `r || s` signature. */
  normalizeJoseSignatureLowS(signature: Uint8Array): Uint8Array {
    ensureBytes(signature, P256_ECDSA_COMPACT_SIGNATURE_LENGTH);
    return normalize(signature, "compact");
  },
} as const;
