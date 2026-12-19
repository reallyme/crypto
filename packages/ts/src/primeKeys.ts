// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { p256 } from "@noble/curves/nist.js";
import { ReallyMeCryptoError } from "./errors.js";
import { bestEffortClear } from "./memory.js";
import { ensureBytes, readIndependentProviderBytes } from "./validateBytes.js";

export function bindPrimeKeys(
  curve: typeof p256,
  widths: Readonly<{ secret: number; compressed: number }>,
) {
  function derivePublicKey(secretKey: Uint8Array): Uint8Array {
    ensureBytes(secretKey, widths.secret);
    let publicKey: Uint8Array;
    try {
      publicKey = curve.getPublicKey(secretKey, true);
    } catch {
      throw new ReallyMeCryptoError("invalid-input");
    }
    return readIndependentProviderBytes(publicKey, widths.compressed, [secretKey]);
  }

  return {
    generateKeyPair() {
      let secretKey: Uint8Array | undefined;
      try {
        secretKey = readIndependentProviderBytes(curve.utils.randomSecretKey(), widths.secret, []);
        return { publicKey: derivePublicKey(secretKey), secretKey };
      } catch {
        if (secretKey !== undefined) bestEffortClear(secretKey);
        throw new ReallyMeCryptoError("provider-failure");
      }
    },

    deriveKeyPair(secretKey: Uint8Array) {
      return { publicKey: derivePublicKey(secretKey), secretKey: new Uint8Array(secretKey) };
    },

    derivePublicKey,
  } as const;
}
