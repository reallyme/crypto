// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ReallyMeCryptoError } from "./errors.js";
import { bestEffortClear } from "./memory.js";
import { ensureBytes, readIndependentProviderBytes } from "./validateBytes.js";

export function bindPrimeKeys(
  curve: Readonly<{
    utils: Readonly<{ randomSecretKey: () => Uint8Array }>;
    getPublicKey: (secretKey: Uint8Array, compressed?: boolean) => Uint8Array;
  }>,
  widths: Readonly<{ secret: number; compressed: number } | { secret: number; publicKey: number }>,
) {
  function derivePublicKey(secretKey: Uint8Array): Uint8Array {
    ensureBytes(secretKey, widths.secret);
    let publicKey: Uint8Array;
    try {
      publicKey = "compressed" in widths
        ? curve.getPublicKey(secretKey, true)
        : curve.getPublicKey(secretKey);
    } catch {
      throw new ReallyMeCryptoError("invalid-input");
    }
    const length = "compressed" in widths ? widths.compressed : widths.publicKey;
    return readIndependentProviderBytes(publicKey, length, [secretKey]);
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
