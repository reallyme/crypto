// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { p256 } from "@noble/curves/nist.js";
import { ReallyMeCryptoError } from "./errors.js";
import { bindPrimeKeys } from "./primeKeys.js";
import { bestEffortClear } from "./memory.js";
import { ensureBytes, readIndependentProviderBytes } from "./validateBytes.js";

export function bindPrimeAgreement(
  curve: typeof p256,
  widths: Readonly<{ secret: number; compressed: number; shared: number }>,
) {
  return {
    ...bindPrimeKeys(curve, widths),

    deriveSharedSecret(publicKey: Uint8Array, secretKey: Uint8Array): Uint8Array {
      ensureBytes(publicKey, widths.compressed);
      ensureBytes(secretKey, widths.secret);
      let point: Uint8Array;
      try {
        point = curve.getSharedSecret(secretKey, publicKey, false);
      } catch {
        throw new ReallyMeCryptoError("invalid-input");
      }
      // SEC1 encodes 0x04 || X || Y. Prove exclusive storage before wiping
      // and copy X even for Buffer views, whose slice aliases its input.
      const uncompressed = readIndependentProviderBytes(point, 1 + 2 * widths.shared, [publicKey, secretKey]);
      try {
        if (uncompressed[0] !== 0x04) throw new ReallyMeCryptoError("provider-failure");
        return new Uint8Array(uncompressed.subarray(1, 1 + widths.shared));
      } finally {
        bestEffortClear(uncompressed);
      }
    },
  } as const;
}
