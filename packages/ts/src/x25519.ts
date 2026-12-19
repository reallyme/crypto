// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { x25519 } from "@noble/curves/ed25519.js";
import {
  X25519_SECRET_KEY_LENGTH,
  X25519_SHARED_SECRET_LENGTH,
  X25519_PUBLIC_KEY_LENGTH,
} from "./gen/curveWidths.js";
import { ReallyMeCryptoError } from "./errors.js";
import type { ReallyMeX25519 } from "./gen/identityProviders.js";
import { bestEffortClear, ensureBytes, readIndependentProviderBytes } from "./validateBytes.js";

/**
 * X25519 key agreement backed by @noble/curves — the same pinned
 * implementation the TypeScript conformance lane proves vectors against.
 *
 * The package returns the raw 32-byte Diffie-Hellman output. Higher-level
 * protocols must bind it through their own KDF transcript; this primitive does
 * not apply HKDF implicitly because HPKE, MLS, and ratchets label transcripts
 * differently.
 */
export const x25519Operations = Object.freeze<Pick<typeof ReallyMeX25519, "deriveSharedSecret">>({
  /** Derives the raw 32-byte X25519 shared secret. */
  deriveSharedSecret(publicKey, secretKey) {
    ensureBytes(publicKey, X25519_PUBLIC_KEY_LENGTH);
    ensureBytes(secretKey, X25519_SECRET_KEY_LENGTH);
    let output: Uint8Array;
    try {
      output = x25519.getSharedSecret(secretKey, publicKey);
    } catch {
      throw new ReallyMeCryptoError("invalid-input");
    }
    const secret = readIndependentProviderBytes(output, X25519_SHARED_SECRET_LENGTH, [publicKey, secretKey]);
    // Inspect every byte without an early return based on the secret.
    let aggregate = 0;
    for (let index = 0; index < X25519_SHARED_SECRET_LENGTH; index += 1) {
      aggregate |= secret[index] ?? 0;
    }
    if (aggregate === 0) {
      bestEffortClear(secret);
      throw new ReallyMeCryptoError("invalid-input");
    }
    return secret;
  },
});
