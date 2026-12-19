// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { x25519 } from "@noble/curves/ed25519.js";
import {
  X25519_SECRET_KEY_LENGTH,
  X25519_PUBLIC_KEY_LENGTH,
} from "./gen/curveWidths.js";
import { ReallyMeCryptoError } from "./errors.js";
import { ensureByteArray } from "./validateBytes.js";

/**
 * X25519 key agreement backed by @noble/curves — the same pinned
 * implementation the TypeScript conformance lane proves vectors against.
 *
 * The package returns the raw 32-byte Diffie-Hellman output. Higher-level
 * protocols must bind it through their own KDF transcript; this primitive does
 * not apply HKDF implicitly because HPKE, MLS, and ratchets label transcripts
 * differently.
 */
export const x25519Operations = {
  /** Derives the raw 32-byte X25519 shared secret. */
  deriveSharedSecret(publicKey: Uint8Array, secretKey: Uint8Array): Uint8Array {
    ensureByteArray(publicKey);
    ensureByteArray(secretKey);
    if (
      publicKey.length !== X25519_PUBLIC_KEY_LENGTH ||
      secretKey.length !== X25519_SECRET_KEY_LENGTH
    ) {
      throw new ReallyMeCryptoError("invalid-input");
    }
    try {
      const sharedSecret = x25519.getSharedSecret(secretKey, publicKey);
      if (!sharedSecret.some((byte) => byte !== 0)) {
        throw new ReallyMeCryptoError("invalid-input");
      }
      return sharedSecret;
    } catch (error) {
      if (error instanceof ReallyMeCryptoError) {
        throw error;
      }
      throw new ReallyMeCryptoError("invalid-input");
    }
  },
} as const;
