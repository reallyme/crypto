// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  SECP256K1_SECRET_KEY_LENGTH,
  SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH,
  SECP256K1_SIGNATURE_LENGTH,
} from "./gen/curveWidths.js";
import { ReallyMeCryptoError } from "./errors.js";
import type { ReallyMeSecp256k1 } from "./gen/identityProviders.js";
import { ensureByteArray, ensureBytes } from "./validateBytes.js";

/**
 * secp256k1 ECDSA backed by @noble/curves — the same pinned implementation
 * the TypeScript conformance lane proves vectors against.
 *
 * The API follows the workspace secp256k1 contract exactly, so signatures
 * interoperate byte-for-byte with the Rust, Swift, and Kotlin lanes:
 *
 * - Secret keys are 32 bytes; public keys are 33-byte compressed SEC1.
 * - `sign` hashes the full message internally with SHA-256 (callers pass the
 *   message, not a digest), derives the nonce deterministically (RFC 6979),
 *   and emits the 64-byte compact `r ‖ s` form normalized to low-S
 *   (BIP 0062).
 * - `verify` accepts only the 64-byte compact form, rejects the malleated
 *   high-S twin, and throws `invalid-signature` for a well-formed-but-wrong
 *   signature so callers cannot accidentally ignore a failed check.
 */
export const secp256k1Operations = Object.freeze<Pick<typeof ReallyMeSecp256k1, "sign" | "verify">>({
  /**
   * Signs `message` with deterministic (RFC 6979) ECDSA over
   * SHA-256(message), returning the 64-byte compact low-S signature.
   */
  sign(message, secretKey) {
    ensureByteArray(message);
    ensureBytes(secretKey, SECP256K1_SECRET_KEY_LENGTH);
    try {
      // Hash exactly once ourselves; prehash: false stops noble from
      // hashing the digest a second time.
      return secp256k1.sign(sha256(message), secretKey, {
        lowS: true,
        prehash: false,
      });
    } catch {
      throw new ReallyMeCryptoError("invalid-input");
    }
  },

  /**
   * Verifies a 64-byte compact signature over SHA-256(message) against a
   * 33-byte compressed SEC1 public key.
   *
   * Reject malformed inputs and invalid signatures, including high-S twins.
   */
  verify(signature, message, publicKey) {
    ensureBytes(signature, SECP256K1_SIGNATURE_LENGTH);
    ensureByteArray(message);
    ensureBytes(publicKey, SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH);
    try {
      secp256k1.Point.fromBytes(publicKey);
    } catch {
      throw new ReallyMeCryptoError("invalid-input");
    }
    try {
      const valid = secp256k1.verify(signature, sha256(message), publicKey, {
        lowS: true,
        prehash: false,
      });
      if (!valid) {
        throw new ReallyMeCryptoError("invalid-signature");
      }
    } catch {
      throw new ReallyMeCryptoError("invalid-signature");
    }
  },
});
