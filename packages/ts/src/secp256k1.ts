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
import { bestEffortClear, ensureByteArray, ensureBytes, readIndependentProviderBytes } from "./validateBytes.js";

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
    const digest = hashMessage(message, [secretKey]);
    try {
      let signature: Uint8Array;
      try {
        signature = secp256k1.sign(digest, secretKey, { lowS: true, prehash: false });
      } catch {
        throw new ReallyMeCryptoError("invalid-input");
      }
      return readIndependentProviderBytes(signature, SECP256K1_SIGNATURE_LENGTH, [digest, secretKey, message]);
    } finally {
      bestEffortClear(digest);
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
    // Snapshot before any other argument can run a getter and resize the view.
    const compact = new Uint8Array(signature);
    ensureByteArray(message);
    ensureBytes(publicKey, SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH);
    let key: Uint8Array;
    try {
      key = new Uint8Array(publicKey);
      secp256k1.Point.fromBytes(key);
    } catch {
      throw new ReallyMeCryptoError("invalid-input");
    }
    const digest = hashMessage(message, [signature, publicKey]);
    let valid: boolean;
    try {
      valid = secp256k1.verify(compact, digest, key, { lowS: true, prehash: false });
    } catch {
      throw new ReallyMeCryptoError("invalid-signature");
    } finally {
      bestEffortClear(digest);
    }
    if (!valid) throw new ReallyMeCryptoError("invalid-signature");
  },
});

function hashMessage(message: Uint8Array, inputs: readonly Uint8Array[]): Uint8Array {
  let digest: Uint8Array;
  try {
    digest = sha256(message);
  } catch {
    throw new ReallyMeCryptoError("invalid-input");
  }
  return readIndependentProviderBytes(digest, sha256.outputLen, [message, ...inputs]);
}
