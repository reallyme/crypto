// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToNumberLE } from "@noble/curves/utils.js";
import { sha512 } from "@noble/hashes/sha2.js";
import {
  ED25519_SECRET_KEY_LENGTH,
  ED25519_PUBLIC_KEY_LENGTH,
  ED25519_SIGNATURE_LENGTH,
} from "./gen/curveWidths.js";
import { ReallyMeCryptoError } from "./errors.js";
import type { ReallyMeEd25519 } from "./gen/identityProviders.js";
import { bestEffortClear, ensureByteArray, ensureBytes, readIndependentProviderBytes } from "./validateBytes.js";

/**
 * Ed25519 signatures backed by @noble/curves — the same pinned implementation
 * the TypeScript conformance lane proves vectors against.
 *
 * The workspace contract uses the plain Ed25519 variant: callers pass the full
 * message, the provider signs that message directly, and signatures are the
 * 64-byte RFC 8032 encoding. Ed25519 is deterministic, so the same key and
 * message must produce the same bytes in every platform lane.
 */
export const ed25519Operations = Object.freeze<Pick<typeof ReallyMeEd25519, "sign" | "verify">>({
  /** Signs the full message using plain deterministic Ed25519. */
  sign(message, secretKey) {
    ensureByteArray(message);
    ensureBytes(secretKey, ED25519_SECRET_KEY_LENGTH);
    let signature: Uint8Array;
    try {
      signature = ed25519.sign(message, secretKey);
    } catch {
      throw new ReallyMeCryptoError("invalid-input");
    }
    return readIndependentProviderBytes(signature, ED25519_SIGNATURE_LENGTH, [message, secretKey]);
  },

  /**
   * Verifies a 64-byte Ed25519 signature against a 32-byte public key.
   *
   * Throws on malformed input shape, undecodable keys, or invalid signatures.
   */
  verify(signature, message, publicKey) {
    ensureBytes(signature, ED25519_SIGNATURE_LENGTH);
    // Snapshot before any other argument can run a getter and resize the view.
    const compact = new Uint8Array(signature);
    ensureByteArray(message);
    ensureBytes(publicKey, ED25519_PUBLIC_KEY_LENGTH);
    // Read fixed-size snapshots once. Caller-defined slice methods must never
    // select different bytes for point admission and challenge computation.
    try {
      const key = new Uint8Array(publicKey);
      const point = ed25519.Point.fromBytes(key, false);
      const rBytes = compact.subarray(0, ED25519_PUBLIC_KEY_LENGTH);
      const rPoint = ed25519.Point.fromBytes(rBytes, false);
      const scalar = bytesToNumberLE(compact.subarray(ED25519_PUBLIC_KEY_LENGTH));
      const order = ed25519.Point.Fn.ORDER;
      if (
        scalar >= order ||
        !point.isTorsionFree() ||
        !rPoint.isTorsionFree() ||
        point.isSmallOrder() ||
        rPoint.isSmallOrder()
      ) {
        throw new ReallyMeCryptoError("invalid-signature");
      }
      // Noble's ordinary verify uses a cofactored equation. Rust's verify_strict
      // compares the full Edwards equation, including any torsion component.
      const challenge = challengeScalar(rBytes, key, message, order);
      if (!ed25519.Point.BASE.multiplyUnsafe(scalar).equals(rPoint.add(point.multiplyUnsafe(challenge)))) {
        throw new ReallyMeCryptoError("invalid-signature");
      }
    } catch {
      throw new ReallyMeCryptoError("invalid-signature");
    }
  },
});

// Stream the transcript so verification never allocates a second message.
function challengeScalar(r: Uint8Array, key: Uint8Array, message: Uint8Array, order: bigint): bigint {
  const hash = sha512.create();
  const digest = new Uint8Array(sha512.outputLen);
  try {
    hash.update(r).update(key).update(message).digestInto(digest);
    return bytesToNumberLE(digest) % order;
  } finally {
    hash.destroy();
    bestEffortClear(digest);
  }
}
