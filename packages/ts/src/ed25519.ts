// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToNumberLE, concatBytes } from "@noble/curves/utils.js";
import { sha512 } from "@noble/hashes/sha2.js";
import {
  ED25519_SECRET_KEY_LENGTH,
  ED25519_PUBLIC_KEY_LENGTH,
  ED25519_SIGNATURE_LENGTH,
} from "./gen/curveWidths.js";
import { ReallyMeCryptoError } from "./errors.js";
import type { ReallyMeEd25519 } from "./gen/identityProviders.js";
import { ensureByteArray, ensureBytes } from "./validateBytes.js";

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
    try {
      return ed25519.sign(message, secretKey);
    } catch {
      throw new ReallyMeCryptoError("invalid-input");
    }
  },

  /**
   * Verifies a 64-byte Ed25519 signature against a 32-byte public key.
   *
   * Throws on malformed input shape, undecodable keys, or invalid signatures.
   */
  verify(signature, message, publicKey) {
    ensureBytes(signature, ED25519_SIGNATURE_LENGTH);
    ensureByteArray(message);
    ensureBytes(publicKey, ED25519_PUBLIC_KEY_LENGTH);
    let point: ReturnType<typeof ed25519.Point.fromBytes>;
    try {
      point = ed25519.Point.fromBytes(publicKey, false);
    } catch {
      throw new ReallyMeCryptoError("invalid-signature");
    }
    try {
      const rBytes = signature.subarray(0, ED25519_PUBLIC_KEY_LENGTH);
      const rPoint = ed25519.Point.fromBytes(rBytes, false);
      const scalar = bytesToNumberLE(signature.subarray(ED25519_PUBLIC_KEY_LENGTH));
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
      const challenge = bytesToNumberLE(sha512(concatBytes(rBytes, publicKey, message))) % order;
      if (!ed25519.Point.BASE.multiplyUnsafe(scalar).equals(rPoint.add(point.multiplyUnsafe(challenge)))) {
        throw new ReallyMeCryptoError("invalid-signature");
      }
    } catch {
      throw new ReallyMeCryptoError("invalid-signature");
    }
  },
});
