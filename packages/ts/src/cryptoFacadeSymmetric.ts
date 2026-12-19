// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { SymmetricOperations } from "./gen/operations.js";
import { ReallyMeAead } from "./aead.js";
import { REALLYME_KEY_WRAP_ALGORITHMS } from "./gen/algorithms.js";
import { ReallyMeAesKw } from "./gen/keyWrap.js";
import { ReallyMeArgon2id } from "./argon2id.js";
import { hash } from "./gen/digest.js";
import { ReallyMeCryptoError } from "./errors.js";
import { ReallyMeHkdf } from "./hkdf.js";
import { ReallyMeHmac } from "./hmac.js";
import { deriveJwaConcatKdfSha256 } from "./gen/jwaConcatKdf.js";
import { bindKmac } from "./gen/kmac.js";
import { bindOperationResponses } from "./gen/operationResponse.js";
import { deriveKey } from "./gen/pbkdf2.js";
import type { ReallyMeWasmProvider } from "./wasmProvider.js";

// Reject unknown selectors before consulting the provider.
const keyWrapAlgorithms = new Set(REALLYME_KEY_WRAP_ALGORITHMS);

export const createReallyMeSymmetricFacade = (
  resolveWasmProvider: () => ReallyMeWasmProvider,
): SymmetricOperations => ({
  ...bindOperationResponses(resolveWasmProvider),
  hash,

  seal(algorithm, key, nonce, aad, plaintext) {
    switch (algorithm) {
      case "AES-128-GCM":
      case "AES-192-GCM":
      case "AES-256-GCM":
      case "AES-256-GCM-SIV":
      case "ChaCha20-Poly1305":
      case "XChaCha20-Poly1305":
        return ReallyMeAead.sealWithProvider(
          resolveWasmProvider(),
          algorithm,
          key,
          nonce,
          aad,
          plaintext,
        );
      default:
        throw new ReallyMeCryptoError("unsupported-algorithm");
    }
  },

  open(algorithm, key, nonce, aad, ciphertextWithTag) {
    switch (algorithm) {
      case "AES-128-GCM":
      case "AES-192-GCM":
      case "AES-256-GCM":
      case "AES-256-GCM-SIV":
      case "ChaCha20-Poly1305":
      case "XChaCha20-Poly1305":
        return ReallyMeAead.openWithProvider(
          resolveWasmProvider(),
          algorithm,
          key,
          nonce,
          aad,
          ciphertextWithTag,
        );
      default:
        throw new ReallyMeCryptoError("unsupported-algorithm");
    }
  },

  authenticate: ReallyMeHmac.authenticate,
  verifyMac: ReallyMeHmac.verifyMac,

  deriveArgon2id(kdfVersion, secret, salt) {
    return ReallyMeArgon2id.deriveKeyWithProvider(
      resolveWasmProvider(),
      kdfVersion,
      secret,
      salt,
    );
  },

  deriveKey,

  deriveHkdf: ReallyMeHkdf.deriveHkdf,

  deriveJwaConcatKdfSha256,

  deriveKmac256: bindKmac(resolveWasmProvider),

  wrapKey(algorithm, wrappingKey, keyToWrap) {
    if (!keyWrapAlgorithms.has(algorithm)) {
      throw new ReallyMeCryptoError("unsupported-algorithm");
    }
    return ReallyMeAesKw.wrapKeyWithProvider(
      algorithm,
      resolveWasmProvider(),
      wrappingKey,
      keyToWrap,
    );
  },

  unwrapKey(algorithm, wrappingKey, wrappedKey) {
    if (!keyWrapAlgorithms.has(algorithm)) {
      throw new ReallyMeCryptoError("unsupported-algorithm");
    }
    return ReallyMeAesKw.unwrapKeyWithProvider(
      algorithm,
      resolveWasmProvider(),
      wrappingKey,
      wrappedKey,
    );
  },
});
