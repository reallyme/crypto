// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { ReallyMeSignatureKeyPair } from "./gen/sdk-models.js";
import { ReallyMeCryptoError } from "./errors.js";
import {
  ensureByteArrayAtMost,
  ensureBytes,
  readIndependentProviderBytes,
  MAX_CRYPTO_INPUT_LENGTH,
  readIndependentByteArrayProperty,
} from "./validateBytes.js";
import {
  ML_DSA_SECRET_KEY_LENGTH,
} from "./gen/latticeWidths.js";

import type { MlDsaSuite } from "./gen/latticeSuites.js";

const readKeyPair = (
  value: unknown,
  suite: MlDsaSuite,
  inputs: ReadonlyArray<Uint8Array> = [],
): ReallyMeSignatureKeyPair => {
  const publicKey = readIndependentByteArrayProperty(
    value,
    "publicKey",
    suite.publicKeyLength,
    inputs,
  );
  const secretKey = readIndependentByteArrayProperty(
    value,
    "secretKey",
    ML_DSA_SECRET_KEY_LENGTH,
    [...inputs, publicKey],
  );
  return { publicKey, secretKey };
};

const readVoid = (value: unknown): void => {
  if (value !== undefined) {
    throw new ReallyMeCryptoError("provider-failure");
  }
};

export const mlDsaOperations = Object.freeze({
  generateKeyPair(suite: MlDsaSuite): ReallyMeSignatureKeyPair {
    return readKeyPair(suite.generateKeyPair(), suite);
  },

  deriveKeyPair(
    suite: MlDsaSuite,
    secretKey: Uint8Array,
  ): ReallyMeSignatureKeyPair {
    ensureBytes(secretKey, ML_DSA_SECRET_KEY_LENGTH);
    return readKeyPair(suite.deriveKeyPair(secretKey), suite, [secretKey]);
  },

  sign(
    suite: MlDsaSuite,
    message: Uint8Array,
    secretKey: Uint8Array,
  ): Uint8Array {
    ensureByteArrayAtMost(message, MAX_CRYPTO_INPUT_LENGTH);
    ensureBytes(secretKey, ML_DSA_SECRET_KEY_LENGTH);
    return readIndependentProviderBytes(
      suite.sign(secretKey, message),
      suite.signatureLength,
      [secretKey, message],
    );
  },

  verify(
    suite: MlDsaSuite,
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): void {
    ensureByteArrayAtMost(message, MAX_CRYPTO_INPUT_LENGTH);
    ensureBytes(publicKey, suite.publicKeyLength);
    ensureBytes(signature, suite.signatureLength);
    readVoid(suite.verify(publicKey, message, signature));
  },
});
