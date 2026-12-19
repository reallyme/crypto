// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { MAX_CRYPTO_PROTO_MESSAGE_BYTES } from "./gen/wireLimits.js";
import type { ReallyMeSignatureKeyPair } from "./gen/sdk-models.js";
import { ReallyMeCryptoError } from "./errors.js";
import {
  ensureByteArrayAtMost,
  ensureBytes,
  readIndependentProviderBytes,
  readIndependentByteArrayProperty,
} from "./validateBytes.js";
import type { MlDsaSuite, SlhDsaSuite } from "./gen/latticeSuites.js";

type SignatureSuite = MlDsaSuite | SlhDsaSuite;

const readKeyPair = (
  value: unknown,
  suite: SignatureSuite,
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
    suite.secretKeyLength,
    [...inputs, publicKey],
  );
  return { publicKey, secretKey };
};

const readVoid = (value: unknown): void => {
  if (value !== undefined) {
    throw new ReallyMeCryptoError("provider-failure");
  }
};

export const signatureOperations = Object.freeze({
  generateKeyPair(suite: SignatureSuite): ReallyMeSignatureKeyPair {
    return readKeyPair(suite.generateKeyPair(), suite);
  },

  deriveKeyPair(
    suite: MlDsaSuite,
    secretKey: Uint8Array,
  ): ReallyMeSignatureKeyPair {
    ensureBytes(secretKey, suite.secretKeyLength);
    return readKeyPair(suite.deriveKeyPair(secretKey), suite, [secretKey]);
  },

  deriveSlhKeyPair(
    suite: SlhDsaSuite,
    skSeed: Uint8Array,
    skPrf: Uint8Array,
    pkSeed: Uint8Array,
  ): ReallyMeSignatureKeyPair {
    ensureBytes(skSeed, suite.seedLength);
    ensureBytes(skPrf, suite.seedLength);
    ensureBytes(pkSeed, suite.seedLength);
    return readKeyPair(suite.deriveKeyPair(skSeed, skPrf, pkSeed), suite, [skSeed, skPrf, pkSeed]);
  },

  sign(
    suite: SignatureSuite,
    message: Uint8Array,
    secretKey: Uint8Array,
  ): Uint8Array {
    ensureByteArrayAtMost(message, MAX_CRYPTO_PROTO_MESSAGE_BYTES);
    ensureBytes(secretKey, suite.secretKeyLength);
    return readIndependentProviderBytes(
      suite.sign(secretKey, message),
      suite.signatureLength,
      [secretKey, message],
    );
  },

  verify(
    suite: SignatureSuite,
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): void {
    ensureByteArrayAtMost(message, MAX_CRYPTO_PROTO_MESSAGE_BYTES);
    ensureBytes(publicKey, suite.publicKeyLength);
    ensureBytes(signature, suite.signatureLength);
    readVoid(suite.verify(publicKey, message, signature));
  },
});
