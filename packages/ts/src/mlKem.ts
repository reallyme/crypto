// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { ReallyMeKemEncapsulation, ReallyMeKemKeyPair } from "./gen/sdk-models.js";
import {
  ensureBytes,
  readIndependentByteArrayProperty,
  readIndependentProviderBytes,
} from "./validateBytes.js";
import {
  ML_KEM_SECRET_KEY_LENGTH,
  ML_KEM_SHARED_SECRET_LENGTH,
} from "./gen/latticeWidths.js";

import type { MlKemSuite } from "./gen/latticeSuites.js";

const readKeyPair = (
  value: unknown,
  suite: MlKemSuite,
  inputs: ReadonlyArray<Uint8Array> = [],
): ReallyMeKemKeyPair => {
  const publicKey = readIndependentByteArrayProperty(
    value,
    "publicKey",
    suite.publicKeyLength,
    inputs,
  );
  const secretKey = readIndependentByteArrayProperty(
    value,
    "secretKey",
    ML_KEM_SECRET_KEY_LENGTH,
    [...inputs, publicKey],
  );
  return { publicKey, secretKey };
};

const readEncapsulation = (
  value: unknown,
  suite: MlKemSuite,
  inputs: ReadonlyArray<Uint8Array>,
): ReallyMeKemEncapsulation => {
  const ciphertext = readIndependentByteArrayProperty(
    value,
    "ciphertext",
    suite.ciphertextLength,
    inputs,
  );
  const sharedSecret = readIndependentByteArrayProperty(
    value,
    "sharedSecret",
    ML_KEM_SHARED_SECRET_LENGTH,
    [...inputs, ciphertext],
  );
  return { ciphertext, sharedSecret };
};

const readSharedSecret = (
  value: unknown,
  inputs: ReadonlyArray<Uint8Array>,
): Uint8Array => {
  return readIndependentProviderBytes(value, ML_KEM_SHARED_SECRET_LENGTH, inputs);
};

export const mlKemOperations = Object.freeze({
  generateKeyPair(suite: MlKemSuite): ReallyMeKemKeyPair {
    return readKeyPair(suite.generateKeyPair(), suite);
  },

  deriveKeyPair(suite: MlKemSuite, secretKey: Uint8Array): ReallyMeKemKeyPair {
    ensureBytes(secretKey, ML_KEM_SECRET_KEY_LENGTH);
    return readKeyPair(suite.deriveKeyPair(secretKey), suite, [secretKey]);
  },

  encapsulate(
    suite: MlKemSuite,
    publicKey: Uint8Array,
  ): ReallyMeKemEncapsulation {
    ensureBytes(publicKey, suite.publicKeyLength);
    return readEncapsulation(suite.encapsulate(publicKey), suite, [publicKey]);
  },

  decapsulate(
    suite: MlKemSuite,
    ciphertext: Uint8Array,
    secretKey: Uint8Array,
  ): Uint8Array {
    ensureBytes(ciphertext, suite.ciphertextLength);
    ensureBytes(secretKey, ML_KEM_SECRET_KEY_LENGTH);
    return readSharedSecret(
      suite.decapsulate(ciphertext, secretKey),
      [ciphertext, secretKey],
    );
  },
});
