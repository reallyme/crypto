// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { ReallyMeKemEncapsulation, ReallyMeKemKeyPair } from "./gen/sdk-models.js";
import {
  ensureBytes,
  readIndependentByteArrayProperty,
  readIndependentProviderBytes,
} from "./validateBytes.js";
import type { MlKemSuite, XWingSuite } from "./gen/latticeSuites.js";

type KemSuite = MlKemSuite | XWingSuite;

const readKeyPair = (
  value: unknown,
  suite: KemSuite,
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
    suite.secretKeyLength,
    [...inputs, publicKey],
  );
  return { publicKey, secretKey };
};

const readEncapsulation = (
  value: unknown,
  suite: KemSuite,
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
    suite.sharedSecretLength,
    [...inputs, ciphertext],
  );
  return { ciphertext, sharedSecret };
};

export const kemOperations = Object.freeze({
  generateKeyPair(suite: KemSuite): ReallyMeKemKeyPair {
    return readKeyPair(suite.generateKeyPair(), suite);
  },

  deriveKeyPair(suite: KemSuite, secretKey: Uint8Array): ReallyMeKemKeyPair {
    ensureBytes(secretKey, suite.secretKeyLength);
    return readKeyPair(suite.deriveKeyPair(secretKey), suite, [secretKey]);
  },

  encapsulate(
    suite: KemSuite,
    publicKey: Uint8Array,
  ): ReallyMeKemEncapsulation {
    ensureBytes(publicKey, suite.publicKeyLength);
    return readEncapsulation(suite.encapsulate(publicKey), suite, [publicKey]);
  },

  decapsulate(
    suite: KemSuite,
    ciphertext: Uint8Array,
    secretKey: Uint8Array,
  ): Uint8Array {
    ensureBytes(ciphertext, suite.ciphertextLength);
    ensureBytes(secretKey, suite.secretKeyLength);
    return readIndependentProviderBytes(
      suite.decapsulate(ciphertext, secretKey),
      suite.sharedSecretLength,
      [ciphertext, secretKey],
    );
  },
});
