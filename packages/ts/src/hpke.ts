// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { MAX_CRYPTO_PROTO_MESSAGE_BYTES } from "./gen/wireLimits.js";
import type { ReallyMeHpkeSealedMessage } from "./gen/sdk-models.js";
import type { AsymmetricOperations } from "./gen/operations.js";
import { ReallyMeCryptoError } from "./errors.js";
import {
  ensureByteArrayAtMost,
  ensureBytes,
  readIndependentProviderBytes,
  readIndependentByteArrayProperty,
} from "./validateBytes.js";
import type { ReallyMeWasmProvider } from "./wasmProvider.js";
import { HPKE_AEAD_TAG_LENGTH, hpkeSuite, type HpkeSuiteConfig } from "./gen/hpkeParameters.js";

const readSealedMessage = (
  value: unknown,
  suite: HpkeSuiteConfig,
  plaintextLength: number,
  inputs: ReadonlyArray<Uint8Array>,
): ReallyMeHpkeSealedMessage => {
  const encapsulatedKey = readIndependentByteArrayProperty(
    value,
    "encapsulatedKey",
    suite.publicKeyLength,
    inputs,
  );
  const ciphertext = readIndependentByteArrayProperty(
    value,
    "ciphertext",
    plaintextLength + HPKE_AEAD_TAG_LENGTH,
    [...inputs, encapsulatedKey],
  );
  return { encapsulatedKey, ciphertext };
};

export const hpkeOperations = Object.freeze({
  sealHpke(
    resolve: () => ReallyMeWasmProvider,
    failure: "invalid-input" | "unsupported-algorithm",
    ...[suite, recipientPublicKey, info, aad, plaintext]: Parameters<AsymmetricOperations["sealHpke"]>
  ): ReallyMeHpkeSealedMessage {
    const config = hpkeSuite(suite, failure);
    ensureBytes(recipientPublicKey, config.publicKeyLength);
    ensureByteArrayAtMost(info, MAX_CRYPTO_PROTO_MESSAGE_BYTES);
    ensureByteArrayAtMost(aad, MAX_CRYPTO_PROTO_MESSAGE_BYTES);
    ensureByteArrayAtMost(plaintext, MAX_CRYPTO_PROTO_MESSAGE_BYTES);
    return readSealedMessage(
      resolve().hpkeSealBase(
        config.id,
        recipientPublicKey,
        info,
        aad,
        plaintext,
      ),
      config,
      plaintext.length,
      [recipientPublicKey, info, aad, plaintext],
    );
  },

  openHpke(
    resolve: () => ReallyMeWasmProvider,
    failure: "invalid-input" | "unsupported-algorithm",
    ...[suite, recipientSecretKey, encapsulatedKey, info, aad, ciphertext]: Parameters<AsymmetricOperations["openHpke"]>
  ): Uint8Array {
    const config = hpkeSuite(suite, failure);
    ensureBytes(recipientSecretKey, config.privateKeyLength);
    ensureBytes(encapsulatedKey, config.publicKeyLength);
    ensureByteArrayAtMost(info, MAX_CRYPTO_PROTO_MESSAGE_BYTES);
    ensureByteArrayAtMost(aad, MAX_CRYPTO_PROTO_MESSAGE_BYTES);
    ensureByteArrayAtMost(
      ciphertext,
      MAX_CRYPTO_PROTO_MESSAGE_BYTES + HPKE_AEAD_TAG_LENGTH,
    );
    if (ciphertext.length < HPKE_AEAD_TAG_LENGTH) {
      throw new ReallyMeCryptoError("invalid-input");
    }
    return readIndependentProviderBytes(
      resolve().hpkeOpenBase(
        config.id,
        recipientSecretKey,
        encapsulatedKey,
        info,
        aad,
        ciphertext,
      ),
      ciphertext.length - HPKE_AEAD_TAG_LENGTH,
      [recipientSecretKey, encapsulatedKey, info, aad, ciphertext],
    );
  },
});
