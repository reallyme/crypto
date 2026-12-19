// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { Argon2idKdfVersion } from "./proto/generated/reallyme/crypto/v1/crypto_pb.js";
import {
  ARGON2ID_DERIVED_KEY_LENGTH,
  ARGON2ID_SALT_MIN_LENGTH,
  ARGON2ID_SALT_MAX_LENGTH,
  ARGON2ID_SECRET_MAX_LENGTH,
} from "./gen/primitiveWidths.js";
import { ReallyMeCryptoError } from "./errors.js";
import {
  ensureByteArrayAtMost,
  readIndependentProviderBytes,
} from "./validateBytes.js";
import { requireReallyMeWasmProvider, requireTrustedReallyMeWasmProvider } from "./wasmProvider.js";
import type { ReallyMeWasmProvider } from "./wasmProvider.js";

const validateVersion = (kdfVersion: Argon2idKdfVersion): void => {
  if (
    !Number.isInteger(kdfVersion) ||
    (kdfVersion !== Argon2idKdfVersion.V1 && kdfVersion !== Argon2idKdfVersion.V2)
  ) {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

const validateSecret = (secret: Uint8Array): void => {
  ensureByteArrayAtMost(secret, ARGON2ID_SECRET_MAX_LENGTH);
  if (secret.length === 0) {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

const validateSalt = (salt: Uint8Array): void => {
  ensureByteArrayAtMost(salt, ARGON2ID_SALT_MAX_LENGTH);
  if (salt.length < ARGON2ID_SALT_MIN_LENGTH || salt.length > ARGON2ID_SALT_MAX_LENGTH) {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

const requireDerivedKey = (
  value: unknown,
  inputs: ReadonlyArray<Uint8Array>,
): Uint8Array => {
  return readIndependentProviderBytes(value, ARGON2ID_DERIVED_KEY_LENGTH, inputs);
};

export const ReallyMeArgon2id = {
  deriveKey(kdfVersion: Argon2idKdfVersion, secret: Uint8Array, salt: Uint8Array): Uint8Array {
    validateVersion(kdfVersion);
    validateSecret(secret);
    validateSalt(salt);
    return requireDerivedKey(
      requireReallyMeWasmProvider().argon2idDeriveKey(kdfVersion, secret, salt),
      [secret, salt],
    );
  },

  deriveKeyWithProvider(
    provider: ReallyMeWasmProvider,
    kdfVersion: Argon2idKdfVersion,
    secret: Uint8Array,
    salt: Uint8Array,
  ): Uint8Array {
    requireTrustedReallyMeWasmProvider(provider);
    validateVersion(kdfVersion);
    validateSecret(secret);
    validateSalt(salt);
    return requireDerivedKey(
      provider.argon2idDeriveKey(kdfVersion, secret, salt),
      [secret, salt],
    );
  },
} as const;
