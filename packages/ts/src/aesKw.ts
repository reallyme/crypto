// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import {
  AES_KW_BLOCK_LENGTH,
  AES_KW_INTEGRITY_CHECK_LENGTH,
  AES_KW_MIN_KEY_DATA_LENGTH,
  AES_KW_MIN_WRAPPED_KEY_LENGTH,
  AES_KW_MAX_KEY_DATA_LENGTH,
  AES_KW_MAX_WRAPPED_KEY_LENGTH,
} from "./gen/primitiveWidths.js";
import { ReallyMeCryptoError } from "./errors.js";
import {
  ensureByteArray,
  ensureBytes,
  readIndependentProviderBytes,
} from "./validateBytes.js";
import { requireReallyMeWasmProvider } from "./wasmProvider.js";
import type { ReallyMeWasmProvider } from "./wasmProvider.js";
import type { AesKwSuite } from "./gen/keyWrap.js";

const validateKeyDataLength = (length: number): void => {
  if (
    length < AES_KW_MIN_KEY_DATA_LENGTH ||
    length > AES_KW_MAX_KEY_DATA_LENGTH ||
    length % AES_KW_BLOCK_LENGTH !== 0
  ) {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

const validateWrappedKeyLength = (length: number): void => {
  if (
    length < AES_KW_MIN_WRAPPED_KEY_LENGTH ||
    length > AES_KW_MAX_WRAPPED_KEY_LENGTH ||
    length % AES_KW_BLOCK_LENGTH !== 0
  ) {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

export const aesKwOperations = Object.freeze({
  wrap(
    suite: AesKwSuite,
    wrappingKey: Uint8Array,
    keyToWrap: Uint8Array,
    provider?: ReallyMeWasmProvider,
  ): Uint8Array {
    ensureBytes(wrappingKey, suite.length);
    ensureByteArray(keyToWrap);
    validateKeyDataLength(keyToWrap.length);
    const wrap = (provider ?? requireReallyMeWasmProvider())[suite.wrap];
    return readIndependentProviderBytes(
      wrap(wrappingKey, keyToWrap),
      keyToWrap.length + AES_KW_INTEGRITY_CHECK_LENGTH,
      [wrappingKey, keyToWrap],
    );
  },

  unwrap(
    suite: AesKwSuite,
    wrappingKey: Uint8Array,
    wrappedKey: Uint8Array,
    provider?: ReallyMeWasmProvider,
  ): Uint8Array {
    ensureBytes(wrappingKey, suite.length);
    ensureByteArray(wrappedKey);
    validateWrappedKeyLength(wrappedKey.length);
    const unwrap = (provider ?? requireReallyMeWasmProvider())[suite.unwrap];
    return readIndependentProviderBytes(
      unwrap(wrappingKey, wrappedKey),
      wrappedKey.length - AES_KW_INTEGRITY_CHECK_LENGTH,
      [wrappingKey, wrappedKey],
    );
  },
});
