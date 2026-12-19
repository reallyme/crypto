// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { rsaDerEncodings, type ReallyMeRsaPublicKeyDerEncoding } from "./gen/operations.js";
import type { ReallyMeCryptoFacade } from "./gen/operations.js";
import { ReallyMeCryptoError } from "./errors.js";
import {
  ensureByteArray,
  ensureByteArrayAtMost,
  MAX_CRYPTO_INPUT_LENGTH,
} from "./validateBytes.js";
import { requireReallyMeWasmProvider, requireTrustedReallyMeWasmProvider } from "./wasmProvider.js";
import type { ReallyMeWasmProvider } from "./wasmProvider.js";

import {
  RSA_PUBLIC_KEY_DER_MAX_LENGTH,
  RSA_SIGNATURE_MAX_LENGTH,
  pkcs1v15Suite,
  pssSuite,
} from "./gen/rsaParameters.js";

const validateBytes = (bytes: Uint8Array, maxLength: number): void => {
  ensureByteArray(bytes);
  if (bytes.length === 0 || bytes.length > maxLength) {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

const encodingId = (encoding: ReallyMeRsaPublicKeyDerEncoding): number => {
  if (typeof encoding !== "string" || !Object.hasOwn(rsaDerEncodings, encoding)) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  return rsaDerEncodings[encoding];
};

const readVoid = (value: unknown): void => {
  if (value !== undefined) {
    throw new ReallyMeCryptoError("provider-failure");
  }
};

const verifyWithProvider = (
  provider: ReallyMeWasmProvider,
  ...[algorithm, signature, message, publicKeyDer, publicKeyEncoding]: Parameters<ReallyMeCryptoFacade["verifyRsa"]>
): void => {
  requireTrustedReallyMeWasmProvider(provider);
  validateBytes(publicKeyDer, RSA_PUBLIC_KEY_DER_MAX_LENGTH);
  validateBytes(signature, RSA_SIGNATURE_MAX_LENGTH);
  ensureByteArrayAtMost(message, MAX_CRYPTO_INPUT_LENGTH);
  const encoding = encodingId(publicKeyEncoding);
  const pkcs1 = pkcs1v15Suite(algorithm);
  if (pkcs1 !== undefined) {
    readVoid(
      provider.rsaVerifyPkcs1v15(
        publicKeyDer,
        encoding,
        pkcs1.hashSuite,
        message,
        signature,
      ),
    );
    return;
  }

  const pss = pssSuite(algorithm);
  if (pss !== undefined) {
    readVoid(
      provider.rsaVerifyPss(
        publicKeyDer,
        encoding,
        pss.messageHashSuite,
        pss.mgf1HashSuite,
        pss.saltLength,
        message,
        signature,
      ),
    );
    return;
  }

  throw new ReallyMeCryptoError("unsupported-algorithm");
};

/**
 * RSA signature verification through the ReallyMe Rust WASM provider.
 *
 * RSA is verification-only in this SDK. It exists for X.509, eMRTD passive
 * authentication, and historical document interoperability; no RSA signing
 * API is exposed.
 */
export const ReallyMeRsa = {
  verify(...args: Parameters<ReallyMeCryptoFacade["verifyRsa"]>): void {
    verifyWithProvider(requireReallyMeWasmProvider(), ...args);
  },
  verifyWithProvider,
} as const;
