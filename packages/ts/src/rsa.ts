// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { MAX_CRYPTO_PROTO_MESSAGE_BYTES } from "./gen/wireLimits.js";
import { rsaDerEncodings, type ReallyMeRsaPublicKeyDerEncoding } from "./gen/operations.js";
import type { ReallyMeCryptoFacade } from "./gen/operations.js";
import { ReallyMeCryptoError } from "./errors.js";
import {
  ensureByteArray,
  ensureByteArrayAtMost,
} from "./validateBytes.js";
import type { ReallyMeWasmProvider } from "./wasmProvider.js";

import {
  RSA_PUBLIC_KEY_DER_MAX_LENGTH,
  RSA_SIGNATURE_MAX_LENGTH,
  rsaSuite,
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

export const verifyRsa = (
  resolve: () => ReallyMeWasmProvider,
  ...[algorithm, signature, message, publicKeyDer, publicKeyEncoding]: Parameters<ReallyMeCryptoFacade["verifyRsa"]>
): void => {
  const suite = rsaSuite(algorithm);

  validateBytes(publicKeyDer, RSA_PUBLIC_KEY_DER_MAX_LENGTH);
  validateBytes(signature, RSA_SIGNATURE_MAX_LENGTH);
  ensureByteArrayAtMost(message, MAX_CRYPTO_PROTO_MESSAGE_BYTES);
  const encoding = encodingId(publicKeyEncoding);
  if ("hashSuite" in suite) {
    readVoid(
      resolve().rsaVerifyPkcs1v15(
        publicKeyDer,
        encoding,
        suite.hashSuite,
        message,
        signature,
      ),
    );
    return;
  }

  readVoid(
    resolve().rsaVerifyPss(
      publicKeyDer,
      encoding,
      suite.messageHashSuite,
      suite.mgf1HashSuite,
      suite.saltLength,
      message,
      signature,
    ),
  );
};
