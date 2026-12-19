// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { ReallyMeCryptoFacade } from "./gen/operations.js";
import { createReallyMeAsymmetricFacade } from "./cryptoFacadeAsymmetric.js";
import { createReallyMeSymmetricFacade } from "./cryptoFacadeSymmetric.js";
import { ReallyMeCryptoError } from "./errors.js";
import { requireReallyMeWasmProvider, requireTrustedReallyMeWasmProvider } from "./wasmProvider.js";
import type { ReallyMeWasmProvider } from "./wasmProvider.js";

export type {
  ReallyMeSignatureKeyPair,
  ReallyMeKemKeyPair,
  ReallyMeKeyAgreementKeyPair,
  ReallyMeKemEncapsulation,
  ReallyMeHpkeSealedMessage,
} from "./gen/sdk-models.js";

export type ReallyMeCryptoProviders = Readonly<{
  wasmProvider?: ReallyMeWasmProvider;
}>;

/**
 * Generic package facade. Algorithm-specific objects remain available for
 * callers that want direct provider access; this facade gives consumers a
 * stable typed route and rejects algorithm/operation combinations that the
 * selected method does not define.
 */
export const createReallyMeCryptoFacade = (
  resolveWasmProvider: () => ReallyMeWasmProvider,
): ReallyMeCryptoFacade => Object.freeze({
  ...createReallyMeSymmetricFacade(resolveWasmProvider),
  ...createReallyMeAsymmetricFacade(resolveWasmProvider),
});

export const createReallyMeCrypto = (
  providers: ReallyMeCryptoProviders = {},
): ReallyMeCryptoFacade => {
  const configuredProvider = providers.wasmProvider;
  const trustedProvider = configuredProvider === undefined
    ? undefined
    : requireTrustedReallyMeWasmProvider(configuredProvider);
  return createReallyMeCryptoFacade(() => {
    if (trustedProvider === undefined) {
      throw new ReallyMeCryptoError("provider-failure");
    }
    return trustedProvider;
  });
};

export const ReallyMeCrypto = createReallyMeCryptoFacade(requireReallyMeWasmProvider);
