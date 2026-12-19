// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import {
  ensureByteArray,
  readIndependentProviderBytesInRange,
} from "./validateBytes.js";
import { requireTrustedReallyMeWasmProvider } from "./wasmProvider.js";
import type { ReallyMeWasmProvider } from "./wasmProvider.js";
import { MAX_CRYPTO_OPERATION_RESPONSE_BYTES } from "./gen/wireLimits.js";

// Check the input before resolving a provider. The provider is still untrusted
// until its identity is checked, and its result must own independent storage.
export function bindResponse(
  resolve: () => ReallyMeWasmProvider,
  execute: (provider: ReallyMeWasmProvider, request: Uint8Array) => unknown,
): (request: Uint8Array) => Uint8Array {
  return (request) => {
    ensureByteArray(request);
    const provider = resolve();
    requireTrustedReallyMeWasmProvider(provider);
    return readIndependentProviderBytesInRange(
      execute(provider, request),
      1,
      MAX_CRYPTO_OPERATION_RESPONSE_BYTES,
      [request],
    );
  };
}
