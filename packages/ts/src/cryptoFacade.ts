// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ReallyMeCryptoError } from "./errors.js";
import { requireTrustedReallyMeWasmProvider } from "./wasmProvider.js";
import type { ReallyMeWasmProvider } from "./gen/wasmProviderBindings.js";

// An inherited provider must never select a backend for an isolated facade.
// Inspect the descriptor once without running an untrusted configuration getter.
function readProvider(providers: unknown): ReallyMeWasmProvider | undefined {
  try {
    if (typeof providers === "object" && providers !== null && !Array.isArray(providers)) {
      const property = Object.getOwnPropertyDescriptor(providers, "wasmProvider");
      if (property === undefined && !("wasmProvider" in providers)) return undefined;
      if (property && Object.hasOwn(property, "value")) {
        const configuredProvider: unknown = property.value;
        return configuredProvider === undefined ? undefined : requireTrustedReallyMeWasmProvider(configuredProvider);
      }
    }
  } catch {
    // Proxy traps and provider admission failures share one fixed diagnostic.
  }
  throw new ReallyMeCryptoError("provider-failure");
}

export function configuredProviderResolver(providers: unknown): () => ReallyMeWasmProvider {
  const provider = readProvider(providers);
  return () => {
    if (provider === undefined) throw new ReallyMeCryptoError("provider-failure");
    return provider;
  };
}
