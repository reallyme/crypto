// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ReallyMeCryptoError } from "./errors.js";
import { bundledWasmFunctions, probeInputs, wasmProbe } from "./gen/bundledWasmFunctions.js";
import { verifyBundledWasmModule } from "./verifyBundledWasmModule.js";
import { bindWasmProvider, wasmErrorCode } from "./gen/wasmProviderBindings.js";
import type { ReallyMeWasmProvider, WasmArgument, WasmCallable } from "./gen/wasmProviderBindings.js";

export type { ReallyMeWasmProvider } from "./gen/wasmProviderBindings.js";

let installedProvider: ReallyMeWasmProvider | undefined;
const poisonedModules = new WeakSet<object>();
const trustedProviders = new WeakSet<object>();

const isWasmRuntimeError = (error: unknown): boolean => {
  const wasm: unknown = Reflect.get(globalThis, "WebAssembly");
  if (typeof wasm !== "object" || wasm === null) {
    return false;
  }
  const runtimeError: unknown = Reflect.get(wasm, "RuntimeError");
  return typeof runtimeError === "function" && error instanceof runtimeError;
};

const requireObject = (module: unknown): object => {
  if (typeof module !== "object" || module === null) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return module;
};

const requireFunction = (module: object, name: string): WasmCallable => {
  let candidate: unknown;
  try {
    const descriptor = Object.getOwnPropertyDescriptor(module, name);
    candidate = descriptor?.get === undefined ? descriptor?.value : Reflect.get(module, name);
  } catch {
    throw new ReallyMeCryptoError("provider-failure");
  }
  if (typeof candidate !== "function") {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return (...args: ReadonlyArray<WasmArgument>): unknown => {
    if (poisonedModules.has(module)) {
      throw new ReallyMeCryptoError("provider-failure");
    }
    try {
      return candidate(...args);
    } catch (error: unknown) {
      if (isWasmRuntimeError(error)) {
        // A trap can leave WASM state inconsistent. All wrappers built from
        // that module fail closed for the remainder of the process.
        poisonedModules.add(module);
      }
      throw new ReallyMeCryptoError(wasmErrorCode(error));
    }
  };
};

/** Bind callables after the caller establishes module ownership; tests exercise this boundary directly. */
export const createWasmProviderFromModule = (module: unknown): ReallyMeWasmProvider => {
  const providerModule = requireObject(module);
  return bindWasmProvider((name) => requireFunction(providerModule, name));
};

/** Build a provider only from the package-owned and initialized WASM module. */
const createReallyMeWasmProvider = (module: unknown): ReallyMeWasmProvider => {
  const providerModule = requireObject(module);
  // Static named imports keep the package-owned glue in the bundler graph.
  // Compare every callable before global installation so a structural copy
  // cannot replace a verification hook with a no-op.
  if (!verifyBundledWasmModule(providerModule)) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  try {
    // A data-independent call rejects an uninitialized WASM instance before
    // the install-once slot becomes visible to package-global facades.
    requireFunction(bundledWasmFunctions, wasmProbe)(...probeInputs());
  } catch (error: unknown) {
    if (error instanceof ReallyMeCryptoError && error.code === "invalid-input") {
      const provider = Object.freeze(createWasmProviderFromModule(bundledWasmFunctions));
      trustedProviders.add(provider);
      return provider;
    }
    throw new ReallyMeCryptoError("provider-failure");
  }
  throw new ReallyMeCryptoError("provider-failure");
};

/** A structural copy cannot be used as an explicit facade provider. */
function isTrustedProvider(value: unknown): value is ReallyMeWasmProvider {
  return typeof value === "object" && value !== null && trustedProviders.has(value);
}

export const requireTrustedReallyMeWasmProvider = (provider: unknown): ReallyMeWasmProvider => {
  if (!isTrustedProvider(provider)) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return provider;
};

// Descriptor traps and module getters can call back into installation before
// validation finishes. Reserve the slot without exposing a partial provider.
let installing = false;
const installReallyMeWasmProvider = (module: unknown): void => {
  if (installedProvider !== undefined || installing) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  installing = true;
  try {
    installedProvider = createReallyMeWasmProvider(module);
  } finally {
    installing = false;
  }
};

export const wasmHost = Object.freeze({ createReallyMeWasmProvider, installReallyMeWasmProvider });

export const requireReallyMeWasmProvider = (): ReallyMeWasmProvider => {
  if (installedProvider === undefined) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return installedProvider;
};
