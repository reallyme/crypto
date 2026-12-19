// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type {
  createReallyMeWasmProvider as createContract,
  installReallyMeWasmProvider as installContract,
} from "./gen/cryptoFacade.js";
import { ReallyMeCryptoError } from "./errors.js";
import { bundledWasmFunctions, probeInputs, wasmProbe } from "./gen/bundledWasmFunctions.js";
import { bindWasmProvider, wasmErrorCode } from "./gen/wasmProviderBindings.js";
import type { ReallyMeWasmProvider, WasmArgument, WasmCallable } from "./gen/wasmProviderBindings.js";

export type { ReallyMeWasmProvider } from "./gen/wasmProviderBindings.js";

let installedProvider: ReallyMeWasmProvider | undefined;
const poisonedModules = new WeakSet<object>();
const trustedProviders = new WeakSet<object>();

// Module getters can run arbitrary JavaScript during admission. Capture the
// registry operations before calling them so later prototype changes cannot
// confer trust or permit another call into a trapped instance.
const isPoisoned = poisonedModules.has.bind(poisonedModules);
const quarantine = poisonedModules.add.bind(poisonedModules);
const isRegistered = trustedProviders.has.bind(trustedProviders);
const register = trustedProviders.add.bind(trustedProviders);
const ownDescriptor = Object.getOwnPropertyDescriptor;
const hasOwn = Object.hasOwn;
const freezeProvider = Object.freeze;
const readProperty = Reflect.get;
const expectedExports = Object.entries(bundledWasmFunctions);

const isPrototypeOf = Object.prototype.isPrototypeOf;
const wasmNamespace: unknown = readProperty(globalThis, "WebAssembly");
const wasmRuntimeError: unknown =
  typeof wasmNamespace === "object" && wasmNamespace !== null
    ? readProperty(wasmNamespace, "RuntimeError")
    : undefined;
const wasmRuntimeErrorPrototype: unknown =
  typeof wasmRuntimeError === "function"
    ? readProperty(wasmRuntimeError, "prototype")
    : undefined;

const isWasmRuntimeError = (error: unknown): boolean =>
  typeof wasmRuntimeErrorPrototype === "object" &&
  wasmRuntimeErrorPrototype !== null &&
  typeof error === "object" &&
  error !== null &&
  Reflect.apply(isPrototypeOf, wasmRuntimeErrorPrototype, [error]);

const requireObject = (module: unknown): object => {
  if (typeof module !== "object" || module === null) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return module;
};

// Bundlers may expose named exports through own getters. Never consult an
// inherited export or an inherited value on an accessor descriptor.
function readExport(module: object, name: string): unknown {
  try {
    const descriptor = ownDescriptor(module, name);
    if (descriptor === undefined) return undefined;
    if (hasOwn(descriptor, "value")) return descriptor.value;
    return typeof descriptor.get === "function" ? readProperty(module, name) : undefined;
  } catch {
    throw new ReallyMeCryptoError("provider-failure");
  }
}

const requireFunction = (module: object, name: string): WasmCallable => {
  const candidate = readExport(module, name);
  if (typeof candidate !== "function") {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return (...args: ReadonlyArray<WasmArgument>): unknown => {
    if (isPoisoned(module)) {
      throw new ReallyMeCryptoError("provider-failure");
    }
    try {
      return candidate(...args);
    } catch (error: unknown) {
      if (isWasmRuntimeError(error)) {
        // A trap can leave WASM state inconsistent. All wrappers built from
        // that module fail closed for the remainder of the process.
        quarantine(module);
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
const createReallyMeWasmProvider: typeof createContract = (module) => {
  const providerModule = requireObject(module);
  // Static named imports keep the package-owned glue in the bundler graph.
  // Compare every callable before global installation so a structural copy
  // cannot replace a verification hook with a no-op.
  for (const [name, expected] of expectedExports) {
    if (readExport(providerModule, name) !== expected) {
      throw new ReallyMeCryptoError("provider-failure");
    }
  }
  try {
    // A data-independent call rejects an uninitialized WASM instance before
    // the install-once slot becomes visible to package-global facades.
    requireFunction(bundledWasmFunctions, wasmProbe)(...probeInputs());
  } catch (error: unknown) {
    if (error instanceof ReallyMeCryptoError && error.code === "invalid-input") {
      const provider = freezeProvider(createWasmProviderFromModule(bundledWasmFunctions));
      register(provider);
      return provider;
    }
    throw new ReallyMeCryptoError("provider-failure");
  }
  throw new ReallyMeCryptoError("provider-failure");
};

/** A structural copy cannot be used as an explicit facade provider. */
function isTrustedProvider(value: unknown): value is ReallyMeWasmProvider {
  return typeof value === "object" && value !== null && isRegistered(value);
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
const installReallyMeWasmProvider: typeof installContract = (module) => {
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
