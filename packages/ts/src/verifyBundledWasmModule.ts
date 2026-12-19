// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { bundledWasmFunctions } from "./gen/bundledWasmFunctions.js";

/** Reject any replacement of the package-owned WASM callables before global installation. */
export const verifyBundledWasmModule = (module: object): boolean => {
  try {
    for (const [name, expected] of Object.entries(bundledWasmFunctions)) {
      const descriptor = Object.getOwnPropertyDescriptor(module, name);
      const candidate = descriptor?.get === undefined ? descriptor?.value : Reflect.get(module, name);
      if (candidate !== expected) {
        return false;
      }
    }
  } catch {
    return false;
  }
  return true;
};
