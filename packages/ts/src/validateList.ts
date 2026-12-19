// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ReallyMeCryptoError } from "./errors.js";

// Do not delegate validation to an input array's map, iterator or species.
// A sparse entry must fail the same validation as an explicit undefined element.
export function checkedList<T, U>(keys: readonly T[], project: (key: T) => U, maximum = Number.MAX_SAFE_INTEGER): U[] {
  if (!Array.isArray(keys)) throw new ReallyMeCryptoError("invalid-input");
  const count = keys.length;
  if (!Number.isSafeInteger(count) || count < 0 || count > maximum) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const result: U[] = [];
  for (let index = 0; index < count; index += 1) {
    const entry: TypedPropertyDescriptor<T> | undefined = Object.getOwnPropertyDescriptor(keys, index);
    if (entry === undefined || !Object.hasOwn(entry, "value") || entry.value === undefined) {
      throw new ReallyMeCryptoError("invalid-input");
    }
    result.push(project(entry.value));
  }
  return result;
}
