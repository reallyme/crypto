// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { bestEffortClear as clearContract } from "./gen/managedCleanup.js";
import { ReallyMeCryptoError } from "./errors.js";

// Keep cleanup and backing-store checks independent of later prototype changes.
const fillBytes = Uint8Array.prototype.fill;
const uint8Values = Uint8Array.prototype.values;

// The intrinsic getter reads the typed-array element kind from internal slots.
// instanceof rejects legitimate arrays from other realms, while an object's
// constructor name or own toStringTag can be spoofed.
const typedArrayPrototype: object = Object.getPrototypeOf(Uint8Array.prototype);
const typedArrayTagGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, Symbol.toStringTag)?.get;
const lengthGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "length")?.get;
const bufferGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "buffer")?.get;
const offsetGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteOffset")?.get;

const arrayBufferSize = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength")?.get;

function isByteView(value: unknown): value is Uint8Array {
  return ArrayBuffer.isView(value) && typedArrayTagGetter !== undefined &&
    Reflect.apply(typedArrayTagGetter, value, []) === "Uint8Array";
}

/**
 * Best-effort cleanup for caller-owned managed-runtime byte arrays.
 *
 * This overwrites the supplied `Uint8Array` view in place. It does not and
 * cannot clear copies already made by JavaScript engines, WebAssembly
 * marshalling, snapshots, browser developer tools, or native providers.
 */
export const bestEffortClear: typeof clearContract = (value) => {
  // Call the intrinsic on the actual view. Even a genuine Uint8Array can
  // override fill or expose misleading buffer metadata through accessors.
  if (!isByteView(value)) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  try {
    fillBytes.call(value, 0);
  } catch {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

function validatedLength(value: unknown): number {
  if (!isByteView(value)) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  try {
    // A genuine typed array can still shadow the metadata used by protobuf
    // readers. Compare it with the backing view before passing it on.
    const length: unknown = lengthGetter?.call(value);
    if (typeof length !== "number" ||
        length !== value.byteLength || length !== Reflect.get(value, "length") ||
        bufferGetter?.call(value) !== value.buffer || offsetGetter?.call(value) !== value.byteOffset) {
      throw new ReallyMeCryptoError("invalid-input");
    }
    // Detached views report zero length; validate the backing store before a
    // provider can confuse them with an intentionally empty message.
    uint8Values.call(value);
    // Shadowed metadata getters can resize a length-tracking view. Recheck
    // the intrinsic width after the final caller-controlled property access.
    if (lengthGetter?.call(value) !== length) {
      throw new ReallyMeCryptoError("invalid-input");
    }
    return length;
  } catch {
    throw new ReallyMeCryptoError("invalid-input");
  }
}

export function ensureByteArray(value: unknown): asserts value is Uint8Array {
  validatedLength(value);
}

// Return the checked intrinsic length so callers never need to consult a
// potentially shadowed length property again for alignment or output sizing.
export const ensureByteArrayInRange = (
  value: Uint8Array,
  minimumLength: number,
  maximumLength: number,
): number => {
  const length = validatedLength(value);
  if (length < minimumLength || length > maximumLength) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  return length;
};

export const ensureByteArrayAtMost = (value: Uint8Array, maximumLength: number): number => {
  return ensureByteArrayInRange(value, 0, maximumLength);
};

export const ensureBytes = (value: Uint8Array, expectedLength: number): void => {
  if (validatedLength(value) !== expectedLength) {
    throw new ReallyMeCryptoError("invalid-input");
  }
};

function independentLength(value: Uint8Array, inputs: ReadonlyArray<Uint8Array>): number {
  // Distinct SharedArrayBuffer wrappers can alias the same storage. Require
  // ordinary buffers before relying on identity to authorize cleanup.
  try {
    const buffer: unknown = bufferGetter?.call(value);
    if (arrayBufferSize === undefined || inputs.some((view) => buffer === bufferGetter?.call(view))) {
      throw new ReallyMeCryptoError("provider-failure");
    }
    Reflect.apply(arrayBufferSize, buffer, []);
    // Only after excluding shared and caller-owned storage is it safe to
    // clear malformed output, including views with forged length metadata.
    try {
      return validatedLength(value);
    } catch {
      bestEffortClear(value);
      throw new ReallyMeCryptoError("provider-failure");
    }
  } catch {
    throw new ReallyMeCryptoError("provider-failure");
  }
}

const readProviderByteArrayProperty = (
  value: unknown,
  propertyName: string,
): unknown => {
  if (typeof value !== "object" || value === null) {
    throw new ReallyMeCryptoError("provider-failure");
  }

  let property: unknown;
  try {
    property = Reflect.get(value, propertyName);
  } catch (_error: unknown) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return property;
};

export const readIndependentByteArrayProperty = (
  value: unknown,
  propertyName: string,
  expectedLength: number,
  disallowedViews: ReadonlyArray<Uint8Array>,
): Uint8Array => {
  const property = readProviderByteArrayProperty(value, propertyName);
  return readIndependentProviderBytes(property, expectedLength, disallowedViews);
};

export const readIndependentProviderBytes = (
  value: unknown,
  expectedLength: number,
  disallowedViews: ReadonlyArray<Uint8Array>,
): Uint8Array => {
  return readIndependentProviderBytesInRange(
    value,
    expectedLength,
    expectedLength,
    disallowedViews,
  );
};

export const readIndependentProviderBytesInRange = (
  value: unknown,
  minimumLength: number,
  maximumLength: number,
  disallowedViews: ReadonlyArray<Uint8Array>,
): Uint8Array => {
  if (!isByteView(value)) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  // Provider-owned secret outputs are cleared on malformed length, but only
  // after proving the provider did not hand back a caller-owned buffer.
  const length = independentLength(value, disallowedViews);
  if (length < minimumLength || length > maximumLength) {
    bestEffortClear(value);
    throw new ReallyMeCryptoError("provider-failure");
  }
  return value;
};
