// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { sha256 } from "@noble/hashes/sha2.js";
import { ReallyMeCryptoError } from "./errors.js";
import { bestEffortClear } from "./validateBytes.js";

import { JWA_CONCAT_KDF_SHA256_DIGEST_LENGTH } from "./gen/primitiveWidths.js";

export function deriveSha256(
  sharedSecret: Uint8Array,
  algorithmId: Uint8Array,
  partyUInfo: Uint8Array,
  partyVInfo: Uint8Array,
  outputLength: number,
): Uint8Array {
  // Stream each field into the hash. A concatenated block would copy the
  // shared secret and party identifiers once per output block.
  const output = new Uint8Array(outputLength);
  let offset = 0;
  try {
    for (let counter = 1; offset < outputLength; counter += 1) {
      const state = sha256.create();
      try {
        state.update(uint32be(counter));
        state.update(sharedSecret);
        for (const field of [algorithmId, partyUInfo, partyVInfo]) {
          state.update(uint32be(field.length));
          state.update(field);
        }
        state.update(uint32be(outputLength * 8));
        const block = state.digest();
        try {
          if (block.length !== JWA_CONCAT_KDF_SHA256_DIGEST_LENGTH) {
            throw new ReallyMeCryptoError("provider-failure");
          }
          const count = Math.min(block.length, outputLength - offset);
          output.set(block.subarray(0, count), offset);
          offset += count;
        } finally {
          bestEffortClear(block);
        }
      } finally {
        state.destroy();
      }
    }
    return output;
  } catch {
    bestEffortClear(output);
    throw new ReallyMeCryptoError("provider-failure");
  }
}

function uint32be(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const output = new Uint8Array(4);
  output[0] = Math.floor(value / 0x1000000);
  output[1] = Math.floor(value / 0x10000) & 0xff;
  output[2] = Math.floor(value / 0x100) & 0xff;
  output[3] = value & 0xff;
  return output;
}
