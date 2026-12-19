// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { randomBindings, randomOperations, randomPolicy, randomProducts } from "./generate_random_views.mjs";

const document = sdkDescriptor();

test("new entropy purposes require explicit width and ownership review", () => {
  const changed = structuredClone(document);
  const type = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === "RngOutputKind");
  type.value.push({name: "RNG_OUTPUT_KIND_NEW_SEED", number: 1140});
  for (const render of [randomPolicy, randomBindings, randomOperations, randomProducts]) {
    assert.throws(() => render(changed), /review random output purposes/u);
  }
  // A replacement can keep the number of purposes unchanged.
  type.value = type.value.filter(entry => entry.name !== "RNG_OUTPUT_KIND_ED25519_SEED");
  for (const render of [randomPolicy, randomBindings, randomOperations, randomProducts]) {
    assert.throws(() => render(changed), /review random output purposes/u);
  }
});

test("fixed output generation and the C ABI reject changed purpose or output fields", () => {
  for (const name of ["CryptoRandomBytesResult", "CryptoRandomBytesRequest"]) {
    const changed = structuredClone(document);
    const fields = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === name).field;
    fields[0].typeName = ".reallyme.crypto.v1.HashAlgorithm";
    for (const render of [randomBindings, randomOperations, randomProducts]) {
      assert.throws(() => render(changed), /invalid random output contract/u);
    }
  }
});

test("C and OS fixed entry points exclude secret key and seed generators", () => {
  const allowed = ["GENERIC", "AEAD_NONCE_12", "ARGON2_SALT_16", "ARGON2_SALT_32"];
  assert.deepEqual(randomBindings(document), allowed);
  const source = randomOperations(document).get("random_operations.rs");
  assert.deepEqual([...source.matchAll(/pub fn generate_(\w+)/gu)].map(m => m[1].toUpperCase()), allowed.slice(1));
});

test("material queries bind exact selectors and reject caller policy overrides", () => {
  for (const name of ["CryptoMaterialPolicyQueryRequest", "CryptoRandomFillPolicyQueryRequest"]) {
    const changed = structuredClone(document);
    const fields = changed.file.flatMap(file => file.messageType ?? []).find(item => item.name === name).field;
    fields.push({ ...fields[0], number: 2, name: "override" });
    assert.throws(() => randomOperations(changed), /incompatible native message/u);
    fields.pop();
    fields[0].typeName = ".reallyme.crypto.v1.HashAlgorithm";
    assert.throws(() => randomOperations(changed), /incompatible native message/u);
  }
});
