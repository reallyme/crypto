// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { responseAdmission } from "./generate_wire_limits.mjs";

const document = sdkDescriptor();
const message = (schema, name) => schema.file.flatMap(file => file.messageType ?? []).find(type => type.name === name);

test("result admission rejects changed branch ownership, tags and verification types", () => {
  for (const change of [{number: 99}, {oneofIndex: 1}, {typeName: ".reallyme.crypto.v1.CryptoHashResult"}]) {
    const schema = structuredClone(document);
    const result = message(schema, "CryptoOperationResult");
    Object.assign(result.field.find(field => field.name === "rsa_verify"), change);
    assert.throws(() => responseAdmission(schema), /invalid (result branch|verification result)/u);
  }
  const schema = structuredClone(document);
  message(schema, "CryptoOperationResult").field.pop();
  assert.throws(() => responseAdmission(schema), /unpaired operation results/u);
});

test("result admission validates a new verification result even without a verify suffix", () => {
  const schema = structuredClone(document);
  for (const name of ["CryptoOperationRequest", "CryptoOperationResult"]) {
    const {field} = message(schema, name);
    field.push({...field.find(item => item.name === "mac_verify"), name: "check_tag", number: 99});
  }
  assert.match(responseAdmission(schema), /CryptoOperationResultBranch::CheckTag\(verification\)/u);
});
