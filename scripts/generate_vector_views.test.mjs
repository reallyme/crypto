// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fixtureDescriptor, swiftVectorViews } from "./generate_vector_views.mjs";

const fixtures = fixtureDescriptor();
const output = "../crates/conformance/platform/swift/Tests/ReallyMeCryptoVectorTests/gen/VectorFixtures.swift";

test("Swift fixture readers cover every record and retain numeric keys and presence", () => {
  const source = swiftVectorViews(fixtures);
  assert.equal(source, readFileSync(new URL(output, import.meta.url), "utf8"));
  const file = fixtures.file.find(item => item.package === "reallyme.crypto.vectors.v1");
  assert.deepEqual([...source.matchAll(/^struct (\w+): VectorFixture/gmu)].map(match => match[1]),
    file.messageType.map(item => item.name));
  assert.match(source, /let iterations: UInt32/u);
  assert.match(source, /let multikey: String\?/u);
  assert.match(source, /let vectors: \[JwkVector\]/u);
  assert.match(source, /case xWing_768 = "x_wing_768"/u);
  assert.match(source, /let sha2_256: String/u);
});

test("Swift projections reject ambiguous, foreign and unsupported fields", () => {
  for (const mutation of [
    { name: "bad-key", jsonName: "bad-key" },
    { jsonName: "other" },
    { number: 5 },
    { type: "TYPE_BYTES" },
    { type: "TYPE_MESSAGE", typeName: ".other.JwkVector" },
    { type: "TYPE_MESSAGE", typeName: ".reallyme.crypto.vectors.v1.Unknown" },
    { label: "LABEL_REPEATED", proto3Optional: true, oneofIndex: 0 },
    { oneofIndex: 0 },
  ]) {
    const changed = structuredClone(fixtures);
    const records = changed.file.find(item => item.package === "reallyme.crypto.vectors.v1").messageType;
    Object.assign(records[0].field[0], mutation);
    assert.throws(() => swiftVectorViews(changed), TypeError);
  }
  const duplicate = structuredClone(fixtures);
  const records = duplicate.file.find(item => item.package === "reallyme.crypto.vectors.v1").messageType;
  records.push(records[0]);
  assert.throws(() => swiftVectorViews(duplicate), TypeError);
});
