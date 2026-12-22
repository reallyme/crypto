// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { fixtureDescriptor, pythonVectorViews, kotlinVectorViews, swiftVectorViews } from "./generate_vector_views.mjs";

const fixtures = fixtureDescriptor();
const document = sdkDescriptor();
const projections = [swiftVectorViews, kotlinVectorViews];
const output = "../crates/conformance/platform/swift/Tests/ReallyMeCryptoVectorTests/gen/VectorFixtures.swift";

test("Swift fixture readers cover every record and retain numeric keys and presence", () => {
  const source = swiftVectorViews(document, fixtures);
  assert.equal(source, readFileSync(new URL(output, import.meta.url), "utf8"));
  const file = fixtures.file.find(item => item.package === "reallyme.crypto.vectors.v1");
  assert.deepEqual([...source.matchAll(/^struct (\w+): VectorFixture/gmu)].map(match => match[1]),
    [...file.messageType.map(item => item.name), "PublicJwkJsonFields"]);
  assert.match(source, /let iterations: UInt32/u);
  assert.match(source, /let multikey: String\?/u);
  assert.match(source, /let vectors: \[JwkVector\]/u);
  assert.match(source, /case xWing_768 = "x_wing_768"/u);
  assert.match(source, /let sha2_256: String/u);
});

test("Fixture projections reject ambiguous, foreign and unsupported fields", () => {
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
    for (const generate of projections) assert.throws(() => generate(document, changed), TypeError);
  }
  const duplicate = structuredClone(fixtures);
  const records = duplicate.file.find(item => item.package === "reallyme.crypto.vectors.v1").messageType;
  records.push(records[0]);
  for (const generate of projections) assert.throws(() => generate(document, duplicate), TypeError);
});

test("Kotlin fixture types retain exact wire names, unsigned counts and optional presence", () => {
  const source = kotlinVectorViews(document, fixtures);
  const path = "../packages/kotlin/src/testFixtures/kotlin/VectorFixtures.kt";
  assert.equal(source, readFileSync(new URL(path, import.meta.url), "utf8"));
  assert.match(source, /val iterations: UInt/u);
  assert.match(source, /val multikey: String\? = null/u);
  assert.match(source, /val vectors: List<JwkVector>/u);
  assert.match(source, /@SerialName\("x_wing_768"\) val xWing_768: XWingVector/u);
});

test("JWK conformance projections follow descriptor JSON names and reject ambiguous mappings", () => {
  const changed = structuredClone(document);
  const file = changed.file.find(item => item.name === "reallyme/crypto/v1/crypto.proto");
  const record = file.messageType.find(item => item.name === "PublicJwkJsonFields");
  const usage = record.field.find(field => field.name === "usage");
  usage.jsonName = "purpose";
  assert.match(swiftVectorViews(changed, fixtures), /case usage = "purpose"/u);
  assert.match(kotlinVectorViews(changed, fixtures), /@SerialName\("purpose"\) val usage/u);
  for (const mutation of [{ jsonName: "pub" }, { jsonName: "bad-name" }, { jsonName: "use", type: "TYPE_BYTES" }]) {
    Object.assign(usage, mutation);
    for (const generate of projections) assert.throws(() => generate(changed, fixtures), TypeError);
  }
});

test("Python vector readers reproduce the schema and reject unsupported field types", () => {
  assert.equal(pythonVectorViews(fixtures), readFileSync(new URL("../gen/vector_metadata.py", import.meta.url), "utf8"));
  const invalid = structuredClone(fixtures);
  const item = invalid.file.flatMap(file => file.messageType).find(message => message.name === "JwkVector");
  item.field[0].type = "TYPE_BYTES";
  assert.throws(() => pythonVectorViews(invalid), /unsupported verification input type/u);
});
