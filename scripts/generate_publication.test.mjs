// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  decodeExternalProvenance, encodeExternalProvenance,
  decodeVectorManifest, decodeProviderManifest, decodeNegativeVectors, decodeLifecycleVectors,
  decodeCargoMetadata, decodeNativeArtifacts, decodeNativeRuns, decodePortalStatus,
  decodeWorkflowJobs, decodeWorkflowRuns,
} from "./gen/publication.mjs";
import { publicationReaders, publicationSchema } from "./generate_publication.mjs";

test("publication readers reproduce exactly and reject recursive input schemas", () => {
  const schema = publicationSchema();
  const { javascript, python, external, fixtures, reference } = publicationReaders(schema);
  assert.equal(reference, readFileSync(new URL("./gen/reference_vectors.rs", import.meta.url), "utf8"));
  const invalid = structuredClone(schema);
  const row = invalid.file[0].messageType.find(message => message.name === "ScheduleRow");
  row.options["[reallyme.crypto.tooling.v1.reference_array_element]"] = "other::Row";
  assert.throws(() => publicationReaders(invalid), /invalid reference fixture binding/u);
  assert.equal(fixtures, readFileSync(new URL("./gen/fixture_records.py", import.meta.url), "utf8"));
  assert.equal(external, readFileSync(new URL("./gen/external_provenance.py", import.meta.url), "utf8"));
  assert.equal(python, readFileSync(new URL("./gen/cargo_metadata.py", import.meta.url), "utf8"));
  assert.equal(javascript, readFileSync(new URL("./gen/publication.mjs", import.meta.url), "utf8"));
  const root = schema.file[0].messageType.find(message => message.name === "CargoMetadata");
  root.field[0].typeName = ".reallyme.crypto.tooling.v1.CargoMetadata";
  assert.throws(() => publicationReaders(schema), /invalid publication message/u);
});

test("Cargo preserves unrestricted, registry-specific and private packages", () => {
  const cargo = publish => decodeCargoMetadata(`{"packages":[{"name":"lib","version":"1.0.0",
    "dependencies":[],"publish":${publish}}]}`).packages[0].publish;
  assert.equal(cargo("null"), null);
  assert.deepEqual(cargo("[]"), []);
  assert.deepEqual(cargo('["crates-io"]'), ["crates-io"]);
  for (const value of ["false", "{}", "[null]"]) assert.throws(() => cargo(value), TypeError);
  assert.throws(() => decodeCargoMetadata('{"packages":[{"name":"lib","version":"1","dependencies":[]}]}'), TypeError);
  assert.throws(() => decodeCargoMetadata('{"__proto__":{"packages":[]}}'), TypeError);
});

test("workflow evidence preserves pending runs and rejects inexact identifiers or malformed steps", () => {
  const run = id => decodeWorkflowRuns(`[{"attempt":1,"conclusion":null,"databaseId":${id},
    "displayTitle":"title","event":"push","headBranch":"main","headSha":"abcd","status":"queued"}]`);
  assert.equal(run("42")[0].conclusion, null);
  for (const id of ["-1", "1.5", "9007199254740993", '"42"']) assert.throws(() => run(id), TypeError);
  const jobs = steps => decodeWorkflowJobs(`{"jobs":[{"name":"ci","status":"completed","conclusion":"success","steps":${steps}}]}`);
  assert.equal(jobs('[]').jobs.length, 1);
  for (const steps of ["null", "[{}]", "{}"]) assert.throws(() => jobs(steps), TypeError);
});

test("native evidence validates nested repositories, sizes and expiration flags", () => {
  const runs = repo => decodeNativeRuns(`{"workflow_runs":[{"id":1,"head_sha":"abc","status":"completed",
    "conclusion":"success","path":"ci","repository":${repo}}]}`);
  assert.equal(runs('{"full_name":"org/repo"}').workflow_runs[0].id, 1);
  assert.throws(() => runs('{"fullName":"org/repo"}'), TypeError);
  const artifacts = (size, expired) => decodeNativeArtifacts(`{"artifacts":[{"name":"build",
    "id":1,"size_in_bytes":${size},"expired":${expired},"digest":null}]}`);
  assert.equal(artifacts("123", "false").artifacts[0].expired, false);
  assert.throws(() => artifacts("-1", "true"), TypeError);
  assert.throws(() => artifacts("123", '"false"'), TypeError);
});

test("Portal status permits unrelated fields but requires typed publication evidence", () => {
  assert.equal(decodePortalStatus('{"deploymentId":"abc","deploymentState":"PENDING","extra":1}').deploymentId, "abc");
  assert.throws(() => decodePortalStatus('{"deploymentId":"abc","deploymentState":"PUBLISHED","purls":[false]}'), TypeError);
  for (const value of ["null", "[]", "{}", "false"]) assert.throws(() => decodePortalStatus(value), TypeError);
});

test("external corpus provenance preserves exact bytes and rejects missing or ambiguous evidence", () => {
  const source = readFileSync(new URL("../vectors/external/provenance.json", import.meta.url), "utf8");
  const record = decodeExternalProvenance(source);
  assert.equal(encodeExternalProvenance(record), source);
  assert.throws(() => decodeExternalProvenance(source.replace("{", '{"schema_version":2,')), TypeError);
  assert.throws(() => decodeExternalProvenance(source.replace('"sha256"', '"other"')), TypeError);
  delete record.derived_files[0].reference_archive_sha256;
  assert.throws(() => encodeExternalProvenance(record), TypeError);
});

test("verification inputs require typed provider routes and complete lane evidence", () => {
  const read = path => readFileSync(new URL("../" + path, import.meta.url), "utf8");
  const source = read("vectors/manifest.json");
  const manifest = decodeVectorManifest(source);
  assert.throws(() => decodeVectorManifest(source.replace('"negative_vectors"', '"other"')), TypeError);
  const providers = read("provider_manifest.json");
  assert.ok(decodeProviderManifest(providers).algorithms.length > 0);
  assert.throws(() => decodeProviderManifest(providers.replace('"usesRust"', '"other"')), TypeError);
  for (const [paths, decode, field] of [
    [manifest.negative_vectors, decodeNegativeVectors, '"rust-native"'],
    [manifest.lifecycle_vectors, decodeLifecycleVectors, '"tagLength"'],
  ]) {
    assert.ok(paths.length > 0);
    for (const path of paths) {
      const bytes = read("vectors/" + path);
      assert.ok(decode(bytes).cases.length > 0);
      assert.throws(() => decode(bytes.replaceAll(field, '"other"')), TypeError);
    }
  }
});
