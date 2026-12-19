#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  ReleaseAttestationError,
  requiredWorkflowsForRelease,
  requireLatestSuccessfulRun,
  requireSuccessfulJobs,
  run,
} from "./verify_release_attestation.mjs";

const releaseSha = "a".repeat(40);
const workflowRun = (overrides = {}) => ({
  attempt: 1,
  conclusion: "success",
  databaseId: 100,
  displayTitle: "Code Checks",
  event: "push",
  headBranch: "main",
  headSha: releaseSha,
  status: "completed",
  ...overrides,
});

test("release evidence includes dependency security for every package lane", () => {
  for (const preflight of [
    "crates-package-preflight.yml",
    "swift-package-preflight.yml",
    "kotlin-android-package-preflight.yml",
    "npm-package-preflight.yml",
  ]) {
    assert.deepEqual(requiredWorkflowsForRelease(preflight), [
      "rust-ci.yml",
      "dependency-security.yml",
      "codeql.yml",
      preflight,
    ]);
  }
});

test("release attestation matches the current dependency-security jobs and requires every one", () => {
  const workflow = readFileSync(new URL("../.github/workflows/dependency-security.yml", import.meta.url), "utf8");
  const scanner = readFileSync(new URL("../.github/workflows/osv-lockfile-scan.yml", import.meta.url), "utf8");
  assert.match(scanner, /^  osv-scan:$/mu);
  const declarations = [...workflow.matchAll(
    /^  (verify-runtime-lockfiles|verify-gradle-publisher-provenance|scan|scan-build-tooling):\n    name: ([^\n]+)$/gmu,
  )];
  assert.equal(declarations.length, 4);
  const jobs = declarations.map(([, id, name]) => ({
    name: id === "scan" || id === "scan-build-tooling" ? name + " / osv-scan" : name,
    status: "completed",
    conclusion: "success",
  }));
  assert.doesNotThrow(() => requireSuccessfulJobs(jobs, "dependency-security.yml"));
  for (const requiredJob of jobs) {
    assert.throws(
      () => requireSuccessfulJobs(jobs.filter((job) => job !== requiredJob), "dependency-security.yml"),
      { code: "missing-dependency-security.yml-job" },
    );
    assert.throws(
      () => requireSuccessfulJobs(jobs.map((job) => job === requiredJob
        ? { ...job, conclusion: "failure" } : job), "dependency-security.yml"),
      { code: "required-dependency-security.yml-job-not-successful" },
    );
  }
});

test("package preflight attestation is bound to the requested version", () => {
  assert.doesNotThrow(() => {
    requireLatestSuccessfulRun(
      [workflowRun({ displayTitle: "Swift package preflight 0.3.0", event: "workflow_dispatch" })],
      releaseSha,
      "swift-package-preflight.yml",
      "0.3.0",
    );
  });
  assert.throws(
    () => {
      requireLatestSuccessfulRun(
        [workflowRun({ displayTitle: "Kotlin Android package preflight 0.3.0", event: "workflow_dispatch" })],
        releaseSha,
        "kotlin-android-package-preflight.yml",
        "0.4.0",
      );
    },
    (error) =>
      error instanceof ReleaseAttestationError && error.code === "preflight-version-mismatch",
  );
});

test("standard preflight titles bind the ecosystem, version and full SHA", () => {
  for (const [workflow, ecosystem] of [
    ["crates-package-preflight.yml", "crates"],
    ["swift-package-preflight.yml", "swift"],
    ["kotlin-android-package-preflight.yml", "maven"],
    ["npm-package-preflight.yml", "npm"],
  ]) {
    const attest = (displayTitle) => requireLatestSuccessfulRun(
      [workflowRun({ displayTitle, event: "workflow_dispatch" })],
      releaseSha, workflow, "0.4.1",
    );
    const title = `Preflight ${ecosystem} 0.4.1 ${releaseSha}`;
    assert.equal(attest(title).displayTitle, title);
    for (const wrongTitle of [
      `Preflight ${ecosystem} 0.4.1 ${"b".repeat(40)}`,
      `Preflight ${ecosystem} 0.4.2 ${releaseSha}`,
      `Preflight other 0.4.1 ${releaseSha}`,
    ]) {
      assert.throws(() => attest(wrongTitle), { code: "preflight-version-mismatch" });
    }
  }
});

test("latest successful workflow attempt authorizes release", () => {
  const latest = requireLatestSuccessfulRun(
    [workflowRun({ attempt: 1 }), workflowRun({ attempt: 2 })],
    releaseSha,
    "rust-ci.yml",
  );
  assert.equal(latest.databaseId, 100);
  assert.equal(latest.attempt, 2);
});

test("release evidence requires every named code-check job", () => {
  const names = [
    "repository policy and tooling (ubuntu-24.04)",
    "repository policy and tooling (macos-15)",
    "fmt, lint, test, wasm, package",
    "typescript package + browser conformance",
    "native sanitizer lanes",
    "native sanitizer lanes (ubuntu-24.04)",
    "FFI release artifact and C sanitizer",
    "FFI pointer and panic boundary Miri tests",
    "swift package + vector conformance",
    "kotlin package + vector conformance",
  ];
  const jobs = names.map((name) => ({ name, status: "completed", conclusion: "success" }));
  assert.doesNotThrow(() => requireSuccessfulJobs(jobs, "rust-ci.yml"));
  for (const requiredName of names) {
    assert.throws(
      () => requireSuccessfulJobs(jobs.filter((job) => job.name !== requiredName), "rust-ci.yml"),
      (error) => error instanceof ReleaseAttestationError && error.code === "missing-rust-ci.yml-job",
    );
    assert.throws(
      () => requireSuccessfulJobs(jobs.map((job) => job.name === requiredName
        ? { ...job, conclusion: "skipped" } : job), "rust-ci.yml"),
      (error) => error instanceof ReleaseAttestationError && error.code === "required-rust-ci.yml-job-not-successful",
    );
  }
});

test("package preflight attestation requires matrix and publication jobs", () => {
  const jobs = [
    "verify source SHA",
    "jvm native preflight linux-x86_64",
    "jvm native preflight linux-aarch64",
    "jvm native preflight macos-x86_64",
    "jvm native preflight macos-aarch64",
    "jvm native preflight windows-x86_64",
    "kotlin maven preflight",
    "android aar preflight",
    "android instrumented preflight api 26",
    "android instrumented preflight api 36",
  ].map((name) => ({ name, status: "completed", conclusion: "success" }));
  assert.doesNotThrow(() => requireSuccessfulJobs(jobs, "kotlin-android-package-preflight.yml"));
  assert.throws(
    () => requireSuccessfulJobs(jobs.slice(0, -1), "kotlin-android-package-preflight.yml"),
    ReleaseAttestationError,
  );
});

test("newer failed or in-progress runs invalidate an older success", () => {
  for (const latest of [
    workflowRun({ conclusion: "failure", databaseId: 101 }),
    workflowRun({ conclusion: null, databaseId: 101, status: "in_progress" }),
  ]) {
    assert.throws(
      () => {
        requireLatestSuccessfulRun(
          [workflowRun({ databaseId: 100 }), latest],
          releaseSha,
          "rust-ci.yml",
        );
      },
      ReleaseAttestationError,
    );
  }
});

test("pull-request success cannot substitute for a main push check", () => {
  assert.throws(() => {
    requireLatestSuccessfulRun(
      [workflowRun({ databaseId: 101, event: "pull_request", headBranch: "feature" })],
      releaseSha,
      "rust-ci.yml",
    );
  }, ReleaseAttestationError);
});

test("dependency security must pass on the release commit", () => {
  const latest = requireLatestSuccessfulRun(
    [workflowRun({ displayTitle: "Dependency Security" })],
    releaseSha,
    "dependency-security.yml",
  );
  assert.equal(latest.headSha, releaseSha);
  const manual = workflowRun({ databaseId: 125, event: "workflow_dispatch" });
  assert.equal(
    requireLatestSuccessfulRun([manual], releaseSha, "dependency-security.yml").databaseId,
    manual.databaseId,
  );
  assert.throws(() => {
    requireLatestSuccessfulRun(
      [workflowRun({ ...manual, headBranch: "feature" })],
      releaseSha,
      "dependency-security.yml",
    );
  }, ReleaseAttestationError);
  assert.throws(() => {
    requireLatestSuccessfulRun(
      [workflowRun({ displayTitle: "Dependency Security", event: "pull_request" })],
      releaseSha,
      "dependency-security.yml",
    );
  }, ReleaseAttestationError);
});

test("malformed or wrong-SHA workflow data fails closed", () => {
  assert.throws(() => {
    requireLatestSuccessfulRun(
      [workflowRun({ headSha: "b".repeat(40) })],
      releaseSha,
      "rust-ci.yml",
    );
  }, ReleaseAttestationError);
  assert.throws(() => {
    requireLatestSuccessfulRun({}, releaseSha, "rust-ci.yml");
  }, ReleaseAttestationError);
});

test("silent successful command does not require captured stdout", () => {
  assert.equal(run(process.execPath, ["-e", ""], { capture: false }), "");
});

test("CodeQL release evidence requires wrapper validation, analysis, and production-source extraction", () => {
  const names = ["Analyze actions", "Analyze javascript-typescript", "Analyze rust", "Analyze swift", "Analyze java-kotlin"];
  const steps = [
    "Validate Gradle wrapper",
    "Initialize CodeQL",
    "Build Java and Kotlin for analysis",
    "Analyze CodeQL",
    "Verify Java and Kotlin production source extraction",
  ];
  const jobs = names.map((name) => ({
    name,
    status: "completed",
    conclusion: "success",
    ...(name === "Analyze java-kotlin" ? {
      steps: steps.map((step) => ({ name: step, status: "completed", conclusion: "success" })),
    } : {}),
  }));
  assert.doesNotThrow(() => requireSuccessfulJobs(jobs, "codeql.yml"));
  for (const [index, name] of steps.entries()) {
    const missing = structuredClone(jobs);
    missing.at(-1).steps.splice(index, 1);
    const failure = { code: "required-codeql-extraction-step-not-successful" };
    assert.throws(() => requireSuccessfulJobs(missing, "codeql.yml"), failure, name);
    for (const conclusion of ["skipped", "failure"]) {
      const changed = structuredClone(jobs);
      changed.at(-1).steps[index].conclusion = conclusion;
      assert.throws(() => requireSuccessfulJobs(changed, "codeql.yml"), failure, `${name} ${conclusion}`);
    }
  }
});
