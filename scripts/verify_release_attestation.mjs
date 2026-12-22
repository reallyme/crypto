#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { decodeWorkflowJobs, decodeWorkflowRuns } from "../gen/publication.mjs";
import { appendFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const FULL_SHA_PATTERN = /^[0-9a-f]{40}$/u;
const REPOSITORY_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const VERSION_PATTERN = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/u;
const CODE_CHECK_WORKFLOW = "rust-ci.yml";
const DEPENDENCY_SECURITY_WORKFLOW = "dependency-security.yml";
const CODEQL_WORKFLOW = "codeql.yml";
const REQUIRED_CODEQL_EXTRACTION_STEPS = Object.freeze([
  "Validate Gradle wrapper",
  "Initialize CodeQL",
  "Build Java and Kotlin for analysis",
  "Analyze CodeQL",
  "Verify Java and Kotlin production source extraction",
]);
const PREFLIGHT_WORKFLOWS = Object.freeze({
  "crates-package-preflight.yml": { ecosystem: "crates", legacyTitle: "Crates package preflight" },
  "swift-package-preflight.yml": { ecosystem: "swift", legacyTitle: "Swift package preflight" },
  "kotlin-android-package-preflight.yml": { ecosystem: "maven", legacyTitle: "Kotlin Android package preflight" },
  "npm-package-preflight.yml": { ecosystem: "npm", legacyTitle: "npm package preflight" },
});
const REQUIRED_EVENTS = Object.freeze({
  [CODE_CHECK_WORKFLOW]: "push",
  [DEPENDENCY_SECURITY_WORKFLOW]: "push",
  [CODEQL_WORKFLOW]: "push",
  "crates-package-preflight.yml": "workflow_dispatch",
  "swift-package-preflight.yml": "workflow_dispatch",
  "kotlin-android-package-preflight.yml": "workflow_dispatch",
  "npm-package-preflight.yml": "workflow_dispatch",
});
const REQUIRED_JOB_NAMES = Object.freeze({
  [CODE_CHECK_WORKFLOW]: [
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
  ],
  [DEPENDENCY_SECURITY_WORKFLOW]: [
    "Verify published Gradle runtime dependencies",
    "Verify publisher bytes for Gradle checksums",
    "Gate published runtime dependencies / osv-scan",
    "Gate build tooling and conformance advisories / osv-scan",
  ],
  [CODEQL_WORKFLOW]: [
    "Analyze actions", "Analyze javascript-typescript", "Analyze rust", "Analyze swift", "Analyze java-kotlin",
  ],
  "crates-package-preflight.yml": ["verify source SHA", "crates.io package preflight"],
  "swift-package-preflight.yml": ["verify source SHA", "swift package preflight"],
  "kotlin-android-package-preflight.yml": [
    "verify source SHA",
    "kotlin maven preflight",
    "android aar preflight",
    "jvm native preflight linux-x86_64",
    "jvm native preflight linux-aarch64",
    "jvm native preflight macos-x86_64",
    "jvm native preflight macos-aarch64",
    "jvm native preflight windows-x86_64",
    "android instrumented preflight api 26",
    "android instrumented preflight api 36",
  ],
  "npm-package-preflight.yml": ["verify source SHA", "npm package preflight"],
});
const MAX_COMMAND_OUTPUT_BYTES = 1_048_576;
const MAX_WAIT_SECONDS = 7_200;
const DEFAULT_POLL_SECONDS = 20;
const MAX_POLL_SECONDS = 300;
const NON_NEGATIVE_INTEGER_PATTERN = /^(0|[1-9][0-9]*)$/u;
const POSITIVE_INTEGER_PATTERN = /^[1-9][0-9]*$/u;

export class ReleaseAttestationError extends Error {
  constructor(code) {
    super(code);
    this.name = "ReleaseAttestationError";
    this.code = code;
  }
}

const fail = (code) => {
  throw new ReleaseAttestationError(code);
};

const parseSeconds = (value, defaultValue, errorCode, maximum) => {
  if (value === undefined || value === "") {
    return defaultValue;
  }
  if (typeof value !== "string" || !NON_NEGATIVE_INTEGER_PATTERN.test(value)) {
    fail(errorCode);
  }
  const seconds = Number(value);
  if (!Number.isSafeInteger(seconds) || seconds > maximum) {
    fail(errorCode);
  }
  return seconds;
};

const sleepSeconds = (seconds) => {
  if (seconds === 0) {
    return;
  }
  const waitBuffer = new SharedArrayBuffer(4);
  Atomics.wait(new Int32Array(waitBuffer), 0, 0, seconds * 1_000);
};

const parsePreflightWorkflow = (value) => {
  if (typeof value !== "string" || value.length === 0) {
    fail("missing-release-attestation-preflight-workflow");
  }
  if (!Object.hasOwn(PREFLIGHT_WORKFLOWS, value)) {
    fail("unsupported-release-attestation-preflight-workflow");
  }
  return value;
};

export const requiredWorkflowsForRelease = (preflightWorkflow) => [
  CODE_CHECK_WORKFLOW,
  DEPENDENCY_SECURITY_WORKFLOW,
  CODEQL_WORKFLOW,
  parsePreflightWorkflow(preflightWorkflow),
];

export const run = (command, arguments_, options = {}) => {
  const capturesStdout = options.capture !== false;
  const result = spawnSync(command, arguments_, {
    cwd: options.cwd,
    encoding: "utf8",
    env: options.env,
    maxBuffer: MAX_COMMAND_OUTPUT_BYTES,
    stdio: capturesStdout ? ["ignore", "pipe", "ignore"] : ["ignore", "ignore", "ignore"],
  });
  if (result.error !== undefined || result.status !== 0) {
    fail(options.errorCode ?? "command-failed");
  }
  if (!capturesStdout) {
    return "";
  }
  if (typeof result.stdout !== "string") {
    fail(options.errorCode ?? "command-failed");
  }
  return result.stdout.trim();
};

const validateRun = (value, releaseSha) => {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    fail("invalid-workflow-run-response");
  }
  const { attempt, conclusion, databaseId, displayTitle, event, headBranch, headSha, status } = value;
  if (
    !Number.isSafeInteger(attempt) ||
    attempt < 1 ||
    !Number.isSafeInteger(databaseId) ||
    databaseId < 1 ||
    typeof displayTitle !== "string" ||
    typeof event !== "string" ||
    typeof headBranch !== "string" ||
    headSha !== releaseSha ||
    typeof status !== "string" ||
    (conclusion !== null && typeof conclusion !== "string")
  ) {
    fail("invalid-workflow-run-response");
  }
  return { attempt, conclusion, databaseId, displayTitle, event, headBranch, headSha, status };
};

const selectLatestRun = (rawRuns, releaseSha, workflow, releaseVersion) => {
  if (!Array.isArray(rawRuns)) {
    fail("invalid-workflow-run-response");
  }
  const expectedEvent = REQUIRED_EVENTS[workflow];
  if (expectedEvent === undefined) {
    fail("unsupported-required-workflow");
  }
  const runs = rawRuns
    .map((runValue) => validateRun(runValue, releaseSha))
    .filter((runValue) => runValue.headBranch === "main" && (
      runValue.event === expectedEvent ||
      ([DEPENDENCY_SECURITY_WORKFLOW, CODEQL_WORKFLOW].includes(workflow) && runValue.event === "workflow_dispatch")
    ))
    .sort((left, right) =>
      left.databaseId === right.databaseId
        ? right.attempt - left.attempt
        : right.databaseId - left.databaseId,
    );
  const latest = runs[0];
  if (latest === undefined) {
    fail(`missing-${workflow}-run`);
  }
  const preflight = PREFLIGHT_WORKFLOWS[workflow];
  if (preflight !== undefined) {
    const title = `Preflight ${preflight.ecosystem} ${releaseVersion} ${releaseSha}`;
    // Earlier runs can still be used while their exact source SHA matches.
    const legacyTitle = `${preflight.legacyTitle} ${releaseVersion}`;
    if (latest.displayTitle !== title && latest.displayTitle !== legacyTitle) {
      fail("preflight-version-mismatch");
    }
  }
  return latest;
};

export const requireLatestSuccessfulRun = (rawRuns, releaseSha, workflow, releaseVersion) => {
  const latest = selectLatestRun(rawRuns, releaseSha, workflow, releaseVersion);
  // A newer queued, running, cancelled, or failed run invalidates an older
  // success so stale package evidence cannot authorize publication.
  if (latest.status !== "completed" || latest.conclusion !== "success") {
    fail(`latest-${workflow}-run-not-successful`);
  }
  return latest;
};

export const requireSuccessfulJobs = (rawJobs, workflow) => {
  const required = REQUIRED_JOB_NAMES[workflow];
  if (!Array.isArray(rawJobs) || required === undefined) {
    fail("invalid-workflow-jobs-response");
  }
  const names = new Set();
  for (const job of rawJobs) {
    if (job === null || typeof job !== "object" || Array.isArray(job) ||
        typeof job.name !== "string" || typeof job.status !== "string" ||
        typeof job.conclusion !== "string") {
      fail("invalid-workflow-jobs-response");
    }
    if (job.status !== "completed" || job.conclusion !== "success") {
      fail(`required-${workflow}-job-not-successful`);
    }
    if (workflow === CODEQL_WORKFLOW && job.name === "Analyze java-kotlin") {
      for (const name of REQUIRED_CODEQL_EXTRACTION_STEPS) {
        const steps = Array.isArray(job.steps) ? job.steps.filter((step) => step?.name === name) : [];
        if (steps.length !== 1 || steps[0].status !== "completed" || steps[0].conclusion !== "success") {
          fail("required-codeql-extraction-step-not-successful");
        }
      }
    }
    names.add(job.name);
  }
  for (const name of required) {
    if (!names.has(name)) {
      fail(`missing-${workflow}-job`);
    }
  }
};

const isWaitableWorkflowFailure = (error, workflow) =>
  error instanceof ReleaseAttestationError &&
  (error.code === `missing-${workflow}-run` ||
    error.code === `latest-${workflow}-run-not-successful`);

const queryWorkflowRuns = ({ cwd, env, releaseSha, repository, workflow }) => {
  const encoded = run(
    "gh",
    [
      "run",
      "list",
      "--repo",
      repository,
      "--workflow",
      workflow,
      "--commit",
      releaseSha,
      "--limit",
      "100",
      "--json",
      "attempt,conclusion,databaseId,displayTitle,event,headBranch,headSha,status",
    ],
    { cwd, env, errorCode: `query-${workflow}-failed` },
  );
  try {
    return decodeWorkflowRuns(encoded);
  } catch {
    fail("invalid-workflow-run-response");
  }
};

const queryWorkflowJobs = ({ cwd, env, repository, workflow, successfulRun }) => {
  const encoded = run(
    "gh",
    [
      "run", "view", String(successfulRun.databaseId),
      "--repo", repository,
      "--attempt", String(successfulRun.attempt),
      "--json", "jobs",
    ],
    { cwd, env, errorCode: `query-${workflow}-jobs-failed` },
  );
  try {
    return decodeWorkflowJobs(encoded).jobs;
  } catch {
    fail("invalid-workflow-jobs-response");
  }
};

const requireWorkflowWithOptionalWait = ({
  cwd,
  env,
  releaseSha,
  releaseVersion,
  repository,
  workflow,
  waitSeconds,
  pollSeconds,
}) => {
  const deadlineMs = Date.now() + waitSeconds * 1_000;
  for (;;) {
    const rawRuns = queryWorkflowRuns({ cwd, env, releaseSha, repository, workflow });
    try {
      return requireLatestSuccessfulRun(rawRuns, releaseSha, workflow, releaseVersion);
    } catch (error) {
      if (!isWaitableWorkflowFailure(error, workflow) || Date.now() >= deadlineMs) {
        throw error;
      }
      console.error(`release attestation waiting for ${workflow}: ${error.code}`);
      const remainingSeconds = Math.max(1, Math.ceil((deadlineMs - Date.now()) / 1_000));
      sleepSeconds(Math.min(pollSeconds, remainingSeconds));
    }
  }
};

export const verifyReleaseAttestation = ({ cwd = process.cwd(), env = process.env, dependencySecurityOnly = false } = {}) => {
  const releaseSha = env.RELEASE_SHA;
  const releaseVersion = env.RELEASE_VERSION;
  const repository = env.GITHUB_REPOSITORY;
  if (typeof releaseSha !== "string" || !FULL_SHA_PATTERN.test(releaseSha)) {
    fail("invalid-release-sha");
  }
  if (!dependencySecurityOnly && (typeof releaseVersion !== "string" || !VERSION_PATTERN.test(releaseVersion))) {
    fail("invalid-release-version");
  }
  if (typeof repository !== "string" || !REPOSITORY_PATTERN.test(repository)) {
    fail("invalid-github-repository");
  }
  if (typeof env.GH_TOKEN !== "string" || env.GH_TOKEN.length === 0) {
    fail("missing-github-token");
  }
  const waitSeconds = parseSeconds(
    env.RELEASE_ATTESTATION_WAIT_SECONDS,
    0,
    "invalid-release-attestation-wait-seconds",
    MAX_WAIT_SECONDS,
  );
  const pollSeconds = parseSeconds(
    env.RELEASE_ATTESTATION_POLL_SECONDS,
    DEFAULT_POLL_SECONDS,
    "invalid-release-attestation-poll-seconds",
    MAX_POLL_SECONDS,
  );
  const preflightWorkflow = dependencySecurityOnly ? null : parsePreflightWorkflow(env.RELEASE_ATTESTATION_PREFLIGHT_WORKFLOW);

  const checkedOutSha = run("git", ["rev-parse", "HEAD"], {
    cwd,
    env,
    errorCode: "git-head-unavailable",
  });
  if (checkedOutSha !== releaseSha) {
    fail("checkout-does-not-match-release-sha");
  }
  run("git", ["fetch", "--no-tags", "origin", "main"], {
    cwd,
    env,
    capture: false,
    errorCode: "origin-main-fetch-failed",
  });
  const mainSha = run("git", ["rev-parse", "origin/main"], {
    cwd,
    env,
    errorCode: "origin-main-unavailable",
  });
  if (!dependencySecurityOnly && mainSha !== releaseSha) {
    fail("release-sha-is-not-current-main");
  }

  let preflightRunId;
  const workflows = dependencySecurityOnly ? [DEPENDENCY_SECURITY_WORKFLOW, CODEQL_WORKFLOW] : requiredWorkflowsForRelease(preflightWorkflow);
  for (const workflow of workflows) {
    const successfulRun = requireWorkflowWithOptionalWait({
      cwd,
      env,
      releaseSha,
      releaseVersion,
      repository,
      workflow,
      waitSeconds,
      pollSeconds,
    });
    requireSuccessfulJobs(
      queryWorkflowJobs({ cwd, env, repository, workflow, successfulRun }), workflow,
    );
    if (workflow === preflightWorkflow) {
      preflightRunId = successfulRun.databaseId;
    }
  }
  if (dependencySecurityOnly) return { preflightRunId: null };
  if (!Number.isSafeInteger(preflightRunId) || preflightRunId < 1) {
    fail("missing-preflight-run-id");
  }
  const expectedPreflightRunId = env.RELEASE_ATTESTATION_PREFLIGHT_RUN_ID;
  if (expectedPreflightRunId !== undefined && expectedPreflightRunId !== "") {
    if (!POSITIVE_INTEGER_PATTERN.test(expectedPreflightRunId)) {
      fail("invalid-expected-preflight-run-id");
    }
    const expectedRunId = Number(expectedPreflightRunId);
    if (!Number.isSafeInteger(expectedRunId) || expectedRunId !== preflightRunId) {
      fail("preflight-run-id-changed");
    }
  }
  return { preflightRunId };
};

const isMain = process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  try {
    const args = process.argv.slice(2);
    if (args.length > 0 && (args.length !== 1 || args[0] !== "--dependency-security")) fail("invalid-arguments");
    const dependencySecurityOnly = args.length === 1;
    const attestation = verifyReleaseAttestation({ dependencySecurityOnly });
    if (dependencySecurityOnly) {
      console.log("dependency security and CodeQL verified for the candidate SHA");
      process.exit(0);
    }
    if (process.env.RELEASE_ATTESTATION_WRITE_GITHUB_OUTPUT === "1") {
      const outputPath = process.env.GITHUB_OUTPUT;
      if (typeof outputPath !== "string" || outputPath.length === 0) {
        fail("missing-github-output");
      }
      appendFileSync(outputPath, `preflight_run_id=${attestation.preflightRunId}\n`, {
        encoding: "utf8",
      });
    }
    console.log("release attestation verified for current main and latest required workflow runs");
  } catch (error) {
    const code = error instanceof ReleaseAttestationError ? error.code : "unexpected-failure";
    console.error(`release attestation failed: ${code}`);
    process.exit(1);
  }
}
