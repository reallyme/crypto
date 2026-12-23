// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readlinkSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { REQUIRED_WORKFLOW_GATES, workflowGateViolation } from "./workflow_gate_policy.mjs";

const requiredCommand = "cargo clippy --workspace -- -D warnings";
const workflow = `jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Check code
        run: |
          ${requiredCommand}
`;

test("required release gate remains unconditional", () => {
  assert.equal(workflowGateViolation(workflow, [requiredCommand]), null);
});

test("reviewed release workflows have executable required gates", () => {
  for (const [path, commands] of REQUIRED_WORKFLOW_GATES) {
    const source = readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
    assert.equal(workflowGateViolation(source, commands), null, path);
  }
});

test("quoted and unquoted conditional keys cannot soften a release gate", () => {
  for (const key of ["if", "continue-on-error", '"if"', '"continue-on-error"', "'if'", "'continue-on-error'"]) {
    const changed = workflow.replace("        run: |", `        ${key}: true\n        run: |`);
    assert.equal(workflowGateViolation(changed, [requiredCommand]), "conditional-gate");
  }
});

test("stack depth and runtime erasure must gate the verified candidate", () => {
  const path = ".github/workflows/rust-ci.yml";
  const source = readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
  const commands = REQUIRED_WORKFLOW_GATES.find(([name]) => name === path)[1];
  for (const job of ["sensitive-stack-depth", "sensitive-stack-runtime", "typescript"]) {
    const changed = source.replace(/^(    needs: \[)[^\n]+/mu, (line) => line.replace(job + ", ", ""));
    assert.equal(workflowGateViolation(changed, commands), "unattested-stack-gate");
  }
});

test("required command failures cannot be masked by shell success operators", () => {
  for (const suffix of [" || true", " || :", " ; true", " || true # ignored"]) {
    const changed = workflow.replace(requiredCommand, `${requiredCommand}${suffix}`);
    assert.equal(workflowGateViolation(changed, [requiredCommand]), "masked-required-command");
  }
  const prefixed = workflow.replace(requiredCommand, `true || ${requiredCommand}`);
  assert.equal(workflowGateViolation(prefixed, [requiredCommand]), "masked-required-command");
});

test("a required command must occur in an executable workflow step", () => {
  assert.equal(workflowGateViolation(workflow, ["cargo deny check"]), "missing-required-command");
  const changed = workflow.replace("        run: |", "        description: |");
  assert.equal(workflowGateViolation(changed, [requiredCommand]), "required-command-outside-run");
  const commented = workflow.replace(requiredCommand, `# ${requiredCommand}`);
  assert.equal(workflowGateViolation(commented, [requiredCommand]), "missing-required-command");
});

test("SDK verification belongs to the managed policy lane", () => {
  const path = ".github/workflows/release-readiness.yml";
  const source = readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
  const commands = REQUIRED_WORKFLOW_GATES.find(([name]) => name === path)[1];
  const policy = "node .release-readiness/scripts/run-consumer-check.mjs";
  assert.equal(source.split(policy).length - 1, 1);
  assert.ok(commands.includes(policy));
  assert.ok(source.indexOf("Install pinned Android SDK packages") < source.indexOf(policy));
  assert.ok(source.indexOf(policy) < source.indexOf("node packages/ts/scripts/browser-wasm-test.mjs"));
});
test("only ordinary push and PR checks cancel superseded runs", () => {
  for (const name of ["codeql", "dependency-security"]) {
    const source = readFileSync(new URL(`../.github/workflows/${name}.yml`, import.meta.url), "utf8");
    assert.ok(source.includes("(github.event_name == 'push' && github.ref)"), name);
    assert.ok(source.includes("cancel-in-progress: ${{ github.event_name == 'pull_request' || github.event_name == 'push' }}"), name);
  }
  for (const name of ["crates", "swift-package", "kotlin-android-package", "npm-package"]) {
    const source = readFileSync(new URL(`../.github/workflows/${name}-release.yml`, import.meta.url), "utf8");
    assert.ok(source.includes("cancel-in-progress: false"), name);
  }
});

test("release verification selects Cargo even with a standalone Rustup launcher", (t) => {
  const home = mkdtempSync(join(tmpdir(), "verification-cargo-"));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const tool = join(home, "toolchain-cargo");
  writeFileSync(tool, `#!/bin/sh
case "$*" in
  --version) echo "cargo 1.100.1 (test)" ;;
  "fetch --help") exit 0 ;;
  *) exit 1 ;;
esac
`, { mode: 0o700 });
  const rustup = join(home, "rustup");
  writeFileSync(rustup, `#!/bin/sh
case "$*" in
  "toolchain install "*) exit 0 ;;
  "run 1.100.1 cargo "*) shift 3; exec "$CARGO_HOME/toolchain-cargo" "$@" ;;
  --version) echo "rustup 1.29.3" ;;
  *) exit 1 ;;
esac
`, { mode: 0o700 });
  const run = () => spawnSync("/bin/bash", ["scripts/prepare_verification_cargo.sh"], {
    env: { ...process.env, CARGO_HOME: home, PATH: `${home}:/usr/bin:/bin` },
    encoding: "utf8",
  });
  assert.equal(run().status, 0);
  assert.equal(run().status, 0);
  const proxy = join(home, "bin", "cargo");
  const version = (selector) => spawnSync(proxy, [selector, "--version"], {
    env: { CARGO_HOME: home, PATH: "/usr/bin:/bin" },
    encoding: "utf8",
  });
  assert.equal(version("+1.100.1").status, 0);
  assert.equal(version("+nightly").status, 1);
  unlinkSync(proxy);
  symlinkSync(rustup, proxy);
  assert.equal(run().status, 1);
  assert.equal(readlinkSync(proxy), rustup);
});
