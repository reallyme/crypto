// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { cpSync, realpathSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";

async function fixture(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "readiness-core-test-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "scripts"));
  for (const path of ["load_release_readiness_core.mjs", "read_bounded_file.mjs"]) {
    copyFileSync(new URL(path, import.meta.url), join(root, "scripts", path));
  }
  for (const path of ["scripts", "templates/cla.yaml", "core.mjs", "package.json"]) {
    cpSync(new URL(`../.release-readiness/${path}`, import.meta.url),
      join(root, ".release-readiness", path), { recursive: true });
  }
  const managed = join(root, ".release-readiness/core.mjs");
  const local = join(root, "backup.mjs");
  copyFileSync(managed, local);
  const loader = await import(pathToFileURL(join(root, "scripts/load_release_readiness_core.mjs")).href);
  return { ...loader, managed, local };
}

test("local and identical managed cores preserve the reviewed API", async (t) => {
  const f = await fixture(t);
  for (const selected of [undefined, pathToFileURL(f.managed).href]) {
    const core = await f.loadReleaseReadinessCore(selected);
    assert.equal(core.RELEASE_READINESS_VERSION, "0.10.0");
    assert.equal(typeof core.createReleaseReadinessContext, "function");
  }
});

test("changed, oversized, missing and non-file managed cores are rejected before execution", async (t) => {
  const f = await fixture(t);
  for (const bytes of ["globalThis.unreviewedCoreRan = true;", "", "x".repeat(262_145)]) {
    writeFileSync(f.managed, bytes);
    await assert.rejects(f.loadReleaseReadinessCore(pathToFileURL(f.managed).href), f.ReadinessCoreError);
  }
  for (const url of ["https://example.invalid/core.mjs", pathToFileURL(f.managed + ".missing").href,
    pathToFileURL(f.managed).href + "?alternate", pathToFileURL(f.managed).href + "#alternate"]) {
    await assert.rejects(f.loadReleaseReadinessCore(url), f.ReadinessCoreError);
  }
  assert.equal(globalThis.unreviewedCoreRan, undefined);
  writeFileSync(f.managed, readFileSync(f.local));
  await assert.rejects(f.loadReleaseReadinessCore(pathToFileURL(f.local).href), f.ReadinessCoreError);
  writeFileSync(join(dirname(f.managed), "scripts/core-scrub.mjs"), "globalThis.unreviewedCoreRan = true;");
  await assert.rejects(f.loadReleaseReadinessCore(undefined), f.ReadinessCoreError);
});

test("managed core symlinks are rejected", async (t) => {
  const f = await fixture(t);
  rmSync(f.managed);
  symlinkSync(f.local, f.managed);
  await assert.rejects(f.loadReleaseReadinessCore(pathToFileURL(f.managed).href), f.ReadinessCoreError);
});

test("a path replacement after authentication cannot change the imported code", async (t) => {
  const f = await fixture(t);
  const selected = pathToFileURL(f.managed).href;
  let replaced = false;
  let closes = 0;
  const close = fs.closeSync;
  t.mock.method(fs, "closeSync", (descriptor) => {
    close(descriptor);
    closes += 1;
    if (closes === 2) {
      writeFileSync(f.managed, "globalThis.unreviewedCoreRan = true; export const RELEASE_READINESS_VERSION = 'wrong';");
      replaced = true;
    }
  });
  syncBuiltinESMExports();
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  const core = await f.loadReleaseReadinessCore(selected);
  assert.ok(replaced);
  assert.equal(core.RELEASE_READINESS_VERSION, "0.10.0");
  assert.equal(globalThis.unreviewedCoreRan, undefined);
});

test("the tooling runner refuses a changed policy before executing it", async (t) => {
  const f = await fixture(t);
  const runner = join(dirname(dirname(f.managed)), "scripts/release-readiness/tooling-compatibility.mjs");
  mkdirSync(dirname(runner));
  copyFileSync(new URL("./release-readiness/tooling-compatibility.mjs", import.meta.url), runner);
  const url = pathToFileURL(runner);
  const policy = await import(url.href);
  assert.equal(typeof policy.assertToolingCompatibility, "function");
  for (const file of ["tooling-inputs.mjs", "tooling-compatibility.mjs"]) {
    const path = join(dirname(f.managed), "scripts", file);
    const original = readFileSync(path);
    writeFileSync(path, "globalThis.unreviewedToolingRan = true;");
    await assert.rejects(import(url.href + "?recheck=" + file), f.ReadinessCoreError);
    assert.equal(globalThis.unreviewedToolingRan, undefined);
    writeFileSync(path, original);
  }
});

test("tooling failures quote untrusted paths and omit unknown errors", async () => {
  const { describeToolingFailure, ToolingCompatibilityError } = await import("./release-readiness/tooling-compatibility.mjs");
  const message = describeToolingFailure(new ToolingCompatibilityError("INVALID_TOOLING_FILE", ["src/\n\x1b[31m.kt"]));
  assert.match(message, /INVALID_TOOLING_FILE.*src.*\.kt/u);
  assert.doesNotMatch(message, /[\n\r\x1b]/u);
  assert.equal(describeToolingFailure(new TypeError("private detail")), "tooling compatibility failed: TOOLING_CHECK_FAILED");
});
