// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import { kmacBackendMatchesProfile } from "./check_kmac_zeroization.mjs";

const correct = `0reallyme-crypto-kmac v0.5.1 (/source tree)|native
1cshake v0.2.1|zeroize
1zeroize v1.9.2|alloc,derive
`;
const minimal = correct.replace("|native\n1cshake v0.2.1|zeroize\n", "|\n");

test("KMAC graph check requires a direct zeroizing cSHAKE backend", () => {
  assert.equal(kmacBackendMatchesProfile(correct, true), true);
  assert.equal(kmacBackendMatchesProfile(correct.replace("v0.2.1|zeroize", "v0.3.0|alloc,zeroize"), true), true);
});

test("KMAC graph check requires the minimal profile to omit the backend", () => {
  assert.equal(kmacBackendMatchesProfile(minimal, false), true);
  assert.equal(kmacBackendMatchesProfile(correct, false), false);
});

for (const [name, tree] of [
  ["zeroize enabled only on a different dependency", correct.replace(
    "1cshake v0.2.1|zeroize", "1cshake v0.2.1|alloc\n1sha3 v0.12.0|zeroize",
  )],
  ["a similarly named feature", correct.replace("v0.2.1|zeroize", "v0.2.1|no-zeroize")],
  ["one unprotected backend among several", `${correct}1cshake v0.3.0|alloc\n`],
  ["a missing backend", correct.replace("1cshake v0.2.1|zeroize\n", "")],
  ["a non-KMAC root", correct.replace("reallyme-crypto-kmac", "unrelated")],
  ["an empty tree", ""],
  ["an indirect backend", correct.replace("1cshake", "2cshake")],
]) {
  test(`KMAC graph check rejects ${name}`, () => {
    assert.equal(kmacBackendMatchesProfile(tree, true), false);
  });
}

function runFixture(t, tree, exitCode = 0) {
  const root = mkdtempSync(join(tmpdir(), "kmac feature graph # "));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "scripts"));
  mkdirSync(join(root, "bin"));
  copyFileSync(fileURLToPath(new URL("./check_kmac_zeroization.mjs", import.meta.url)), join(root, "scripts/check_kmac_zeroization.mjs"));
  const trace = join(root, "calls.jsonl");
  writeFileSync(join(root, "bin/cargo"), `#!/usr/bin/env node
const { appendFileSync } = require("node:fs");
appendFileSync(${JSON.stringify(trace)}, JSON.stringify(process.argv.slice(2)) + "\\n");
process.stdout.write(process.argv.includes("--features") ? ${JSON.stringify(tree)} : ${JSON.stringify(minimal)});
process.exitCode = ${exitCode};
`, { mode: 0o700 });
  const result = spawnSync(process.execPath, [join(root, "scripts/check_kmac_zeroization.mjs")], {
    encoding: "utf8", timeout: 30_000,
    env: { ...process.env, PATH: `${join(root, "bin")}:${process.env.PATH ?? ""}` },
  });
  assert.equal(result.error, undefined);
  assert.ok(existsSync(trace), result.stderr || "cargo was not invoked");
  const calls = readFileSync(trace, "utf8").trim().split("\n").map((line) => JSON.parse(line));
  return { result, calls };
}

test("KMAC CI command checks minimal, native, and wasm graphs without dev or build feature masking", (t) => {
  const { result, calls } = runFixture(t, correct);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(calls.length, 3);
  for (const args of calls) {
    assert.equal(args[0], "tree");
    for (const argument of ["--locked", "--no-default-features", "--no-dedupe", "{p}|{f}"]) {
      assert.ok(args.includes(argument), argument);
    }
    assert.equal(args[args.indexOf("--edges") + 1], "normal");
    assert.equal(args[args.indexOf("--depth") + 1], "1");
  }
  assert.ok(calls[1].includes("native"));
  assert.ok(calls[2].includes("wasm"));
  assert.ok(calls[2].includes("wasm32-unknown-unknown"));
});

test("KMAC CI command fails on an unprotected backend", (t) => {
  const { result, calls } = runFixture(t, correct.replace("1cshake v0.2.1|zeroize", "1cshake v0.2.1|"));
  assert.equal(result.status, 1);
  assert.equal(calls.length, 2);
});

test("KMAC CI command fails when cargo cannot produce a tree", (t) => {
  const { result } = runFixture(t, correct, 1);
  assert.equal(result.status, 1);
});
