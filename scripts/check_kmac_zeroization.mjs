#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const MAX_TREE_BYTES = 8 * 1024 * 1024;

export function kmacBackendMatchesProfile(tree, expectBackend) {
  if (typeof tree !== "string") return false;
  const [rootPackage, ...dependencies] = tree.trimEnd().split(/\r?\n/u);
  if (!/^0reallyme-crypto-kmac v[^|\s]+(?: [^|]+)?\|[^|]*$/u.test(rootPackage)) return false;

  let hasBackend = false;
  for (const line of dependencies) {
    const dependency = /^1([\w-]+) v[^|\s]+(?: [^|]+)?\|([^|]*)$/u.exec(line);
    if (dependency === null) return false;
    if (dependency[1] === "cshake") {
      // Inspect the active features on KMAC's direct backend.
      if (!dependency[2].split(",").includes("zeroize")) return false;
      hasBackend = true;
    }
  }
  return hasBackend === expectBackend;
}

function checkKmacZeroization() {
  for (const [expectBackend, options] of [
    [false, ["--no-default-features"]],
    [true, ["--no-default-features", "--features", "native"]],
    [true, ["--no-default-features", "--features", "wasm", "--target", "wasm32-unknown-unknown"]],
  ]) {
    const result = spawnSync("cargo", [
      "tree", "--locked", "--color", "never", "--package", "reallyme-crypto-kmac",
      "--edges", "normal", "--depth", "1", "--prefix", "depth", "--no-dedupe",
      "--format", "{p}|{f}", ...options,
    ], { cwd: root, encoding: "utf8", maxBuffer: MAX_TREE_BYTES, timeout: 60_000 });
    if (result.error !== undefined || result.status !== 0 || !kmacBackendMatchesProfile(result.stdout, expectBackend)) {
      process.stderr.write("KMAC dependency check failed: cSHAKE must be absent in the minimal graph and zeroizing in the native and wasm graphs\n");
      return 1;
    }
  }
  process.stdout.write("KMAC zeroization check passed: minimal, native, and wasm dependency graphs\n");
  return 0;
}

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = checkKmacZeroization();
}
