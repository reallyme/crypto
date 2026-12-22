#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { copyFileSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageDirectory = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repositoryDirectory = resolve(packageDirectory, "../..");

export class PackageError extends Error {
  constructor(code) {
    super(code);
    this.name = "PackageError";
    this.code = code;
  }
}

function copyRegularTree(source, destination) {
  const info = lstatSync(source);
  if (info.isDirectory()) {
    mkdirSync(destination);
    for (const name of readdirSync(source).sort()) {
      copyRegularTree(join(source, name), join(destination, name));
    }
  } else if (info.isFile()) {
    copyFileSync(source, destination);
  } else {
    throw new PackageError("NON_REGULAR_BUILD_INPUT");
  }
}

function validateTarget(value, depth = 0) {
  if (depth > 32) throw new PackageError("INVALID_EXPORT_TARGET");
  if (typeof value === "string") {
    if (!value.startsWith("./dist/") || value.split("/").includes("..")) {
      throw new PackageError("INVALID_EXPORT_TARGET");
    }
    return;
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    for (const target of Object.values(value)) validateTarget(target, depth + 1);
    return;
  }
  throw new PackageError("INVALID_EXPORT_TARGET");
}

export function stagePackage(source, destination) {
  const input = join(source, "package.json");
  const info = lstatSync(input);
  if (!info.isFile() || !info.size || info.size > 1_048_576) throw new PackageError("INVALID_PACKAGE_MANIFEST");
  // Inspect the exact manifest npm will consume. A fresh stage also keeps
  // Node's module cache independent of earlier builds in the same process.
  mkdirSync(destination);
  const path = resolve(destination, "package.json");
  copyFileSync(input, path);
  const load = createRequire(import.meta.url);
  const resolved = load.resolve(path);
  let manifest;
  try {
    manifest = load(resolved);
  } catch {
    throw new PackageError("INVALID_PACKAGE_MANIFEST");
  } finally {
    delete load.cache[resolved];
  }
  const files = ["dist", "LICENSE", "README.md"];
  if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest) ||
      !Array.isArray(manifest.files) || manifest.files.length !== files.length ||
      !files.every((name, index) => manifest.files[index] === name) ||
      manifest.name !== "@reallyme/crypto" || typeof manifest.version !== "string" ||
      !/^[0-9]+\.[0-9]+\.[0-9]+$/u.test(manifest.version) || typeof manifest.main !== "string" || typeof manifest.types !== "string" ||
      manifest.exports === null || typeof manifest.exports !== "object" || Array.isArray(manifest.exports)) {
    throw new PackageError("INVALID_PACKAGE_MANIFEST");
  }
  validateTarget(manifest.main);
  validateTarget(manifest.types);
  validateTarget(manifest.exports);
  copyRegularTree(join(source, "dist"), join(destination, "dist"));
  for (const name of ["LICENSE", "README.md"]) copyRegularTree(join(source, name), join(destination, name));
  return manifest.version;
}

function checkedRun(command, args, cwd, env = process.env) {
  const result = spawnSync(command, args, { cwd, env, stdio: "inherit" });
  if (result.error !== undefined || result.status !== 0) throw new PackageError("PACKAGE_COMMAND_FAILED");
}

export function packArchive(stage, version, output, cache) {
  mkdirSync(output, { recursive: true });
  checkedRun("npm", ["pack", "--ignore-scripts", "--pack-destination", output], stage,
    { ...process.env, npm_config_cache: cache });
  const archive = join(output, `reallyme-crypto-${version}.tgz`);
  const packed = spawnSync("tar", ["-xOzf", archive, "package/package.json"], { maxBuffer: 1_048_576 });
  if (packed.status !== 0 || !packed.stdout.equals(readFileSync(join(packageDirectory, "package.json")))) {
    throw new PackageError("INVALID_PACKAGE_IDENTITY");
  }
  checkedRun("python3", ["-B", "scripts/check_release_privacy.py", "--archive",
    archive, "--source-root", "packages/ts", "--strip-components", "1"],
  repositoryDirectory);
  return archive;
}

function main() {
  const args = process.argv.slice(2);
  if (args.length !== 1 || !isAbsolute(args[0])) throw new PackageError("ABSOLUTE_OUTPUT_DIRECTORY_REQUIRED");
  const output = args[0];
  const scratch = mkdtempSync(join(tmpdir(), "crypto-npm-publication-"));
  try {
    checkedRun("python3", ["-B", "scripts/check_repository_privacy.py", "--index"], repositoryDirectory);
    const stage = join(scratch, "package");
    const version = stagePackage(packageDirectory, stage);
    checkedRun("python3", ["-B", "scripts/check_release_privacy.py", "--directory", stage,
      "--source-root", "packages/ts"], repositoryDirectory);
    packArchive(stage, version, output, join(scratch, "cache"));
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`npm publication failed [${error instanceof PackageError ? error.code : "PACKAGE_IO_FAILED"}]\n`);
    process.exitCode = 1;
  }
}
