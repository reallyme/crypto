#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { nativeManifestBytes } from "../contracts/native/scripts/native_manifest.mjs";
import { hashBoundedFile } from "./read_bounded_file.mjs";
import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, extname, relative, resolve, sep } from "node:path";

const usage = "usage: node scripts/write_native_manifest.mjs <native-root> <manifest-path>";

const fail = (message) => {
  console.error(`write native manifest failed: ${message}`);
  process.exit(1);
};

// Gradle verifies bytes from the finished archive, independently of staging.
if (process.argv[2] === "--from-digests") {
  const [, , , sha, ...values] = process.argv;
  if (values.length % 3 !== 0) fail(usage);
  const entries = [];
  for (let i = 0; i < values.length; i += 3) {
    const [path, sha256, size] = values.slice(i, i + 3);
    if (!/^[1-9][0-9]*$/u.test(size)) fail("invalid size");
    entries.push({ path, sha256, size: Number(size) });
  }
  process.stdout.write(nativeManifestBytes(sha, entries));
} else {
  writeManifest();
}

function writeManifest() {
  const [, , nativeRootArg, manifestPathArg] = process.argv;
  if (nativeRootArg === undefined || manifestPathArg === undefined) {
    fail(usage);
  }

  const nativeRoot = resolve(nativeRootArg);
  const manifestPath = resolve(manifestPathArg);

  try {
    if (!statSync(nativeRoot).isDirectory()) {
      fail(`${nativeRoot} is not a directory`);
    }
  } catch {
    fail(`${nativeRoot} does not exist`);
  }

  const nativeExtensions = new Set([".dll", ".dylib", ".so"]);

  const walk = (directory) => {
    const entries = [];
    for (const dirent of readdirSync(directory, { withFileTypes: true })) {
      const path = resolve(directory, dirent.name);
      if (dirent.isDirectory()) {
        entries.push(...walk(path));
      } else if (dirent.isFile() && nativeExtensions.has(extname(dirent.name))) {
        entries.push(path);
      }
    }
    return entries;
  };

  const gitCommitSha = () => {
    if (process.env.GITHUB_SHA !== undefined && /^[0-9a-f]{40}$/.test(process.env.GITHUB_SHA)) {
      return process.env.GITHUB_SHA;
    }
    try {
      return execFileSync("git", ["rev-parse", "HEAD"], {
        cwd: process.cwd(),
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      }).trim();
    } catch {
      fail("unable to determine git commit SHA");
    }
  };

  const entries = walk(nativeRoot).map(path => ({
    path: relative(nativeRoot, path).split(sep).join("/"),
    ...hashBoundedFile(path, 536_870_912),
  }));
  const manifest = nativeManifestBytes(gitCommitSha(), entries);
  mkdirSync(dirname(manifestPath), { recursive: true });
  writeFileSync(manifestPath, manifest);
}
