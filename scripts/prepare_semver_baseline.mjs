#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// The tagged 0.5.0 release is the immutable baseline for the current API check.
export const RUST_SEMVER_BASELINE_COMMIT = "360d188a61b4b21a1814a325dbac5a12fffcd364";

const BASELINE_CODEC_VERSION = "0.4.6";
const MAX_MANIFEST_BYTES = 65_536;
const MAX_LOCKFILE_BYTES = 524_288;

const BASELINE_DEPENDENCIES = Object.freeze([
  Object.freeze({
    path: "crates/crypto/dispatch/Cargo.toml",
    packageName: "reallyme-codec-multikey",
  }),
  Object.freeze({
    path: "crates/p256/Cargo.toml",
    packageName: "reallyme-codec-pem",
  }),
  Object.freeze({
    path: "crates/jwk/Cargo.toml",
    packageName: "reallyme-codec-base64url",
  }),
  Object.freeze({
    path: "crates/jwk/Cargo.toml",
    packageName: "reallyme-codec-jcs",
  }),
  Object.freeze({
    path: "crates/jwk-multikey/Cargo.toml",
    packageName: "reallyme-codec-multikey",
  }),
  Object.freeze({
    path: "crates/jwk-multikey/Cargo.toml",
    packageName: "reallyme-codec-base64url",
  }),
]);

const BASELINE_CHECKSUMS = Object.freeze({
  "reallyme-codec-base64url": "48aa041b5ef855590c922fa367b667b7491f1473f4c995a8c1b2a7b48d0735c8",
  "reallyme-codec-jcs": "151d308e693b7c7acd0852b12b041876d201172859d6923463d2a34f190a8337",
  "reallyme-codec-multibase": "100cb9d522bd078c435718f68e5e9f7c0f5c01cf594e3e27b4c98b38b7361f5e",
  "reallyme-codec-multicodec": "2097fec41c5f00da0f4d15521e62057b5a28b618d78a0919b6a42da889977746",
  "reallyme-codec-multikey": "2e29337fcb2fc73b2e45e8de7b4424cce01ff01e438fc43c4dec99a8b08bc6f2",
  "reallyme-codec-pem": "9dff25d322b64a5b0cf0480779126600866d1193d0d5f82b53c07cdb67e56fc4",
});

const ERROR_MESSAGES = Object.freeze({
  INVALID_ARGUMENT: "the semver baseline path is invalid",
  INVALID_CHECKOUT: "the semver baseline checkout does not match the reviewed commit",
  INVALID_FILE: "a semver baseline file is missing, unsafe, or outside its size boundary",
  INVALID_DEPENDENCY: "the semver baseline dependency policy does not match the reviewed release",
  INVALID_LOCKFILE: "the semver baseline lockfile provenance does not match the reviewed release",
  WRITE_FAILED: "the semver baseline dependency freeze could not be written",
});

export class SemverBaselineError extends Error {
  constructor(code) {
    const acceptedCode = Object.hasOwn(ERROR_MESSAGES, code) ? code : "INVALID_FILE";
    super(ERROR_MESSAGES[acceptedCode]);
    this.name = "SemverBaselineError";
    this.code = acceptedCode;
  }
}

const fail = (code) => {
  throw new SemverBaselineError(code);
};

const readRegularFile = (path, maximumBytes) => {
  if (!Number.isInteger(constants.O_NOFOLLOW)) {
    fail("INVALID_FILE");
  }
  let descriptor;
  try {
    descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    const status = fstatSync(descriptor);
    if (!status.isFile() || status.size === 0 || status.size > maximumBytes) {
      fail("INVALID_FILE");
    }

    // Keep validation and reads bound to the same descriptor so a baseline
    // file cannot be replaced with a symlink between the two operations.
    const buffer = Buffer.alloc(status.size + 1);
    let totalLength = 0;
    while (totalLength < buffer.length) {
      const bytesRead = readSync(
        descriptor,
        buffer,
        totalLength,
        buffer.length - totalLength,
        null,
      );
      if (bytesRead === 0) {
        break;
      }
      totalLength += bytesRead;
      if (totalLength > status.size || totalLength > maximumBytes) {
        fail("INVALID_FILE");
      }
    }
    if (totalLength === 0 || totalLength !== status.size) {
      fail("INVALID_FILE");
    }
    return buffer.subarray(0, totalLength).toString("utf8");
  } catch {
    fail("INVALID_FILE");
  } finally {
    if (descriptor !== undefined) {
      closeSync(descriptor);
    }
  }
};

const escapeRegExpLiteral = (value) => value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");

const assertLockfileProvenance = (root) => {
  const lockfile = readRegularFile(resolve(root, "Cargo.lock"), MAX_LOCKFILE_BYTES);
  for (const [packageName, checksum] of Object.entries(BASELINE_CHECKSUMS)) {
    const block = new RegExp(
      `name = "${escapeRegExpLiteral(packageName)}"\\n` +
        `version = "${escapeRegExpLiteral(BASELINE_CODEC_VERSION)}"\\n` +
        'source = "registry\\+https://github\\.com/rust-lang/crates\\.io-index"\\n' +
        `checksum = "${checksum}"`,
      "u",
    );
    if (!block.test(lockfile)) {
      fail("INVALID_LOCKFILE");
    }
  }
};

export const prepareSemverBaseline = (root) => {
  assertLockfileProvenance(root);
  const manifests = new Map();
  for (const dependency of BASELINE_DEPENDENCIES) {
    const manifestPath = resolve(root, dependency.path);
    const manifest = manifests.get(manifestPath) ?? readRegularFile(manifestPath, MAX_MANIFEST_BYTES);
    const oldNeedle =
      `package = "${dependency.packageName}", version = "${BASELINE_CODEC_VERSION}"`;
    const frozenNeedle =
      `package = "${dependency.packageName}", version = "=${BASELINE_CODEC_VERSION}"`;
    if (manifest.split(oldNeedle).length !== 2 || manifest.includes(frozenNeedle)) {
      fail("INVALID_DEPENDENCY");
    }
    manifests.set(manifestPath, manifest.replace(oldNeedle, frozenNeedle));
  }
  try {
    for (const [path, contents] of manifests) {
      writeFileSync(path, contents, { encoding: "utf8", flag: "w" });
    }
  } catch {
    fail("WRITE_FAILED");
  }
};

const validateCheckout = (root) => {
  const result = spawnSync("git", ["-C", root, "rev-parse", "HEAD"], {
    encoding: "utf8",
    stdio: "pipe",
  });
  if (
    result.error !== undefined ||
    result.status !== 0 ||
    result.stdout.trim() !== RUST_SEMVER_BASELINE_COMMIT
  ) {
    fail("INVALID_CHECKOUT");
  }
};

const isMain =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    if (process.argv.length !== 3) {
      fail("INVALID_ARGUMENT");
    }
    const baselineRoot = realpathSync(resolve(process.argv[2]));
    validateCheckout(baselineRoot);
    prepareSemverBaseline(baselineRoot);
    console.log(`prepared Rust semver baseline at ${RUST_SEMVER_BASELINE_COMMIT}`);
  } catch (error) {
    if (error instanceof SemverBaselineError) {
      console.error(`semver baseline preparation failed [${error.code}]: ${error.message}`);
    } else {
      console.error("semver baseline preparation failed [INVALID_ARGUMENT]: invalid baseline input");
    }
    process.exitCode = 1;
  }
}
