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

// The tagged 0.5.1 release is the immutable baseline for the current API check.
export const RUST_SEMVER_BASELINE_COMMIT = "119e6c01dc5672348cff7aee0f0d0ec2a6808aa4";

const BASELINE_CODEC_VERSION = "0.4.7";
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
  "reallyme-codec-base64url": "63a59d2882216ffc65803c7dc5e16c0f13332ef6fd6bf89a9fa463e4ac422488",
  "reallyme-codec-jcs": "b9aab716a13fa90f2e7fd020d358ae3c3627cc2182e8e8e20350e0d444c37bfd",
  "reallyme-codec-multibase": "9a8cf9491f0fdac1fee809c5c357e588910a25b34ca4f934f0d8546abcddf0d8",
  "reallyme-codec-multicodec": "7b11046d159b22c1be54c40bfdda7819f34c0eddedf92f8ff9d353b56e41885d",
  "reallyme-codec-multikey": "b1caf85262e4e07c35e570f79d290fe9ce2e7ae97e6542b217427596fd8af32e",
  "reallyme-codec-pem": "a54a3f2fdf120426f17903db26cc128858754b2c54b10dded4a2b49e6ed3e10c",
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
