// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { prepareSemverBaseline, SemverBaselineError } from "./prepare_semver_baseline.mjs";

const dependencies = [
  ["crates/crypto/dispatch/Cargo.toml", "reallyme-codec-multikey"],
  ["crates/p256/Cargo.toml", "reallyme-codec-pem"],
  ["crates/jwk/Cargo.toml", "reallyme-codec-base64url"],
  ["crates/jwk/Cargo.toml", "reallyme-codec-jcs"],
  ["crates/jwk-multikey/Cargo.toml", "reallyme-codec-multikey"],
  ["crates/jwk-multikey/Cargo.toml", "reallyme-codec-base64url"],
];

const checksums = {
  "reallyme-codec-base64url": "48aa041b5ef855590c922fa367b667b7491f1473f4c995a8c1b2a7b48d0735c8",
  "reallyme-codec-jcs": "151d308e693b7c7acd0852b12b041876d201172859d6923463d2a34f190a8337",
  "reallyme-codec-multibase": "100cb9d522bd078c435718f68e5e9f7c0f5c01cf594e3e27b4c98b38b7361f5e",
  "reallyme-codec-multicodec": "2097fec41c5f00da0f4d15521e62057b5a28b618d78a0919b6a42da889977746",
  "reallyme-codec-multikey": "2e29337fcb2fc73b2e45e8de7b4424cce01ff01e438fc43c4dec99a8b08bc6f2",
  "reallyme-codec-pem": "9dff25d322b64a5b0cf0480779126600866d1193d0d5f82b53c07cdb67e56fc4",
};

const fixture = () => {
  const root = mkdtempSync(join(tmpdir(), "reallyme-semver-baseline-"));
  const byPath = new Map();
  for (const [path, packageName] of dependencies) {
    const entries = byPath.get(path) ?? [];
    entries.push(`dependency = { package = "${packageName}", version = "0.4.6" }`);
    byPath.set(path, entries);
  }
  for (const [path, lines] of byPath) {
    const absolutePath = join(root, path);
    mkdirSync(dirname(absolutePath), { recursive: true });
    writeFileSync(absolutePath, `${lines.join("\n")}\n`, "utf8");
  }
  const lockfile = Object.entries(checksums)
    .map(
      ([packageName, checksum]) =>
        `[[package]]\nname = "${packageName}"\nversion = "0.4.6"\n` +
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n' +
        `checksum = "${checksum}"\n`,
    )
    .join("\n");
  writeFileSync(join(root, "Cargo.lock"), lockfile, "utf8");
  return root;
};

test("freezes reviewed baseline codec dependencies to the lockfile patch version", () => {
  const root = fixture();
  prepareSemverBaseline(root);
  for (const [path, packageName] of dependencies) {
    const manifest = readFileSync(join(root, path), "utf8");
    assert.match(
      manifest,
      new RegExp(`package = "${packageName}", version = "=0\\.4\\.6"`, "u"),
    );
  }
});

test("rejects a changed registry checksum", () => {
  const root = fixture();
  const lockPath = join(root, "Cargo.lock");
  writeFileSync(lockPath, readFileSync(lockPath, "utf8").replace(/checksum = "[^"]+"/u, 'checksum = "changed"'));
  assert.throws(
    () => prepareSemverBaseline(root),
    (error) => error instanceof SemverBaselineError && error.code === "INVALID_LOCKFILE",
  );
});

test("rejects dependency drift and a repeated preparation", () => {
  const root = fixture();
  const manifestPath = join(root, dependencies[0][0]);
  writeFileSync(
    manifestPath,
    readFileSync(manifestPath, "utf8").replace('version = "0.4.6"', 'version = "0.4.7"'),
  );
  assert.throws(
    () => prepareSemverBaseline(root),
    (error) => error instanceof SemverBaselineError && error.code === "INVALID_DEPENDENCY",
  );

  const cleanRoot = fixture();
  prepareSemverBaseline(cleanRoot);
  assert.throws(
    () => prepareSemverBaseline(cleanRoot),
    (error) => error instanceof SemverBaselineError && error.code === "INVALID_DEPENDENCY",
  );
});

test("rejects symlinked and oversized baseline inputs", () => {
  const symlinkRoot = fixture();
  const lockPath = join(symlinkRoot, "Cargo.lock");
  const symlinkTarget = join(symlinkRoot, "reviewed-lockfile-copy");
  writeFileSync(symlinkTarget, readFileSync(lockPath));
  unlinkSync(lockPath);
  symlinkSync(symlinkTarget, lockPath);
  assert.throws(
    () => prepareSemverBaseline(symlinkRoot),
    (error) => error instanceof SemverBaselineError && error.code === "INVALID_FILE",
  );

  const oversizedRoot = fixture();
  writeFileSync(join(oversizedRoot, dependencies[0][0]), "x".repeat(65_537), "utf8");
  assert.throws(
    () => prepareSemverBaseline(oversizedRoot),
    (error) => error instanceof SemverBaselineError && error.code === "INVALID_FILE",
  );
});
