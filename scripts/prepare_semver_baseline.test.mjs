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
  "reallyme-codec-base64url": "63a59d2882216ffc65803c7dc5e16c0f13332ef6fd6bf89a9fa463e4ac422488",
  "reallyme-codec-jcs": "b9aab716a13fa90f2e7fd020d358ae3c3627cc2182e8e8e20350e0d444c37bfd",
  "reallyme-codec-multibase": "9a8cf9491f0fdac1fee809c5c357e588910a25b34ca4f934f0d8546abcddf0d8",
  "reallyme-codec-multicodec": "7b11046d159b22c1be54c40bfdda7819f34c0eddedf92f8ff9d353b56e41885d",
  "reallyme-codec-multikey": "b1caf85262e4e07c35e570f79d290fe9ce2e7ae97e6542b217427596fd8af32e",
  "reallyme-codec-pem": "a54a3f2fdf120426f17903db26cc128858754b2c54b10dded4a2b49e6ed3e10c",
};

const fixture = () => {
  const root = mkdtempSync(join(tmpdir(), "reallyme-semver-baseline-"));
  const byPath = new Map();
  for (const [path, packageName] of dependencies) {
    const entries = byPath.get(path) ?? [];
    entries.push(`dependency = { package = "${packageName}", version = "0.4.7" }`);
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
        `[[package]]\nname = "${packageName}"\nversion = "0.4.7"\n` +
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
      new RegExp(`package = "${packageName}", version = "=0\\.4\\.7"`, "u"),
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
    readFileSync(manifestPath, "utf8").replace('version = "0.4.7"', 'version = "0.4.8"'),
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
