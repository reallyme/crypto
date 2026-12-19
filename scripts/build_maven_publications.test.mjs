// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { nativeManifestBytes } from "../contracts/native/scripts/native_manifest.mjs";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { buildLocalMavenPublications, verifyLocalNativeResources } from "./build_maven_publications.mjs";
import { MavenPublicationError, publicationLayout } from "./stage_maven_publications.mjs";

const SHA = "a".repeat(40);

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "crypto-local-maven-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const resources = join(root, "resources");
  const native = join(resources, "me/really/crypto/native");
  const entries = [];
  for (const [platform, filename] of [["linux-x86_64", "libcrypto_ffi.so"], ["linux-aarch64", "libcrypto_ffi.so"],
    ["macos-x86_64", "libcrypto_ffi.dylib"], ["macos-aarch64", "libcrypto_ffi.dylib"], ["windows-x86_64", "crypto_ffi.dll"]]) {
    mkdirSync(join(native, platform), { recursive: true });
    const bytes = Buffer.from(platform);
    writeFileSync(join(native, platform, filename), bytes);
    entries.push({ path: `${platform}/${filename}`, size: bytes.length,
      sha256: createHash("sha256").update(bytes).digest("hex") });
  }
  const manifest = nativeManifestBytes(SHA, entries);
  writeFileSync(join(native, "native-manifest.pb"), manifest);
  for (const [lane, kind] of [["kotlin", "jvm"], ["kotlin-android", "android"]]) {
    mkdirSync(join(root, "packages", lane), { recursive: true });
    writeFileSync(join(root, "packages", lane, "build.gradle.kts"), 'version = "0.4.7"\n');
    const publication = publicationLayout("0.4.7", SHA).find(({ name }) => name.startsWith(`maven-${kind}-`));
    for (const file of publication.files) {
      const target = join(root, "packages", lane, "build/repos/releases", file.source);
      mkdirSync(join(target, ".."), { recursive: true });
      writeFileSync(target, "local publication");
    }
  }
  const destination = join(root, "destination");
  const scratch = join(root, "scratch");
  mkdirSync(destination);
  mkdirSync(scratch);
  return { root, resources, native, entries, manifest, destination, scratch };
}

test("local Maven staging builds publications without querying ecosystem preflights", async (t) => {
  const f = fixture(t);
  const calls = [];
  await buildLocalMavenPublications(f.root, "0.4.7", SHA, f.destination, f.scratch, {
    environment: { KOTLIN_NATIVE_RESOURCES_DIR: f.resources, MAVEN_SIGNING_PASSWORD: "fixture-only" },
    run: (command, args) => {
      calls.push({ command, args });
      assert.notEqual(command, "gh");
      return command === "git" && args[0] === "rev-parse" ? SHA + "\n" : "";
    },
  });
  assert.ok(calls.some(({ command, args }) => command.endsWith("/kotlin/gradlew") && args.includes("publishMavenPublicationToLocalReleaseRepository")));
  assert.ok(calls.some(({ command, args }) => command.endsWith("/kotlin-android/gradlew") && args.includes("publishAndroidReleasePublicationToLocalReleaseRepository")));
  assert.ok(calls.some(({ command, args }) => command === "bash" && args[0].endsWith("kotlin-android/scripts/build-jni-libs.sh")));
  for (const publication of publicationLayout("0.4.7", SHA)) {
    for (const file of publication.files) assert.equal(readFileSync(join(f.destination, file.target), "utf8"), "local publication");
  }
});

test("native manifest encoding is deterministic and rejects inadmissible entries", (t) => {
  const { entries, manifest } = fixture(t);
  assert.deepEqual(nativeManifestBytes(SHA, [...entries].reverse()), manifest);
  const entry = entries[0];
  for (const patch of [
    { path: "../libcrypto_ffi.so" }, { sha256: "0".repeat(63) },
    { size: 0 }, { size: 0.5 }, { size: 536_870_913 },
  ]) {
    assert.throws(() => nativeManifestBytes(SHA, [{ ...entry, ...patch }]), TypeError);
  }
  assert.throws(() => nativeManifestBytes(SHA, [entry, entry]), TypeError);
  assert.throws(() => nativeManifestBytes(SHA, []), TypeError);
  assert.throws(() => nativeManifestBytes("invalid", entries), TypeError);
});

test("native manifests reject truncated, duplicated and unknown fields", async (t) => {
  const { native, manifest, resources } = fixture(t);
  for (const invalid of [
    manifest.slice(0, -1),
    Buffer.concat([manifest, Buffer.from([8, 1])]),
    Buffer.concat([manifest, Buffer.from([40, 1])]),
    Buffer.alloc(65_537),
  ]) {
    writeFileSync(join(native, "native-manifest.pb"), invalid);
    await assert.rejects(verifyLocalNativeResources(resources, SHA), MavenPublicationError);
  }
});

test("native resource manifests reject wrong revisions, modified bytes and unexpected files", async (t) => {
  const f = fixture(t);
  await verifyLocalNativeResources(f.resources, SHA);
  await assert.rejects(verifyLocalNativeResources(f.resources, "b".repeat(40)), MavenPublicationError);
  const library = join(f.native, "linux-x86_64/libcrypto_ffi.so");
  const original = readFileSync(library);
  writeFileSync(library, "modified");
  await assert.rejects(verifyLocalNativeResources(f.resources, SHA), MavenPublicationError);
  writeFileSync(library, original);
  writeFileSync(join(f.native, "private"), "local");
  await assert.rejects(verifyLocalNativeResources(f.resources, SHA), MavenPublicationError);
});

function nativeBuildRunner(f, scenario) {
  const names = f.entries.map((entry) => entry.path.split("/")[0]);
  const payloads = names.map((name) => Buffer.from(name));
  const preflight = scenario.startsWith("preflight-");
  const nativeWorkflow = preflight ? "kotlin-android-package-preflight.yml" : "jvm-native-resources.yml";
  const outcome = preflight ? scenario.slice("preflight-".length) : scenario;
  return (command, args, message, options = {}) => {
    if (command === "git") return args[0] === "rev-parse" ? SHA : "";
    if (command === "gh") {
      assert.deepEqual(args.slice(0, 3), ["api", "--hostname", "github.com"]);
      const endpoint = args[3];
      if (endpoint.includes("/workflows/")) {
        if (!endpoint.includes(`/workflows/${nativeWorkflow}/`) || outcome === "missing-run") {
          return JSON.stringify({ workflow_runs: [] });
        }
        return JSON.stringify({ workflow_runs: [{ id: 81, head_sha: outcome === "wrong-source" ? "b".repeat(40) : SHA,
          status: outcome === "in-progress" ? "in_progress" : "completed",
          conclusion: outcome === "failed" ? "failure" : "success",
          path: outcome === "wrong-workflow" ? ".github/workflows/ci.yml" : `.github/workflows/${nativeWorkflow}`,
          repository: { full_name: outcome === "wrong-repository" ? "other/crypto" : "reallyme/crypto" } }] });
      }
      if (endpoint.endsWith("/artifacts?per_page=100")) {
        const artifacts = names.map((name, index) => ({ id: index + 1, name: `kotlin-native-${name}`,
          size_in_bytes: payloads[index].length, expired: outcome === "expired",
          digest: "sha256:" + createHash("sha256").update(payloads[index]).digest("hex") }));
        if (outcome === "missing-artifact") artifacts.pop();
        if (outcome === "duplicate-artifact") artifacts.push(artifacts[0]);
        return JSON.stringify({ artifacts });
      }
      const match = /\/artifacts\/([1-5])\/zip$/u.exec(endpoint);
      assert.ok(match);
      const bytes = outcome === "bad-digest" ? Buffer.from("modified") : payloads[Number(match[1]) - 1];
      writeFileSync(options.stdio[1], bytes);
      return "";
    }
    if (command === "jar") {
      const platform = args[1].split("/").at(-1).replace(/\.zip$/u, "");
      const entry = f.entries.find((item) => item.path.startsWith(platform + "/"));
      const path = "me/really/crypto/native/" + entry.path;
      if (args[0] === "tf") return path + "\n";
      assert.equal(args[0], "xf");
      assert.equal(args[2], path);
      const target = join(options.cwd, path);
      mkdirSync(join(target, ".."), { recursive: true });
      writeFileSync(target, Buffer.from(platform));
      return "";
    }
    if (command === process.execPath && args[0].endsWith("write_native_manifest.mjs")) {
      mkdirSync(join(args[2], ".."), { recursive: true });
      writeFileSync(args[2], f.manifest);
    }
    return "";
  };
}

test("local staging can obtain only matching native-build artifacts without a package preflight", async (t) => {
  const f = fixture(t);
  await buildLocalMavenPublications(f.root, "0.4.7", SHA, f.destination, f.scratch, {
    environment: {}, run: nativeBuildRunner(f, "valid"),
  });
  assert.equal(readFileSync(join(f.destination, "me/really/crypto/0.4.7/crypto-0.4.7.jar"), "utf8"), "local publication");
});

test("local staging reuses matching Maven preflight native artifacts when the standalone build is absent", async (t) => {
  const f = fixture(t);
  const calls = [];
  const run = nativeBuildRunner(f, "preflight-valid");
  await buildLocalMavenPublications(f.root, "0.4.7", SHA, f.destination, f.scratch, {
    environment: {}, run: (command, args, ...rest) => {
      calls.push({ command, args });
      return run(command, args, ...rest);
    },
  });
  const endpoints = calls.filter(({ command }) => command === "gh").map(({ args }) => args[3]);
  assert.deepEqual(endpoints.slice(0, 2), [
    `repos/reallyme/crypto/actions/workflows/jvm-native-resources.yml/runs?status=success&head_sha=${SHA}&per_page=100`,
    `repos/reallyme/crypto/actions/workflows/kotlin-android-package-preflight.yml/runs?status=success&head_sha=${SHA}&per_page=100`,
  ]);
  assert.equal(endpoints.filter((endpoint) => endpoint.endsWith("/zip")).length, 5);
  await verifyLocalNativeResources(join(f.scratch, "native-resources"), SHA);
  assert.equal(readFileSync(join(f.destination, "me/really/crypto/0.4.7/crypto-0.4.7.jar"), "utf8"), "local publication");
});

for (const scenario of ["wrong-source", "expired", "bad-digest", "preflight-wrong-source", "preflight-expired",
  "preflight-bad-digest", "preflight-wrong-workflow", "preflight-wrong-repository", "preflight-failed",
  "preflight-in-progress", "preflight-missing-run", "preflight-missing-artifact", "preflight-duplicate-artifact"]) {
  test(`local staging rejects ${scenario} native-build artifacts`, async (t) => {
    const f = fixture(t);
    const run = nativeBuildRunner(f, scenario);
    await assert.rejects(buildLocalMavenPublications(f.root, "0.4.7", SHA, f.destination, f.scratch, {
      environment: {}, run: (command, args, ...rest) => {
        assert.ok(!command.endsWith("/gradlew"));
        assert.ok(command !== "bash");
        return run(command, args, ...rest);
      },
    }), MavenPublicationError);
  });
}

test("native resource directories and libraries cannot be symlinks", async (t) => {
  const f = fixture(t);
  const alias = join(f.root, "alias");
  symlinkSync(f.resources, alias);
  await assert.rejects(verifyLocalNativeResources(alias, SHA), MavenPublicationError);
  const library = join(f.native, "linux-x86_64/libcrypto_ffi.so");
  rmSync(library);
  symlinkSync(join(f.native, "linux-aarch64/libcrypto_ffi.so"), library);
  await assert.rejects(verifyLocalNativeResources(f.resources, SHA), MavenPublicationError);
});

test("local builds stop before publication when the checkout or package versions disagree", async (t) => {
  const f = fixture(t);
  let calls = 0;
  await assert.rejects(buildLocalMavenPublications(f.root, "0.4.7", SHA, f.destination, f.scratch, {
    environment: { KOTLIN_NATIVE_RESOURCES_DIR: f.resources },
    run: () => { calls += 1; return "b".repeat(40); },
  }), MavenPublicationError);
  assert.equal(calls, 1);
  writeFileSync(join(f.root, "packages/kotlin/build.gradle.kts"), 'version = "0.4.4"\n');
  calls = 0;
  await assert.rejects(buildLocalMavenPublications(f.root, "0.4.7", SHA, f.destination, f.scratch, {
    run: () => { calls += 1; return ""; },
  }), MavenPublicationError);
  assert.equal(calls, 0);
});
