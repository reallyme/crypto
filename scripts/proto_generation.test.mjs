// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import { loadReleaseReadinessCore } from "./load_release_readiness_core.mjs";
import { checkGeneratedOwners } from "./native_buffa_readiness.mjs";
import { sdkDescriptor } from "./generate_jwk_profiles.mjs";
import { publicFacade, wireMessages } from "./generate_protobuf.mjs";

test("a secret owned view cannot escape through the native trait", () => {
  const root = "../crates/proto/tests/fixtures/guarded/generated/";
  const eager = readFileSync(new URL(root + "guarded_fixture.__view.rs", import.meta.url), "utf8");
  const lazy = readFileSync(new URL(root + "guarded_fixture.__lazy_view.rs", import.meta.url), "utf8");
  // The selector names Child. Its containing message must lose the raw handle too.
  for (const name of ["Child", "Fixture"]) {
    assert.match(eager, new RegExp(`pub struct ${name}View`, "u"));
    assert.match(lazy, new RegExp(`pub struct ${name}LazyView`, "u"));
    assert.doesNotMatch(eager, new RegExp(`\\b${name}OwnedView\\b`, "u"));
    assert.doesNotMatch(eager, new RegExp(`HasMessageView\\s+for\\s+super::super::${name}\\b`, "u"));
  }
});

test("scalar-only metadata retains its public owned-view name with clearing storage", () => {
  const facade = publicFacade({ file: [{
    name: "reallyme/crypto/v1/crypto.proto",
    package: "reallyme.crypto.v1",
    messageType: [{ name: "PublicMetadata", field: [{ name: "count", type: "TYPE_UINT32" }] }],
  }] });
  assert.match(facade, /pub type PublicMetadataOwnedView = crate::GuardedOwnedView<PublicMetadataView<'static>>;/u);
  assert.doesNotMatch(facade, /pub use crate::generated::raw::reallyme::crypto::v1::PublicMetadataOwnedView;/u);
});

test("native guards cover optional and nonoptional byte slots", () => {
  const schema = readFileSync(new URL("../crates/proto/proto/reallyme/crypto/v1/crypto.proto", import.meta.url), "utf8");
  const generated = readFileSync(new URL("../crates/proto/src/generated/buffa/reallyme.crypto.v1.crypto.rs", import.meta.url), "utf8");
  assert.equal(checkGeneratedOwners(schema, generated), null);
  assert.equal(checkGeneratedOwners(schema, generated.replace("pub secret_key: crate::PrivateBytes,", "pub secret_key: Vec<u8>,")), "CryptoKeyPair.secret_key");
});

test("CI policy and generation modes do not launch repository tests", async () => {
  // Exercise the managed checker with the authenticated core used by CI.
  // Standalone execution delegates to the runner before reaching this boundary.
  const core = new URL("../.release-readiness/core.mjs", import.meta.url).href;
  const { RELEASE_READINESS_VERSION } = await loadReleaseReadinessCore(core);
  const env = { ...process.env, RELEASE_READINESS_CORE_URL: core, RELEASE_READINESS_ENFORCED_VERSION: RELEASE_READINESS_VERSION };
  const preload = `
    import childProcess from "node:child_process";
    import { syncBuiltinESMExports } from "node:module";
    const original = childProcess.spawnSync;
    const calls = [];
    childProcess.spawnSync = (command, args, options) => {
      if (command === process.execPath && args[1] === "--check-pins") {
        return original(command, args, options);
      }
      if (command === "git" && args.length === 2 && args[0] === "ls-files" && args[1] === "-z") {
        return original(command, args, options);
      }
      calls.push(args);
      if (args[0] === "scripts/publish_crates_in_order.mjs") {
        process.stdout.write(JSON.stringify(calls));
        process.exit(73);
      }
      return { status: 0, stdout: "", stderr: "" };
    };
    syncBuiltinESMExports();
  `;
  const checker = fileURLToPath(new URL("./check_release_readiness.mjs", import.meta.url));
  const root = fileURLToPath(new URL("../", import.meta.url));
  for (const mode of [undefined, "--release-packages", "--ci-policy", "--generated-freshness",
    "--typescript-source", "--swift-source", "--kotlin-source"]) {
    const result = spawnSync(process.execPath, ["--import",
      `data:text/javascript,${encodeURIComponent(preload)}`, checker, ...(mode === undefined ? [] : [mode])],
    { cwd: root, encoding: "utf8", timeout: 10_000, env });
    assert.equal(result.error, undefined, mode);
    assert.equal(result.status, 73, result.stderr);
    const calls = JSON.parse(result.stdout);
    assert.equal(calls.filter((args) => args[0] === "--test").length,
      mode === undefined ? 1 : 0, mode);
  }
});

test("the managed checker rejects malformed dependency maps and local Codec aliases", async () => {
  const core = new URL("../.release-readiness/core.mjs", import.meta.url).href;
  const { RELEASE_READINESS_VERSION } = await loadReleaseReadinessCore(core);
  const root = fileURLToPath(new URL("../", import.meta.url));
  // Change only the manifest seen by this child, leaving the tracked package and pins intact.
  const preload = `
    import fs from "node:fs";
    import { resolve } from "node:path";
    import { syncBuiltinESMExports } from "node:module";
    const read = fs.readFileSync;
    fs.readFileSync = (path, encoding) => {
      const bytes = read(path, encoding);
      if (typeof path !== "string" || resolve(path) !== resolve("packages/ts/package.json") ||
          encoding !== "utf8") return bytes;
      const pkg = JSON.parse(bytes);
      pkg.dependencies = JSON.parse(process.env.TEST_DEPENDENCIES);
      return JSON.stringify(pkg);
    };
    syncBuiltinESMExports();
  `;
  for (const [dependencies, reason] of [
    [null, /must declare a dependency map/u],
    [[], /must declare a dependency map/u],
    [{ alias: { version: "1" } }, /versions must be strings/u],
    [{ alias: "file:../../../codec" }, /local codec package path/u],
    [{ "../../../codec": "1" }, /local codec package path/u],
    [{ "@reallyme/codec": "*" }, /must depend on published/u],
  ]) {
    const result = spawnSync(process.execPath, [
      "--import", `data:text/javascript,${encodeURIComponent(preload)}`, "scripts/check_release_readiness.mjs", "--ci-policy",
    ], { cwd: root, encoding: "utf8", timeout: 10_000, env: {
      ...process.env, RELEASE_READINESS_CORE_URL: core, RELEASE_READINESS_ENFORCED_VERSION: RELEASE_READINESS_VERSION,
      TEST_DEPENDENCIES: JSON.stringify(dependencies),
    } });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, reason);
  }
});

test("the bounded wire surface admits only owned messages from the Crypto package", () => {
  const source = wireMessages({ file: [{
    name: "reallyme/crypto/v1/crypto.proto", package: "reallyme.crypto.v1",
    messageType: [{name: "First"}, {name: "Second"}],
  }, {
    name: "external/v1/foreign.proto", package: "external.v1", messageType: [{name: "Foreign"}],
  }] });
  assert.match(source, /impl Sealed for v1::First/u);
  assert.match(source, /impl Sealed for v1::Second/u);
  assert.doesNotMatch(source, /Foreign|impl Sealed for .*View/u);
  assert.match(source, /merge_protobuf<M: WireMessage \+ ZeroizeOnDrop>/u);
});

test("the registered Crypto message set matches the compiled descriptor", () => {
  const generated = readFileSync(new URL("../crates/proto/src/generated/wire_messages.rs", import.meta.url), "utf8");
  assert.equal(generated, wireMessages(sdkDescriptor()));
});
