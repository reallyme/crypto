// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync,
  unlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const repositoryRoot = fileURLToPath(new URL("../", import.meta.url));
const runnerPath = "scripts/run_pinned_release_readiness.mjs";
const checkerPath = "scripts/check_release_readiness.mjs";
const corePath = ".release-readiness/core.mjs";
const pinnedInputs = [
  { path: "scripts/publish_crates_in_order.mjs", maximumBytes: 524_288 },
  { path: "scripts/publish_retry_policy.mjs", maximumBytes: 524_288 },
  { path: "crates/proto/tests/fixtures/guarded/buf.gen.yaml", maximumBytes: 524_288 },
  { path: "scripts/generate_descriptor_reader.mjs", maximumBytes: 524_288 },
  { path: "scripts/gen/file_descriptor_set.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_publication.mjs", maximumBytes: 524_288 },
  { path: "scripts/gen/publication.mjs", maximumBytes: 524_288 },
  { path: "contracts/tooling/reallyme/crypto/tooling/v1/publication.proto", maximumBytes: 524_288 },
  { path: "contracts/tooling/buf.yaml", maximumBytes: 524_288 },
  { path: "scripts/gen/cargo_metadata.py", maximumBytes: 524_288 },
  { path: "scripts/generate_python_readers.mjs", maximumBytes: 524_288 },
  { path: "scripts/gen/vector_metadata.py", maximumBytes: 524_288 },
  { path: "scripts/gen/external_provenance.py", maximumBytes: 524_288 },
  { path: "scripts/gen/fixture_records.py", maximumBytes: 524_288 },
  { path: "scripts/gen/reference_vectors.rs", maximumBytes: 524_288 },
  { path: "scripts/generate_protobuf.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_facade_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_jwk_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_hash_operations.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_request_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_key_wrap_views.mjs", maximumBytes: 524_288 },
  { path: "packages/ts/scripts/protoc-gen-crypto-views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_aead_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_rust_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_error_contract.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_contract_constants.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_hpke_constants.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_argon_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_concat_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_sdk_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_vector_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/redact_sdk_proto_debug.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_compare_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_algorithm_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_dispatch_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_kotlin_jwk.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_dispatch_proofs.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_hpke_proofs.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_jwk_profiles.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_sdk_algorithms.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_wasm_declarations.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_value_adapters.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_native_adapters.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_policy_enums.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_jni_bindings.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_kotlin_facade.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_swift_facade.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_typescript_facade.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_transport_bindings.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_sdk_operations.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_random_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_identity_encodings.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_bip340_bindings.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_curve_keypairs.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_swift_seed_providers.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_domain_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_jwk_admission.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_hpke_backends.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_x448_bindings.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_signing_owners.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_platform_handles.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_wire_error_owners.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_native_jwk.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_sdk_errors.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_prime_agreement.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_kdf_operations.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_hkdf_views.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_lattice_widths.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_json_admission.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_curve_widths.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_sdk_widths.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_wire_limits.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_jwk_identifiers.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_aead_bindings.mjs", maximumBytes: 524_288 },
  { path: "scripts/generate_buffer_bindings.mjs", maximumBytes: 524_288 },
  { path: "scripts/check_local_proto_tools.mjs", maximumBytes: 524_288 },
  { path: "scripts/install_local_proto_tools.sh", maximumBytes: 524_288 },
  { path: "scripts/proto_scalar_policy.mjs", maximumBytes: 524_288 },
  { path: "scripts/check_release_readiness.mjs", maximumBytes: 524_288 },
  { path: ".release-readiness/core.mjs", maximumBytes: 262_144 },
  { path: "scripts/crypto_operation_route_readiness.mjs", maximumBytes: 524_288 },
  { path: "scripts/workflow_gate_policy.mjs", maximumBytes: 524_288 },
  { path: "scripts/release-readiness/tooling-compatibility.mjs", maximumBytes: 524_288 },
  { path: "scripts/verify_release_attestation.mjs", maximumBytes: 524_288 },
  { path: "scripts/native_buffa_readiness.mjs", maximumBytes: 524_288 },
  { path: "scripts/read_bounded_file.mjs", maximumBytes: 524_288 },
  { path: "scripts/load_release_readiness_core.mjs", maximumBytes: 524_288 },
];
// Any attempted upstream request must fail the test, even on a connected host.
const forbidNetwork = `data:text/javascript,${encodeURIComponent("globalThis.fetch = () => { process.exit(97); };")}`;

// Strip the outer runner's RELEASE_READINESS_CORE_URL so isolated fixtures
// authenticate their own .release-readiness package instead of failing against
// the parent repository's core URL.
const fixtureEnvironment = (env = process.env) => {
  const environment = { ...env };
  delete environment.RELEASE_READINESS_CORE_URL;
  return environment;
};

const verifyPins = (root, args = ["--check-pins"], options = {}) => {
  const { preload = forbidNetwork, env, ...spawnOptions } = options;
  return spawnSync(
    process.execPath,
    ["--import", preload, join(root, runnerPath), ...args],
    {
      cwd: root,
      encoding: "utf8",
      timeout: 10_000,
      ...spawnOptions,
      env: fixtureEnvironment(env),
    },
  );
};

const localEnvironment = () => {
  const environment = fixtureEnvironment();
  delete environment.CI;
  return environment;
};

const fixture = (context) => {
  const root = mkdtempSync(join(tmpdir(), "crypto readiness # "));
  context.after(() => rmSync(root, { recursive: true, force: true }));
  for (const path of [runnerPath, ...pinnedInputs.map((input) => input.path)]) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    copyFileSync(join(repositoryRoot, path), join(root, path));
  }
  for (const path of [".release-readiness/scripts", ".release-readiness/templates/cla.yaml", ".release-readiness/package.json"]) {
    cpSync(join(repositoryRoot, path), join(root, path), { recursive: true });
  }
  return root;
};

const replaceChecker = (root, source) => {
  const target = join(root, "scripts/check_release_readiness.mjs");
  const digest = createHash("sha256").update(source).digest("hex");
  writeFileSync(target, source);
  const runner = join(root, runnerPath);
  writeFileSync(runner, readFileSync(runner, "utf8").replace(
    /const LOCAL_CHECKER_SHA256 =\n  "[a-f0-9]{64}";/u,
    `const LOCAL_CHECKER_SHA256 =\n  "${digest}";`,
  ));
};

const assertRejected = (result) => {
  assert.equal(result.error, undefined);
  assert.equal(result.signal, null);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /^pinned release readiness failed:/u);
};

test("repository policy pins pass without fetching upstream or executing the checker", () => {
  const result = verifyPins(repositoryRoot);
  assert.equal(result.error, undefined);
  assert.equal(result.signal, null);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, "");
});

test("pin-only verification never starts the checker", (context) => {
  const root = fixture(context);
  replaceChecker(root, "process.exit(79);\n");
  const result = verifyPins(root);
  assert.equal(result.status, 0, result.stderr);
});

test("a modified CLA workflow template fails package authentication", (context) => {
  const root = fixture(context);
  writeFileSync(join(root, ".release-readiness/templates/cla.yaml"), "name: changed");
  assertRejected(verifyPins(root));
});

test("a changed package module fails pin verification", (context) => {
  const root = fixture(context);
  writeFileSync(join(root, ".release-readiness/scripts/core-protobuf.mjs"), "process.exit(95);");
  assertRejected(verifyPins(root));
});

// Capture the process boundary without running repository policy on a partial fixture.
const captureRunner = `data:text/javascript,${encodeURIComponent(`
  import child from "node:child_process";
  import { syncBuiltinESMExports } from "node:module";
  child.spawnSync = (command, [path, ...args], options) => {
    if (command !== process.execPath || path !== ".release-readiness/scripts/run-consumer-check.mjs") process.exit(96);
    process.stdout.write(JSON.stringify({ args, cwd: options.cwd, publicRepo: options.env.RELEASE_READINESS_PUBLIC_REPO }));
    return { status: 73 };
  };
  syncBuiltinESMExports();
`)}`;

test("full invocations use verified local inputs and preserve checker modes and status", (context) => {
  const root = fixture(context);
  replaceChecker(root, 'process.stdout.write(JSON.stringify(process.argv.slice(2))); process.exit(73);\n');
  for (const args of [[], ["--ci-policy"]]) {
    const result = verifyPins(root, args, { preload: captureRunner });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 73, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout).args, args);
    assert.equal(JSON.parse(result.stdout).publicRepo, "true");
    assert.equal(result.stderr, "");
  }
});

test("scoped jobs authenticate workflows first and cannot issue full source receipts", (context) => {
  const root = fixture(context);
  const preload = `data:text/javascript,${encodeURIComponent(`
    import child from "node:child_process";
    import { syncBuiltinESMExports } from "node:module";
    let verified = false;
    child.spawnSync = (command, [path, ...args], { env }) => {
      if (command !== process.execPath) process.exit(96);
      if (path === ".release-readiness/scripts/run-consumer-check.mjs" &&
          args.length === 1 && args[0] === "--check-workflows") {
        verified = true;
        return { status: 0 };
      }
      if (!verified || path !== "scripts/check_release_readiness.mjs" ||
          env.RELEASE_READINESS_SOURCE_POLICY_FD !== undefined ||
          !env.RELEASE_READINESS_CORE_URL.endsWith("/.release-readiness/core.mjs") ||
          env.RELEASE_READINESS_ENFORCED_VERSION !== "0.9.24") process.exit(97);
      process.stdout.write(JSON.stringify(args));
      return { status: 73 };
    };
    syncBuiltinESMExports();
  `)}`;
  for (const mode of ["--generated-freshness", "--release-packages",
    "--typescript-source", "--swift-source", "--kotlin-source"]) {
    const blocked = verifyPins(root, [mode], { preload: captureRunner });
    assert.equal(blocked.status, 1);
    assert.match(blocked.stderr, /shared workflow verification failed/u);
    const result = verifyPins(root, [mode], { preload, env: { RELEASE_READINESS_SOURCE_POLICY_FD: "3" } });
    assert.equal(result.status, 73, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), [mode]);
  }
});

test("checker modes cannot be combined or disguised as pin-only verification", (context) => {
  const root = fixture(context);
  replaceChecker(root, "process.exit(79);\n");
  const modes = ["--ci-policy", "--generated-freshness", "--release-packages",
    "--typescript-source", "--swift-source", "--kotlin-source"];
  for (const first of modes) {
    assertRejected(verifyPins(root, ["--check-pins", first]));
    assertRejected(verifyPins(root, [first, first]));
    for (const second of modes) {
      if (first !== second) {
        assertRejected(verifyPins(root, [first, second]));
      }
    }
  }
});

test("runner resolves policy and checker working directory from its own repository", (context) => {
  const root = fixture(context);
  replaceChecker(root, "process.stdout.write(process.cwd());\n");
  const result = verifyPins(root, [], { cwd: tmpdir(), preload: captureRunner });
  assert.equal(result.status, 73, result.stderr);
  assert.equal(realpathSync(JSON.parse(result.stdout).cwd), realpathSync(root));
  writeFileSync(join(root, corePath), "modified core\n");
  assertRejected(verifyPins(root, ["--check-pins"], { cwd: repositoryRoot }));
});

test("explicit upstream verification authenticates downloaded bytes and request policy", (context) => {
  const root = fixture(context);
  const source = `
    import { readFileSync } from "node:fs";
    globalThis.fetch = async (url, options) => {
      if (url !== "https://raw.githubusercontent.com/reallyme/release-readiness/bbc691f2c24b5356796f7f6dde605376b3c783ce/core.mjs" ||
          options.redirect !== "error" || options.cache !== "no-store" ||
          !(options.signal instanceof AbortSignal)) {
        process.exit(96);
      }
      return new Response(readFileSync(${JSON.stringify(join(root, corePath))}));
    };
  `;
  const result = verifyPins(root, ["--check-pins", "--verify-upstream"], {
    preload: `data:text/javascript,${encodeURIComponent(source)}`,
  });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr);
});

for (const [label, response, failure] of [
  ["unavailable upstream", "Promise.reject(new TypeError())", "could not be fetched"],
  ["unsuccessful response", 'new Response("failure", { status: 503 })', "invalid response"],
  ["missing body", "new Response(null)", "invalid response"],
  ["modified bytes", 'new Response("unreviewed core")', "digest does not match"],
  ["empty body", 'new Response("")', "core is empty"],
  ["oversized body", "new Response(new Uint8Array(262_145))", "exceeds the accepted boundary"],
  ["invalid content length", 'new Response("x", { headers: { "content-length": "-1" } })', "invalid content length"],
  ["oversized content length", 'new Response("x", { headers: { "content-length": "262145" } })', "length is outside the accepted boundary"],
  ["interrupted body", "new Response(new ReadableStream({ start(controller) { controller.error(new TypeError()); } }))", "response could not be read"],
]) {
  test(`explicit upstream verification rejects ${label}`, () => {
    const source = `globalThis.fetch = async () => ${response};`;
    const result = verifyPins(repositoryRoot, ["--check-pins", "--verify-upstream"], {
      preload: `data:text/javascript,${encodeURIComponent(source)}`,
    });
    assertRejected(result);
    assert.ok(result.stderr.includes(failure), result.stderr);
  });
}

test("explicit checker pin refresh is local, reviewable, and idempotent", (context) => {
  const root = fixture(context);
  const runner = join(root, runnerPath);
  const before = readFileSync(runner, "utf8");
  const checker = join(root, checkerPath);
  writeFileSync(checker, `${readFileSync(checker, "utf8")}\n// Reviewed policy change.\n`);
  assertRejected(verifyPins(root));
  const options = { env: localEnvironment() };
  const result = verifyPins(root, ["--refresh-checker-pin"], options);
  assert.equal(result.status, 0, result.stderr);
  const after = readFileSync(runner, "utf8");
  const declaration = /const LOCAL_CHECKER_SHA256 =\n  "[0-9a-f]{64}";/u;
  assert.notEqual(after, before);
  assert.equal(after.replace(declaration, ""), before.replace(declaration, ""));
  assert.equal(verifyPins(root).status, 0);
  assert.equal(verifyPins(root, ["--refresh-checker-pin"], options).status, 0);
  assert.equal(readFileSync(runner, "utf8"), after);
});

test("checker pin refresh is forbidden in CI without changing files", (context) => {
  const root = fixture(context);
  const runner = join(root, runnerPath);
  const before = readFileSync(runner, "utf8");
  for (const value of ["true", "false", ""]) {
    const result = verifyPins(root, ["--refresh-checker-pin"], {
      env: { ...process.env, CI: value },
    });
    assertRejected(result);
    assert.match(result.stderr, /forbidden in CI/u);
    assert.equal(readFileSync(runner, "utf8"), before);
  }
});

for (const { path } of pinnedInputs.filter(({ path }) => path !== checkerPath)) {
  test(`checker pin refresh cannot approve a changed ${path}`, (context) => {
    const root = fixture(context);
    writeFileSync(join(root, path), "modified policy\n");
    assertRejected(verifyPins(root, ["--refresh-checker-pin"], { env: localEnvironment() }));
  });
}

for (const { path, maximumBytes } of pinnedInputs) {
  test(`rejects a stale pin for ${path}`, (context) => {
    const root = fixture(context);
    const target = join(root, path);
    writeFileSync(target, `${readFileSync(target, "utf8")}\n// Changed policy.\n`);
    const result = verifyPins(root);
    assertRejected(result);
    assert.match(result.stderr, /does not match/u);
  });

  test(`rejects a missing ${path}`, (context) => {
    const root = fixture(context);
    unlinkSync(join(root, path));
    assertRejected(verifyPins(root));
  });

  for (const bytes of [0, maximumBytes + 1]) {
    test(`rejects ${path} with ${bytes} bytes`, (context) => {
      const root = fixture(context);
      writeFileSync(join(root, path), Buffer.alloc(bytes));
      const result = verifyPins(root);
      assertRejected(result);
      assert.match(result.stderr, /size is outside the accepted boundary/u);
    });
  }

  test(`rejects a directory replacing ${path}`, (context) => {
    const root = fixture(context);
    const target = join(root, path);
    unlinkSync(target);
    mkdirSync(target);
    const result = verifyPins(root);
    assertRejected(result);
    assert.match(result.stderr, /must be a regular file/u);
  });

  test(`rejects a symlink replacing ${path}`, { skip: process.platform === "win32" }, (context) => {
    const root = fixture(context);
    const target = join(root, path);
    copyFileSync(target, `${target}.original`);
    unlinkSync(target);
    symlinkSync(`${target}.original`, target);
    assertRejected(verifyPins(root));
  });

  test(`rejects a FIFO replacing ${path} without blocking`, { skip: process.platform === "win32" }, (context) => {
    const root = fixture(context);
    const target = join(root, path);
    unlinkSync(target);
    const created = spawnSync("mkfifo", [target], { encoding: "utf8", timeout: 5_000 });
    assert.equal(created.error, undefined);
    assert.equal(created.status, 0, created.stderr);
    assertRejected(verifyPins(root));
  });
}

for (const { path } of pinnedInputs) {
  test(`direct checker rejects changed ${path} before importing policy`, (context) => {
    const root = fixture(context);
    const target = join(root, path);
    writeFileSync(target, `${readFileSync(target, "utf8")}\nprocess.exit(94);\n`);
    const result = spawnSync(process.execPath, [join(root, checkerPath)], {
      cwd: root, encoding: "utf8", timeout: 10_000, env: fixtureEnvironment(),
    });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /policy pin verification failed/u);
  });
}

test("pin-only verification cannot be combined with a full release mode", () => {
  for (const mode of ["--generated-freshness", "--release-packages"]) {
    const result = verifyPins(repositoryRoot, ["--check-pins", mode]);
    assertRejected(result);
    assert.match(result.stderr, /cannot be combined with a full checker mode/u);
  }
});

test("runner rejects unknown, duplicate, and conflicting maintenance arguments", () => {
  for (const args of [
    ["--unknown"], ["--check-pins", "--check-pins"],
    ["--generated-freshness", "--generated-freshness"],
    ["--refresh-checker-pin", "--check-pins"],
    ["--refresh-checker-pin", "--verify-upstream"],
    ["--refresh-checker-pin", "--release-packages"],
  ]) {
    assertRejected(verifyPins(repositoryRoot, args));
  }
});

test("CI verifies policy pins before installing build tooling and dependencies", () => {
  for (const [path, laterStep] of [
    [".github/workflows/rust-ci.yml", "      - name: Install Rust toolchain"],
    [".github/workflows/protobuf-ci.yml", "      - name: Install Rust toolchain"],
  ]) {
    const source = readFileSync(join(repositoryRoot, path), "utf8");
    // The Rust workflow has other jobs with their own toolchains. Restrict the
    // comparison to the job that owns the full release-readiness invocation.
    const job = path.endsWith("rust-ci.yml") ? source.slice(source.indexOf("\n  rust:\n")) : source;
    const verificationIndex = job.indexOf("        run: node scripts/run_pinned_release_readiness.mjs --check-pins");
    assert.ok(verificationIndex >= 0, path);
    assert.ok(job.indexOf(laterStep) > verificationIndex, path);
  }
});
