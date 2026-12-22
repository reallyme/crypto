#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// Direct local execution must authenticate policy before importing it, just
// as the CI runner does. Loading a changed module first could execute its code
// before the stale pin is rejected.
const policyPins = spawnSync(process.execPath, [
  fileURLToPath(new URL("./run_pinned_release_readiness.mjs", import.meta.url)),
  "--check-pins",
], {
  cwd: fileURLToPath(new URL("../", import.meta.url)),
  stdio: "inherit",
});
if (policyPins.error !== undefined || policyPins.status !== 0) {
  process.stderr.write("release readiness check failed: policy pin verification failed\n");
  process.exit(1);
}
// Only the official package runner can collect the source-policy receipts.
if (process.env.RELEASE_READINESS_CORE_URL === undefined) {
  const delegated = spawnSync(process.execPath, [
    fileURLToPath(new URL("./run_pinned_release_readiness.mjs", import.meta.url)),
    ...process.argv.slice(2),
  ], { cwd: fileURLToPath(new URL("../", import.meta.url)), stdio: "inherit" });
  process.exit(Number.isInteger(delegated.status) ? delegated.status : 1);
}
const { decodeCargoMetadata } = await import("../gen/publication.mjs");
const { assertCryptoOperationRouteReadiness } = await import("./crypto_operation_route_readiness.mjs");
const { LOCKED_DEPENDENCY_AUDIT, REQUIRED_WORKFLOW_GATES, publishingCredentialViolation, workflowGateViolation } =
  await import("./workflow_gate_policy.mjs");
const { assertToolingCompatibility, ToolingCompatibilityError } = await import("./release-readiness/tooling-compatibility.mjs");
const { assertNativeBuffaReadiness } = await import("./native_buffa_readiness.mjs");
const managedCoreUrl = process.env.RELEASE_READINESS_CORE_URL;
const { loadReleaseReadinessCore } = await import("./load_release_readiness_core.mjs");
let readinessCore;
try {
  readinessCore = await loadReleaseReadinessCore(managedCoreUrl);
} catch {
  console.error("release readiness check failed: shared runner core does not match the reviewed bytes");
  process.exit(1);
}
const { createReleaseReadinessContext, scrubCommentsForAssertion } = readinessCore;

// The checker parses Cargo's registry output. Rust setup actions export
// CARGO_TERM_COLOR=always, which otherwise inserts ANSI escapes into crate names
// even when stdout is captured and makes exact registry lookups fail in CI.
process.env.CARGO_TERM_COLOR = "never";

const readinessContext = createReleaseReadinessContext({
  scriptUrl: import.meta.url,
  requireTrackedFiles: true,
});

const {
  readText,
  loadTrackedFiles,
  readJson,
  fail,
  assertContains,
  assertNotContains,
  requireMatch,
  runNodeCheck,
  assertCargoMetadataPolicy,
  assertCargoWorkspacePolicy,
  assertNodeWorkflowJobsPinNode,
  assertProtoContract,
  assertRustSourcePolicy,
  assertReallyMeReleasePackagePolicy,
  assertSpdxHeaders,
  assertWorkflowActionsPinned,
  assertCargoFuzzWorkflowPolicy,
  assertFuzzLockfileWorkflow,
  assertTextPolicy,
  assertWorkflowPermissionsPolicy,
  assertWorkflowPolicy,
  assertTypeScriptSourcePolicy,
  assertSwiftSourcePolicy,
  assertKotlinSourcePolicy,
  assertRustReleasePolicy,
  run,
  extractWorkflowSteps,
  readWorkflowStepInputs,
} = readinessContext;

const assertDocumented = (path, phrase) => {
  if (!readText(path).includes(phrase)) {
    fail(`${path} must document ${phrase}`);
  }
};

const assertUnconditionalRequiredWorkflow = (path, requiredCommands) => {
  // Gate jobs must not turn a missing test or failed command into a green run.
  // Release attestation trusts the workflow conclusion for this exact SHA.
  const violation = workflowGateViolation(readText(path), requiredCommands);
  if (violation !== null) {
    fail(`${path} has an unsafe release gate: ${violation}`);
  }
};

// Keep shipped license copies and package metadata aligned with the choice
// offered by the repository, without changing third-party license notices.
const projectLicense = "MIT OR Apache-2.0";
const packageLicenseText = readText("packages/ts/LICENSE");
const trackedFiles = loadTrackedFiles();
const trackedPaths = new Set(trackedFiles);
try {
  assertToolingCompatibility(fileURLToPath(new URL("../", import.meta.url)), readinessContext, trackedPaths, {
    requiredWorkflows: ["codeql.yml"],
  });
} catch (error) {
  if (!(error instanceof ToolingCompatibilityError)) throw error;
  fail(`tooling compatibility failed: ${error.code} ${error.details.map((detail) => JSON.stringify(detail)).join(" ")}`);
}

readinessContext.assertPathsAbsent([
  "SECURITY_MEMORY_MODEL.md", "RELEASE_CHECKLIST.md",
  "PROVIDER_POLICY.md", "docs/release-process.md", "docs/trusted-publishing.md",
  "scripts/generate_provider_matrix.mjs",
]);
for (const [path, toolsVersion] of [
  ["Package.swift", "6.3"],
  ["crates/conformance/platform/swift/Package.swift", "6.0"],
]) {
  if (!readText(path).startsWith(`// swift-tools-version: ${toolsVersion}\n`)) {
    fail(`${path} must declare Swift tools version ${toolsVersion}`);
  }
}
for (const path of trackedFiles) {
  if (/\.(?:md|txt)$/u.test(path)) {
    assertNotContains(path, "SPDX-FileCopyrightText:");
    assertNotContains(path, "SPDX-License-Identifier:");
  }
  if (path.startsWith("vectors/external/")) continue;
  if (/\.(?:json|ya?ml|xml|properties|pro)$/u.test(path) || path.endsWith(".gitignore") || path.endsWith("NOTICE")) {
    assertNotContains(path, '"spdxLicenseIdentifier"');
    assertNotContains(path, '"spdx_license_identifier"');
  }
  // An include allowlist does not make absent license files part of a crate.
  // Require committed copies so standalone registry packages carry the terms.
  if (path.endsWith("/Cargo.toml") && /^publish = true$/mu.test(readText(path))) {
    const directory = path.slice(0, -"Cargo.toml".length);
    for (const name of ["LICENSE", "NOTICE"]) {
      if (!trackedPaths.has(`${directory}${name}`)) {
        fail(`${path} is missing a committed ${name} for publication`);
      }
      assertContains(path, `"/${name}"`);
    }
  }
  if (path.endsWith("/LICENSE")) {
    if (readText(path) !== packageLicenseText) {
      fail(`${path} differs from the canonical package license`);
    }
  }
  if (path.endsWith("/NOTICE")) {
    if (readText(path) !== readText("NOTICE")) fail(`${path} differs from the repository notice`);
  }
}
assertContains("Cargo.toml", `license = "${projectLicense}"`);
assertContains("LICENSE-MIT", "MIT License");
assertContains("LICENSE-APACHE", "Apache License");
assertContains("packages/ts/LICENSE", "MIT License");
assertContains("packages/ts/LICENSE", "Apache License");
assertContains("README.md", `## Copyright And Trademarks

Copyright © 2026 by ReallyMe Technologies Limited.

ReallyMe® is a registered trademark of ReallyMe LLC.`);
for (const directory of ["packages/ts", "crates/conformance", "contracts/native"]) {
  if (readJson(`${directory}/package.json`).license !== projectLicense ||
      readJson(`${directory}/package-lock.json`).packages[""].license !== projectLicense) {
    fail(`${directory} package license metadata is inconsistent`);
  }
}
for (const path of ["packages/kotlin/build.gradle.kts", "packages/kotlin-android/build.gradle.kts"]) {
  assertContains(path, 'name.set("MIT License")');
  assertContains(path, 'name.set("Apache License, Version 2.0")');
}

const rustRootVersion = "0.6.0";
const cryptoProtoPackageVersion = "0.6.0";
const typescriptPackageVersion = "0.6.0";
const kotlinPackageVersion = "0.6.0";
const kotlinAndroidPackageVersion = "0.6.0";
const codecMinimumVersion = "0.5.1";
const codecNextMinorVersion = "0.6.0";
// Use the same reviewed release in every repository lock while consumer
// manifests allow compatible patch releases.
const codecLockedVersion = "0.5.1";
const codecCaretRequirement = `^${codecMinimumVersion}`;
const swiftCodecRequirement = `"${codecMinimumVersion}"..<"${codecNextMinorVersion}"`;
const mavenCodecRequirement = `[${codecMinimumVersion},${codecNextMinorVersion})`;
const cargoSemverChecksVersion = "0.52.0";
const buffaVersion = "0.1.5";
const releaseReadinessCommit = "bbc691f2c24b5356796f7f6dde605376b3c783ce";
const releaseReadinessCommand = "node scripts/run_pinned_release_readiness.mjs";
const gradleWrapperValidationAction =
  "gradle/actions/wrapper-validation@e8fca55a592a1b6a1217db26eec54c8faaf5aceb";
const checkerModes = new Set([
  "--generated-freshness", "--release-packages", "--ci-policy",
  "--typescript-source", "--swift-source", "--kotlin-source",
]);
const checkerArguments = process.argv.slice(2);
if (checkerArguments.length > 1 || checkerArguments.some((mode) => !checkerModes.has(mode))) {
  fail("select at most one supported checker mode");
}
const checkerMode = checkerArguments[0];
const releasePackagesMode = checkerMode === "--release-packages";
const generatedFreshnessMode = checkerMode === "--generated-freshness";
const managedPolicy = checkerMode === undefined || checkerMode === "--ci-policy";
const sdkSourceMode = checkerMode?.endsWith("-source") === true ? checkerMode : undefined;

const requiredLanes = ["swift", "kotlin_jvm", "kotlin_android", "typescript_wasm"];
const allowedStatuses = new Set(["supported", "provider_aware", "partial", "unsupported"]);
const allowedFallbacks = new Set([
  "typed_provider_failure",
  "typed_unsupported_algorithm",
  "explicit_provider_required",
]);
const releaseVersionEnv = process.env.RELEASE_VERSION;
const escapeRegExpLiteral = (value) => value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");

const assertSubstringsInOrder = (path, substrings) => {
  const contents = readText(path);
  let previousIndex = -1;
  for (const substring of substrings) {
    const currentIndex = contents.indexOf(substring, previousIndex + 1);
    if (currentIndex < 0) {
      fail(`${path} is missing ordered release step: ${substring}`);
    }
    if (currentIndex <= previousIndex) {
      fail(`${path} has release steps in an unsafe order near: ${substring}`);
    }
    previousIndex = currentIndex;
  }
};

const collectRustProductionSources = (directory) => {
  const paths = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`;
    if (entry.isDirectory()) {
      paths.push(...collectRustProductionSources(path));
    } else if (entry.isFile() && path.includes("/src/") && path.endsWith(".rs")) {
      paths.push(path);
    }
  }
  return paths;
};

const collectCargoManifests = (directory) => {
  const paths = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`;
    if (entry.isDirectory()) {
      paths.push(...collectCargoManifests(path));
    } else if (entry.isFile() && entry.name === "Cargo.toml") {
      paths.push(path);
    }
  }
  return paths;
};

if (releaseVersionEnv !== undefined && !/^[0-9]+[.][0-9]+[.][0-9]+$/.test(releaseVersionEnv)) {
  fail("RELEASE_VERSION must be an exact semver release such as 0.3.17");
}

const manifest = readJson("provider_manifest.json");
runNodeCheck("scripts/check_provider_routing.mjs");
runNodeCheck("scripts/check_negative_vectors.mjs");
// Discover the same tests as the independent CI job. Adding a regression test
// must not require changing this pinned policy entry point just to register it.
// CI owns these tests in its cross-platform tooling jobs. Full local/release
// validation remains self-contained; protobuf and SDK jobs do not repeat them.
if (checkerMode === undefined) {
  runNodeCheck("--test", ["--test-concurrency=4", "scripts/**/*.test.mjs", "packages/ts/scripts/*.test.mjs"]);
}
runNodeCheck("scripts/publish_crates_in_order.mjs", ["order"]);
const byId = new Map();
for (const algorithm of manifest.algorithms) {
  byId.set(algorithm.id, algorithm);
}

const resolveAlgorithm = (algorithm) => {
  if (algorithm.lanes) {
    return algorithm;
  }
  const source = byId.get(algorithm.sameAs);
  if (!source || !source.lanes) {
    fail(`unresolved sameAs for ${algorithm.id}`);
  }
  return { ...algorithm, lanes: source.lanes };
};

const statusCounts = new Map();
for (const rawAlgorithm of manifest.algorithms) {
  const algorithm = resolveAlgorithm(rawAlgorithm);
  for (const laneName of requiredLanes) {
    const lane = algorithm.lanes[laneName];
    if (!lane) {
      fail(`${algorithm.id} is missing lane ${laneName}`);
    }
    if (!allowedStatuses.has(lane.status)) {
      fail(`${algorithm.id}/${laneName} has unknown status ${lane.status}`);
    }
    if (!allowedFallbacks.has(lane.fallback)) {
      fail(`${algorithm.id}/${laneName} has unknown fallback ${lane.fallback}`);
    }
    if (!Array.isArray(lane.providers)) {
      fail(`${algorithm.id}/${laneName} providers is not an array`);
    }
    if (typeof lane.usesRust !== "boolean") {
      fail(`${algorithm.id}/${laneName} usesRust is not boolean`);
    }
    if (typeof lane.api !== "string" || lane.api.length === 0) {
      fail(`${algorithm.id}/${laneName} api is empty`);
    }
    const countKey = `${laneName}:${lane.status}`;
    statusCounts.set(countKey, (statusCounts.get(countKey) ?? 0) + 1);
  }
}

const rootCargo = readText("crates/crypto/Cargo.toml");
assertContains("Cargo.toml", "[workspace]");
assertContains("Cargo.toml", 'default-members = ["crates/crypto"]');
assertContains("Cargo.toml", '"crates/crypto"');
assertContains(
  "Cargo.toml",
  'aes-gcm = { version = "^0.11.1", features = ["zeroize"] }',
);
assertNotContains("Cargo.toml", "\n[package]\n");

for (const manifestPath of [
  ...collectCargoManifests("crates"),
  ...collectCargoManifests("tools"),
  "fuzz/Cargo.toml",
]) {
  for (const line of readText(manifestPath).split("\n")) {
    const firstPartyPathDependency =
      line.includes("path =") &&
      (line.includes('package = "reallyme-crypto') ||
        /^reallyme-crypto[-a-z0-9]*\s*=\s*\{/u.test(line));
    if (
      firstPartyPathDependency &&
      !line.includes(`version = "^${rustRootVersion}"`)
    ) {
      fail(
        `${manifestPath} must use ^${rustRootVersion} for first-party path dependencies`,
      );
    }
  }
}

assertContains(
  "crates/argon2id/src/derive.rs",
  "hash_password_into_with_memory(",
);
assertContains("crates/argon2id/src/derive.rs", "Zeroizing::new(blocks)");
assertNotContains("crates/argon2id/src/derive.rs", ".hash_password_into(");
for (const needle of [
  'include!("generated/json_admission.rs");',
  "enforce_json_operation_policy(bytes)?",
  "JsonOperationPolicy::SecretBearing",
  "ensure_single_top_level_member",
  "CryptoWireError::from_native(crate::error_types::CryptoError::PROVIDER_UNSUPPORTED_BACKEND)",
]) {
  assertContains("crates/proto/src/operation_request_wire.rs", needle);
}
const operationSchema = readText(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
);
const operationRequestBlock =
  /message CryptoOperationRequest\s*\{[\s\S]*?oneof operation\s*\{([\s\S]*?)\n\s*\}/u.exec(
    operationSchema,
  );
if (operationRequestBlock === null) {
  fail("crypto.proto must define CryptoOperationRequest.operation");
}
const protoJsonSelectors = [
  ...operationRequestBlock[1].matchAll(
    /^\s*Crypto[A-Za-z0-9]+Request\s+([a-z][a-z0-9_]*)\s*=\s*\d+\s*;/gmu,
  ),
].map((match) =>
  match[1].replace(/_([a-z0-9])/gu, (_whole, character) =>
    character.toUpperCase(),
  ),
);
if (protoJsonSelectors.length === 0) {
  fail("CryptoOperationRequest.operation must define executable selectors");
}
for (const selector of protoJsonSelectors) {
  assertContains(
    "crates/proto/src/generated/json_admission.rs",
    `b"${selector}"`,
  );
}
assertNotContains(
  "crates/proto/src/wire/mod.rs",
  "pub use codec::{decode_json",
);
assertContains("crates/hpke/src/dhkem.rs", "allocate_secret_buffer(");
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/gen/CryptoFacadeModels.kt",
  "MessageDigest.isEqual(secretKey, other.secretKey)",
);
if (!rootCargo.includes(`version = "${rustRootVersion}"`)) {
  fail(`crates/crypto/Cargo.toml is not versioned ${rustRootVersion}`);
}
if (
  releaseVersionEnv !== undefined &&
  [
    rustRootVersion,
    cryptoProtoPackageVersion,
    typescriptPackageVersion,
    kotlinPackageVersion,
    kotlinAndroidPackageVersion,
  ].some((version) => version !== releaseVersionEnv)
) {
  fail(`RELEASE_VERSION ${releaseVersionEnv} does not match the source-tree package versions`);
}
assertTextPolicy({
  files: [
    {
      path: "Cargo.toml",
      required: ["overflow-checks = true"],
      forbidden: ["[patch.crates-io]"],
    },
  ],
});
const tsPackage = readJson("packages/ts/package.json");
const assertCodecDependencyProvenance = () => {
  const registryCodecCargoDependencies = [
    [
      "crates/crypto/Cargo.toml",
      `codec-der = { package = "reallyme-codec", version = "${codecCaretRequirement}", default-features = false, features = ["der"], optional = true }`,
    ],
    [
      "crates/secp256k1/Cargo.toml",
      `codec-der = { package = "reallyme-codec", version = "${codecCaretRequirement}", default-features = false, features = ["der"] }`,
    ],
    [
      "crates/p256/Cargo.toml",
      `codec-der = { package = "reallyme-codec", version = "${codecCaretRequirement}", default-features = false, features = ["der"] }`,
    ],
    [
      "crates/crypto/dispatch/Cargo.toml",
      `codec-multikey = { package = "reallyme-codec-multikey", version = "${codecCaretRequirement}" }`,
    ],
    [
      "crates/p256/Cargo.toml",
      `codec-pem = { package = "reallyme-codec-pem", version = "${codecCaretRequirement}", optional = true }`,
    ],
    [
      "crates/jwk/Cargo.toml",
      `codec-base64url = { package = "reallyme-codec-base64url", version = "${codecCaretRequirement}" }`,
    ],
    [
      "crates/jwk/Cargo.toml",
      `codec-jcs = { package = "reallyme-codec-jcs", version = "${codecCaretRequirement}" }`,
    ],
    [
      "crates/jwk-multikey/Cargo.toml",
      `codec-multikey = { package = "reallyme-codec-multikey", version = "${codecCaretRequirement}" }`,
    ],
    [
      "crates/jwk-multikey/Cargo.toml",
      `codec-base64url = { package = "reallyme-codec-base64url", version = "${codecCaretRequirement}" }`,
    ],
  ];
  for (const [path, dependency] of registryCodecCargoDependencies) {
    assertContains(path, dependency);
    assertNotContains(path, "../../../codec/");
  }

  const registryCodecChecksums = new Map([
    ["reallyme-codec", "a4bf6cacf0f581fa24c88f1d8c32b936f7713c15dc4a0ec0fd1f2b92bc183820"],
    ["reallyme-codec-base64url", "ed7fbff3aa9a50b83bf520106f04a956ffc249ac6dee5579305a4514a2171847"],
    ["reallyme-codec-jcs", "708f574d27cba407ef0d36295ddeeb5fe6777a95a49d89369bf5f84e1c01c79a"],
    ["reallyme-codec-multibase", "170e80ee6865e73abad62d16689f048b22e86ae0ad056b22afaaf47994a7869f"],
    ["reallyme-codec-multicodec", "5ac2202d0a71a39037f30c445e4b9b65932ce3f1e10febfa4f2d07fc42d27c48"],
    ["reallyme-codec-multikey", "10833dbd9bf6096654088b00647205aa03883e25794e947fb46290719de7a09d"],
    ["reallyme-codec-pem", "dca8b4b3824ec6035a3529396b5f9edc11973990ee4a2fd763aecde9b398014b"],
    ["reallyme-codec-proto", "4c952c5f8f444e7ea8fefaeda9d38e58a3646854d2d33ed05f578d1b50b824df"],
  ]);
  for (const lockPath of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    for (const [packageName, checksum] of registryCodecChecksums) {
      const escapedPackageName = escapeRegExpLiteral(packageName);
      requireMatch(
        lockPath,
        new RegExp(
          `name = "${escapedPackageName}"\\nversion = "${escapeRegExpLiteral(codecLockedVersion)}"\\nsource = "registry\\+https://github\\.com/rust-lang/crates\\.io-index"\\nchecksum = "${checksum}"`,
          "u",
        ),
        `checksum-backed crates.io provenance for ${packageName} ${codecLockedVersion}`,
      );
    }
  }

  const { dependencies } = tsPackage;
  if (!dependencies || typeof dependencies !== "object" || Array.isArray(dependencies)) {
    fail("packages/ts/package.json must declare a dependency map");
  }
  for (const [name, spec] of Object.entries(dependencies)) {
    if (typeof spec !== "string") fail("packages/ts/package.json dependency versions must be strings");
    if (name.includes("../../../codec") || spec.includes("../../../codec")) {
      fail("packages/ts/package.json must not depend on a local codec package path");
    }
  }
  if (!Object.hasOwn(dependencies, "@reallyme/codec") || dependencies["@reallyme/codec"] !== codecCaretRequirement) {
    fail(`packages/ts/package.json must depend on published @reallyme/codec ${codecCaretRequirement}`);
  }

  const tsCodecLock = readJson("packages/ts/package-lock.json").packages;
  const tsCodecPackage = tsCodecLock?.["node_modules/@reallyme/codec"];
  if (tsCodecLock?.[""]?.dependencies?.["@reallyme/codec"] !== codecCaretRequirement ||
      tsCodecPackage?.version !== codecLockedVersion ||
      tsCodecPackage?.resolved !== `https://registry.npmjs.org/@reallyme/codec/-/codec-${codecLockedVersion}.tgz` ||
      !/^sha512-[A-Za-z0-9+/]{86}==$/u.test(tsCodecPackage?.integrity ?? "")) {
    fail(`packages/ts/package-lock.json must resolve the published Codec ${codecLockedVersion} tarball with SHA-512 integrity`);
  }

  const swiftPins = readJson("Package.resolved").pins;
  const swiftCodecPin = Array.isArray(swiftPins) ? swiftPins.find((pin) => pin?.identity === "codec") : undefined;
  if (swiftCodecPin?.kind !== "remoteSourceControl" ||
      swiftCodecPin?.location !== "https://github.com/reallyme/codec" ||
      swiftCodecPin?.state?.version !== codecLockedVersion ||
      !/^[0-9a-f]{40}$/u.test(swiftCodecPin?.state?.revision ?? "")) {
    fail(`Package.resolved must pin the published Codec ${codecLockedVersion} revision`);
  }

  for (const [directory, artifact] of [
    ["packages/kotlin", "codec"],
    ["packages/kotlin-android", "codec-android"],
  ]) {
    const coordinate = escapeRegExpLiteral(`me.really:${artifact}:${codecLockedVersion}`);
    for (const lockPath of [`${directory}/gradle.lockfile`, `${directory}/runtime/gradle.lockfile`]) {
      requireMatch(lockPath, new RegExp(`^${coordinate}=`, "mu"), `the Codec ${codecLockedVersion} lock`);
    }
  }

  assertContains("Package.swift", 'url: "https://github.com/reallyme/codec"');
  assertContains("Package.swift", swiftCodecRequirement);
  assertContains("packages/kotlin/build.gradle.kts", `implementation("me.really:codec") {\n        version { strictly("${mavenCodecRequirement}") }\n    }`);
  assertContains(
    "packages/kotlin-android/build.gradle.kts",
    `implementation("me.really:codec-android") {\n        version { strictly("${mavenCodecRequirement}") }\n    }`,
  );
  assertNotContains("packages/kotlin/settings.gradle.kts", "includeBuild");
  assertNotContains("packages/kotlin/settings.gradle.kts", "../../../codec");
};

assertCodecDependencyProvenance();
if (
  !rootCargo.includes(
    'include = ["/src/**/*.rs", "/Cargo.toml", "/README.md", "/LICENSE", "/NOTICE"]',
  )
) {
  fail("crates/crypto/Cargo.toml must use an anchored package include allowlist");
}
assertNotContains("crates/crypto/Cargo.toml", "messaging-dispatch");
assertNotContains("crates/crypto/dispatch/Cargo.toml", "aes = []");
assertNotContains("crates/crypto/dispatch/Cargo.toml", "aes-gcm-siv = []");
assertNotContains("crates/crypto/dispatch/Cargo.toml", "chacha20-poly1305 = []");
assertNotContains("crates/crypto/dispatch/Cargo.toml", "hmac = []");
assertNotContains("crates/crypto/dispatch/Cargo.toml", "sha2 = []");
assertNotContains("crates/crypto/dispatch/Cargo.toml", "sha3 = []");
assertContains("README.md", "this bundle also enables `dispatch`");
assertContains("README.md", "does not enable `signer`");
assertContains("README.md", "standalone `reallyme-crypto-x448` Rust crate");
assertNotContains("README.md", "It does not enable `dispatch`");
assertContains(
  "crates/conformance/tests/vectors/contract_tests/package_policy_tests.rs",
  'field_array(&manifest, "algorithms")?',
);
for (const primitivePolicy of [
  {
    crateRoot: "crates/aes256-gcm",
    manifestNeedles: [
      'wasm = [\n    "dep:aes",\n    "dep:aes-gcm",\n    "dep:getrandom",\n]',
    ],
    sourceNeedle: '#[cfg(any(feature = "native", feature = "wasm"))]',
    testPath: "crates/aes256-gcm/tests/wasm_backend_tests.rs",
    testNeedle: "package_owned_wasm_matches_nist_vector",
  },
  {
    crateRoot: "crates/ed25519",
    manifestNeedles: [
      'wasm = [\n    "crypto-csprng/wasm",\n    "dep:ed25519-dalek",\n    "dep:crypto-csprng",\n]',
      'curve25519-dalek = { workspace = true }',
    ],
  },
  ...["44", "65", "87"].map((parameterSet) => ({
    crateRoot: `crates/ml-dsa-${parameterSet}`,
    manifestNeedles: [
      'wasm = [\n    "dep:crypto-core",\n    "dep:getrandom",\n    "dep:ml-dsa",\n    "dep:zeroize",\n]',
    ],
    sourceNeedle: '#[cfg(any(feature = "native", feature = "wasm"))]',
    testPath: `crates/ml-dsa-${parameterSet}/tests/ml-dsa-${parameterSet}_tests.rs`,
    testNeedle: '#![cfg(any(feature = "native", feature = "wasm"))]',
  })),
  ...["512", "768", "1024"].map((parameterSet) => ({
    crateRoot: `crates/ml-kem-${parameterSet}`,
    manifestNeedles: [
      'wasm = [\n    "dep:crypto-core",\n    "dep:getrandom",\n    "dep:ml-kem",\n    "dep:zeroize",\n]',
    ],
    sourceNeedle: '#[cfg(any(feature = "native", feature = "wasm"))]',
    testPath: `crates/ml-kem-${parameterSet}/tests/ml_kem_${parameterSet}_tests.rs`,
    testNeedle: '#![cfg(any(feature = "native", feature = "wasm"))]',
  })),
  {
    crateRoot: "crates/p256",
    manifestNeedles: ['"p256/getrandom"'],
  },
  {
    crateRoot: "crates/secp256k1",
    manifestNeedles: ['"dep:k256"'],
  },
  {
    crateRoot: "crates/slh-dsa",
    manifestNeedles: [
      'wasm = [\n    "crypto-csprng/wasm",\n    "dep:crypto-csprng",\n    "dep:slh-dsa",\n    "dep:hybrid-array",\n]',
    ],
    sourceNeedle: '#[cfg(any(feature = "native", feature = "wasm"))]',
    testPath: "crates/slh-dsa/tests/slh_dsa_sha2_128s.rs",
    testNeedle: "sign_and_verify_round_trip",
  },
  {
    crateRoot: "crates/x25519",
    manifestNeedles: ['wasm = [\n    "dep:crypto-core",\n    "dep:getrandom",\n    "dep:x25519-dalek",\n    "dep:zeroize",\n]'],
  },
]) {
  const srcEntries = readdirSync(`${primitivePolicy.crateRoot}/src`);
  if (srcEntries.includes("wasm")) {
    fail(`${primitivePolicy.crateRoot}/src/wasm must be removed in the final WASM architecture`);
  }
  for (const needle of primitivePolicy.manifestNeedles) {
    assertContains(`${primitivePolicy.crateRoot}/Cargo.toml`, needle);
  }
  if (primitivePolicy.sourceNeedle !== undefined) {
    assertContains(`${primitivePolicy.crateRoot}/src/lib.rs`, primitivePolicy.sourceNeedle);
  }
  if (primitivePolicy.testPath !== undefined) {
    assertContains(primitivePolicy.testPath, primitivePolicy.testNeedle);
  }
}

assertTextPolicy({
  files: [
    {
      path: "crates/x-wing/src/encapsulate.rs",
      required: [
        "let mut ml_kem_randomness = Zeroizing::new([0u8; ML_KEM_RANDOMNESS_LEN]);",
        "let shared_secret = Zeroizing::new(shared_secret);",
        "let x25519_shared_secret = Zeroizing::new(x25519_shared.to_bytes());",
        "&x25519_shared_secret",
      ],
      forbidden: ["let mut ml_kem_randomness = [0u8; ML_KEM_RANDOMNESS_LEN];"],
    },
  ],
});
assertContains(
  "crates/ed25519/tests/wasm_backend_tests.rs",
  "wasm_lane_uses_package_owned_rust_signing",
);
assertContains(
  "crates/x25519/tests/wasm_backend_tests.rs",
  "wasm_lane_uses_package_owned_rust_key_agreement",
);
assertContains(
  "crates/secp256k1/tests/wasm_boundary_tests.rs",
  "wasm_lane_uses_package_owned_rust_bip340",
);

for (const signatureWasmRoute of [
  "crates/wasm/src/gen/ml_dsa.rs",
  "crates/wasm/src/slh_dsa.rs",
]) {
  assertContains(signatureWasmRoute, "crypto_runtime::");
  assertContains(signatureWasmRoute, "copy_exact(");
  assertNotContains(signatureWasmRoute, "fn require_len(");
}
assertNotContains("crates/wasm/src/ml_dsa.rs", "crypto_ml_dsa_");
assertNotContains("crates/wasm/src/gen/ml_dsa.rs", "crypto_ml_dsa_");
for (const family of ["ml_dsa", "ml_kem"]) {
  const source = `crates/wasm/src/${family}.rs`;
  assertContains(source, `include!("gen/${family}.rs");`);
  assertNotContains(source, "fn require_len(");
  assertContains(`crates/wasm/src/gen/${family}.rs`, "copy_secret(secret_key)?");
}
assertNotContains("crates/wasm/src/slh_dsa.rs", "crypto_slh_dsa::");

assertContains("crates/csprng/Cargo.toml", "secrecy = { workspace = true }");
for (const keygenPath of [
  "crates/ed25519/src/native/keypair.rs",
  "crates/slh-dsa/src/native/generate.rs",
]) {
  assertContains(keygenPath, "OsSecureRandom");
  assertNotContains(keygenPath, "rand::rng()");
  assertNotContains(keygenPath, "thread_rng()");
}
for (const productionSource of collectRustProductionSources("crates")) {
  assertNotContains(productionSource, "rand::rng()");
  assertNotContains(productionSource, "thread_rng()");
}
for (const sspPolicy of [
  {
    type: "Aes256GcmKeyMaterial",
    generate: "generate_aes256_gcm_key",
    kind: "Aes256GcmKey",
    constant: "AES_256_GCM_KEY_LENGTH",
  },
  {
    type: "MlKem1024Seed",
    generate: "generate_ml_kem_1024_seed",
    kind: "MlKem1024Seed",
    constant: "ML_KEM_1024_SEED_LENGTH",
  },
  {
    type: "MlDsa87Seed",
    generate: "generate_ml_dsa_87_seed",
    kind: "MlDsa87Seed",
    constant: "ML_DSA_87_SEED_LENGTH",
  },
]) {
  assertContains("crates/crypto/core/src/random.rs", `RngOutputKind::${sspPolicy.kind}`);
  assertContains("crates/csprng/src/constants.rs", sspPolicy.constant);
  assertContains("crates/csprng/src/gen/random_products.rs", `pub struct ${sspPolicy.type}`);
  assertContains("crates/csprng/src/gen/random_products.rs", "SecretBox<[u8;");
  assertContains("crates/csprng/src/gen/random_products.rs", "#[derive(Zeroize, ZeroizeOnDrop)]");
  assertContains("crates/csprng/src/gen/random_generators.rs", `pub fn ${sspPolicy.generate}`);
  assertContains("crates/csprng/tests/csprng_tests.rs", sspPolicy.generate);
}
if (!rootCargo.includes('"crypto-dispatch?/ed25519"')) {
  fail("root algorithm features must conditionally forward into dispatch");
}
if (!rootCargo.includes('"crypto-signer?/ed25519"')) {
  fail("root signature features must conditionally forward into signer");
}

const ffiCargo = readText("crates/ffi/Cargo.toml");
if (!ffiCargo.includes("publish = false")) {
  fail("crates/ffi must remain publish = false");
}
assertContains("crates/ffi/Cargo.toml", 'test-vectors = ["reallyme-crypto/test-vectors"]');
assertNotContains("crates/ffi/abi/reallyme_crypto_ffi.h", "encapsulate_derand");
assertNotContains("crates/wasm/Cargo.toml", 'features = ["wasm", "test-vectors"]');
assertNotContains("packages/ts/src/wasmProvider.ts", "EncapsulateDerand");
assertNotContains("packages/ts/src/wasmProvider.ts", "SealDerand");
assertNotContains(
  "packages/swift/Sources/ReallyMeCrypto/RustCAbiLibrary.swift",
  "EncapsulateDerand",
);

const dispatchCargo = readText("crates/crypto/dispatch/Cargo.toml");
if (!dispatchCargo.includes('"crypto-ed25519?/native"')) {
  fail("dispatch native feature must not enable every algorithm");
}
if (!dispatchCargo.includes('ed25519 = ["dep:crypto-ed25519"]')) {
  fail("dispatch must keep explicit per-algorithm features");
}

const signerCargo = readText("crates/crypto/signer/Cargo.toml");
if (!signerCargo.includes('ed25519 = ["crypto-dispatch/ed25519"]')) {
  fail("signer must keep explicit signature-algorithm features");
}

const cryptoProtoCargo = readText("crates/proto/Cargo.toml");
if (!cryptoProtoCargo.includes(`version = "${cryptoProtoPackageVersion}"`)) {
  fail(`crates/proto/Cargo.toml is not versioned ${cryptoProtoPackageVersion}`);
}
if (!cryptoProtoCargo.includes('name = "reallyme-crypto-proto"')) {
  fail("crypto proto crate must remain named reallyme-crypto-proto");
}
if (!cryptoProtoCargo.includes("publish = true")) {
  fail("reallyme-crypto-proto must remain publishable as its own crates.io package");
}
if (
  !cryptoProtoCargo.includes(
    'include = ["/proto/**/*.proto", "/src/**/*.rs", "/tests/fixtures/guarded/**", "/Cargo.toml", "/README.md", "/LICENSE", "/NOTICE"]',
  )
) {
  fail("crates/proto/Cargo.toml must use an anchored package include allowlist");
}
assertContains(
  "crates/proto/README.md",
  `reallyme-crypto-proto = { version = "${cryptoProtoPackageVersion}", features = ["generated"] }`,
);
assertContains(
  "scripts/publish_crates_in_order.mjs",
  'requirePublishOrderBefore("reallyme-crypto-proto", "reallyme-crypto")',
);
assertContains("buf.gen.yaml", "out: crates/proto/src/generated/buffa");
assertNotContains("buf.gen.yaml", "reallyme.crypto.v1.**");
// Runtime SDKs expose every operation type. Only immutable descriptor metadata
// is excluded because its maintenance-only option model is not a runtime API.
const generationConfig = readText("buf.gen.yaml");
const metadataExclusions = [...generationConfig.matchAll(
  /^[ \t]*exclude_types:[ \t]*\n((?:[ \t]*-[^\n]*(?:\n|$))+)/gmu,
)];
if (/^[ \t]*types:/mu.test(generationConfig) || metadataExclusions.length !== 1 ||
    metadataExclusions[0][1].trim() !== "- reallyme.crypto.contract.v1.**") {
  fail("buf.gen.yaml must generate every runtime type and exclude only immutable contract metadata");
}
assertNotContains("buf.gen.yaml", "remote:");
assertContains("buf.gen.yaml", "local: [node, packages/ts/node_modules/@bufbuild/protoc-gen-es/bin/protoc-gen-es]");
assertContains("buf.gen.yaml", "local: protoc-gen-swift");
assertContains("buf.gen.yaml", "protoc_builtin: java");
assertContains("buf.gen.yaml", "protoc_builtin: kotlin");
assertContains("packages/ts/package.json", '"@bufbuild/protoc-gen-es": "2.17.0"');
assertContains("scripts/generate_protobuf.mjs", 'run(process.execPath, ["scripts/check_local_proto_tools.mjs"])');
assertContains(".github/workflows/protobuf-ci.yml", "bash scripts/install_local_proto_tools.sh");
assertContains("crates/proto/src/generated/buffa/mod.rs", "pub mod crypto");
assertProtoContract("crates/proto/proto/reallyme/crypto/v1/crypto.proto");
if (readdirSync("crates/crypto/src").includes("proto_process.rs")) {
  fail("crates/crypto/src/proto_process.rs must remain absent from the final architecture");
}
if (readdirSync("crates/wasm/src").includes("proto_process.rs")) {
  fail("crates/wasm/src/proto_process.rs must remain absent from the final architecture");
}
if (readdirSync("crates/ffi/src").includes("proto_process.rs")) {
  fail("crates/ffi/src/proto_process.rs must remain absent from the final architecture");
}
assertContains("crates/crypto/src/lib.rs", "pub mod operation_contract");
assertNotContains("crates/crypto/src/lib.rs", "pub mod operation_response");
assertNotContains("crates/crypto/src/lib.rs", "pub mod proto_process");
assertContains(
  "crates/crypto/src/operation_contract/boundary.rs",
  "pub fn process_operation_response(",
);
assertContains(
  "crates/crypto/src/operation_contract/boundary.rs",
  "pub fn process_operation_response_json(",
);
assertContains(
  "crates/wasm/src/gen/operation_response.rs",
  "pub fn process_operation_response(",
);
assertContains(
  "crates/wasm/src/gen/operation_response.rs",
  "pub fn process_operation_response_json(",
);
assertNotContains("packages/ts/src/gen/operationResponse.ts", "processProto");
for (const required of [
  'processOperationResponse: (request) => execute("processOperationResponse", request)',
  'processOperationResponseJson: (requestJson) => execute("processOperationResponseJson", requestJson)',
  "const provider = requireTrustedReallyMeWasmProvider(resolve());",
  "provider[method](request)",
]) assertContains("packages/ts/src/gen/operationResponse.ts", required);
assertNotContains("packages/ts/src/cryptoFacade.ts", "processProto");
assertNotContains("packages/ts/src/gen/cryptoFacade.ts", "processProto");
assertNotContains("packages/swift/Sources/ReallyMeCrypto/OperationResponse.swift", "processProto");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/CryptoFacade.kt", "processProto");
assertNotContains(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "enum CryptoOperation",
);
assertNotContains(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "service CryptoService",
);
assertContains("crates/proto/src/generated/contract_constants.rs", "CRYPTO_PROTO_UNKNOWN_FIELD_LIMIT");
assertContains("crates/proto/src/wire/codec.rs", "with_unknown_field_limit");
assertContains("crates/proto/src/operation_response_wire.rs", "Zeroizing<Vec<u8>>");
assertContains(
  "crates/proto/src/operation_response_wire.rs",
  "MAX_CRYPTO_OPERATION_RESPONSE_BYTES",
);
assertNotContains("crates/proto/src/wire/mod.rs", "mod result");
assertContains("crates/ffi/src/pointer.rs", "begin_input_range_call");
assertContains("crates/ffi/src/pointer.rs", "validate_registered_inputs_against_output");
assertNotContains("crates/ffi/abi/reallyme_crypto_ffi.h", "rm_crypto_process_proto");
assertNotContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "RM_CRYPTO_PROTO_MAX_REQUEST_LEN",
);
assertContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "RM_CRYPTO_PROTOBUF_MAX_REQUEST_LEN",
);
assertContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "RM_CRYPTO_PROTO_JSON_MAX_REQUEST_LEN",
);
assertNotContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "RM_CRYPTO_PROTO_MAX_RESULT_ENVELOPE_LEN",
);
assertContains(
  "crates/ffi/src/kotlin_proto.rs",
  "MAX_CRYPTO_OPERATION_RESPONSE_BYTES",
);
assertNotContains(
  "crates/ffi/src/kotlin_proto.rs",
  "const MAX_CRYPTO_PROCESS_OUTPUT_BYTES: usize = 1_048_608;",
);
assertContains(
  "crates/ffi/src/kotlin_proto.rs",
  "if request_len > max_request_len {",
);
assertContains(
  "crates/ffi/src/kotlin_proto.rs",
  "output.len() > max_output_len",
);
assertContains(
  "packages/ts/src/gen/operationResponse.ts",
  'import { MAX_CRYPTO_OPERATION_RESPONSE_BYTES } from "./wireLimits.js";',
);
assertContains(
  "packages/ts/src/gen/wireLimits.ts",
  "export const MAX_CRYPTO_OPERATION_RESPONSE_BYTES = 1048608;",
);
assertContains(
  "packages/ts/src/gen/operationResponse.ts",
  "readIndependentProviderBytesInRange(",
);
assertContains(
  "packages/ts/src/gen/operationResponse.ts",
  "      1,\n      MAX_CRYPTO_OPERATION_RESPONSE_BYTES,\n      [request],",
);
for (const required of [
  'Object.getOwnPropertyDescriptor(typedArrayPrototype, "length")?.get',
  'Object.getOwnPropertyDescriptor(typedArrayPrototype, "buffer")?.get',
  'Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength")?.get',
  "const length: unknown = lengthGetter?.call(value)",
  "const buffer: unknown = bufferGetter?.call(value)",
  "Reflect.apply(arrayBufferSize, buffer, [])",
  "const length = independentLength(value, disallowedViews)",
]) {
  assertContains("packages/ts/src/validateBytes.ts", required);
}
assertContains(
  "packages/ts/src/validateBytes.ts",
  "length < minimumLength || length > maximumLength",
);
assertContains(
  "packages/ts/src/validateBytes.ts",
  "buffer === bufferGetter?.call(view)",
);
assertContains(
  "packages/ts/src/validateBytes.ts",
  "readIndependentProviderBytes",
);
assertContains(
  "packages/ts/src/validateBytes.ts",
  "const fillBytes = Uint8Array.prototype.fill;",
);
assertContains(
  "packages/ts/src/validateBytes.ts",
  "fillBytes.call(value, 0)",
);
for (const family of ["ML_KEM", "X_WING"]) {
  assertContains("packages/ts/src/gen/latticeSuites.ts", `sharedSecretLength: ${family}_SHARED_SECRET_LENGTH`);
  assertContains("packages/ts/src/gen/latticeSuites.ts", `secretKeyLength: ${family}_SECRET_KEY_LENGTH`);
}
assertContains(
  "packages/ts/src/kemOperations.ts",
  "readIndependentProviderBytes(\n      suite.decapsulate(ciphertext, secretKey),\n      suite.sharedSecretLength,\n      [ciphertext, secretKey]",
);
assertNotContains("packages/ts/src/kemOperations.ts", "ensureBytes(value, suite.sharedSecretLength)");
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "generic operation response readers reject aliases and clear malformed outputs",
);
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "ambient globals cannot satisfy explicit WASM provider functions",
);
assertContains(
  "packages/ts/test/provider-trust.test.mjs",
  "provider byte readers accept owned outputs and wipe malformed independent outputs",
);

if (tsPackage.version !== typescriptPackageVersion) {
  fail(`packages/ts/package.json is not versioned ${typescriptPackageVersion}`);
}
if (tsPackage.private === true) {
  fail("packages/ts/package.json is still private and cannot be published to npm");
}
if (
  tsPackage.publishConfig?.access !== "public" ||
  tsPackage.publishConfig?.registry !== "https://registry.npmjs.org/"
) {
  fail("packages/ts/package.json must publish the scoped package publicly to npmjs.org");
}
if (
  tsPackage.repository?.url !== "git+https://github.com/reallyme/crypto.git" ||
  tsPackage.repository?.directory !== "packages/ts"
) {
  fail("packages/ts/package.json must identify its public source directory");
}
if ((tsPackage.scripts ?? {}).prepack !== "npm run build && node scripts/check-pack.mjs --use-built") {
  fail("packages/ts/package.json must build and validate its npm publication in prepack");
}
if (!((tsPackage.scripts ?? {}).prepublishOnly ?? "").includes("npm run pack:check")) {
  fail("packages/ts/package.json prepublishOnly must run the npm pack artifact check");
}
if ((tsPackage.scripts ?? {})["pack:check"] !== "node scripts/check-pack.mjs") {
  fail("packages/ts/package.json must expose scripts/check-pack.mjs as pack:check");
}
assertContains("packages/ts/scripts/check-pack.mjs", "reallyme_crypto_wasm_bg.wasm");
assertContains("packages/ts/scripts/check-pack.mjs", "Raw WASM Module Contract");
assertContains("packages/ts/scripts/check-pack.mjs", "Direct raw WASM calls are unsupported");
assertContains("packages/ts/scripts/check-pack.mjs", "generated WASM glue references ambient crypto-provider global");
assertContains("packages/ts/scripts/check-pack.mjs", "dist/gen/wasmModuleTypes.d.ts");
assertContains("packages/ts/scripts/check-pack.mjs", "processOperationResponse");
assertContains("packages/ts/scripts/check-pack.mjs", "argon2idDeriveKey");
assertContains(
  "packages/ts/scripts/build-wasm.mjs",
  'resolve(repositoryDirectory, "crates", "wasm")',
);
assertNotContains("packages/ts/scripts/build-wasm.mjs", '"wasm-package"');
assertContains(
  "crates/wasm/Cargo.toml",
  `crypto-runtime = { package = "reallyme-crypto", version = "^${rustRootVersion}", path = "../crypto", default-features = false, features = ["operation-response", "native"`,
);
assertNotContains(
  "crates/wasm/Cargo.toml",
  'features = ["operation-response", "wasm"',
);
assertContains(
  "crates/conformance/package.json",
  "npm run --prefix ../../packages/ts build",
);
assertContains(
  "crates/conformance/scripts/verify-ts-native-vectors.mjs",
  'const repoRoot = resolve(packageDir, "..", "..");',
);
assertContains(
  "crates/conformance/scripts/verify-noble-pq-vectors.mjs",
  'const repoRoot = resolve(packageDir, "..", "..");',
);
assertNotContains(
  "crates/conformance/platform/swift/Tests/ReallyMeCryptoVectorTests/RustCryptoFfi.swift",
  '.appendingPathComponent("crypto")',
);
assertContains(
  "crates/conformance/platform/swift/Tests/ReallyMeCryptoVectorTests/VectorConformanceTests.swift",
  '"operation_response.json"',
);
assertContains(
  "crates/conformance/platform/kotlin/src/test/kotlin/me/really/crypto/conformance/VectorConformanceTest.kt",
  '"operation_response.json"',
);
assertContains("packages/ts/scripts/check-pack.mjs", "package/LICENSE");
assertContains("packages/ts/scripts/build-wasm.mjs", "const REQUIRED_WASM_PACK_VERSION = [0, 15, 2]");
assertContains("packages/ts/scripts/build-wasm.mjs", "const REQUIRED_WASM_BINDGEN_VERSION = [0, 2, 130]");
assertContains("packages/ts/scripts/build-wasm.mjs", '"--release"');
assertContains("packages/ts/scripts/build-wasm.mjs", "versionText(wasmPackVersion) !== versionText(REQUIRED_WASM_PACK_VERSION)");
assertContains("packages/ts/scripts/build-wasm.mjs", "versionText(wasmBindgenVersion) !== versionText(REQUIRED_WASM_BINDGEN_VERSION)");
assertNotContains("packages/ts/scripts/build-wasm.mjs", "or newer is required");
assertContains("packages/ts/package.json", '"LICENSE"');
assertNotContains("crates/wasm/src/lib.rs", "canonicalize_json_web_key");
assertNotContains("crates/wasm/src/lib.rs", "base64url_encode");
assertNotContains("packages/ts/src/wasmProvider.ts", "canonicalizeJsonWebKey");
assertNotContains("packages/ts/src/gen/wasmModuleTypes.ts", "base64urlDecode");
assertContains("packages/ts/src/jwk.ts", "from \"@reallyme/codec\"");
assertContains("packages/ts/src/jwk.ts", "rejectPrivateKeyMaterial");
assertContains("packages/ts/src/jwk.ts", "codecBase64urlDecodeCanonical");
assertContains("packages/ts/src/jwk.ts", "ensureExactMembers");
assertContains("packages/ts/src/gen/jwk-contract.ts", "export const MAX_JWKS_KEYS = 1024;");
assertContains("packages/ts/src/gen/jwkOperations.ts", "checkedList(keys, project, MAX_JWKS_KEYS)");
assertContains("packages/ts/src/validateList.ts", "count > maximum");
assertContains("packages/ts/src/validateList.ts", "Object.getOwnPropertyDescriptor(keys, index)");
assertContains("packages/ts/src/gen/jwkOperations.ts", "projectJwkSet(value, (key: unknown) => ReallyMeJwk.fromJwk(key))");
assertContains("packages/ts/src/gen/jwkValues.ts", "projectJwkSet(value, jwkWire.decode)");
assertContains("packages/ts/src/gen/jwkValues.ts", "projectJwkSet(keySet, jwkWire.encode)");
assertContains("packages/ts/src/gen/jwk-contract.ts", "export const MAX_JWK_CANONICAL_JCS_LENGTH = 8192;");
assertContains("packages/ts/src/protoJwk.ts", "ensureByteArrayAtMost(canonicalJcs, MAX_JWK_CANONICAL_JCS_LENGTH)");
assertContains(
  "packages/ts/src/gen/jwkValues.ts",
  "ensureByteArrayAtMost(bytes, MAX_CRYPTO_PROTO_MESSAGE_BYTES)",
);
assertNotContains("packages/ts/src/protoJwk.ts", "String.fromCharCode(...codeUnits)");
assertContains("packages/ts/src/signatureOperations.ts", "readIndependentProviderBytes(\n      suite.sign(secretKey, message),\n      suite.signatureLength,");
assertContains("packages/ts/src/gen/latticeSuites.ts", "signatureLength: widths.signature,");
assertContains("packages/ts/README.md", "JWKS ingress routes accept at most 1,024 keys");
assertContains("packages/ts/README.md", "WebAssembly linear memory does not shrink");
assertContains("packages/ts/README.md", "Treat a WebAssembly trap as fatal");
assertContains("packages/ts/README.md", "verify those bytes against a deployment-controlled digest");
assertContains("packages/ts/src/wasmProvider.ts", "createReallyMeWasmProvider");
assertContains("packages/ts/src/wasmProvider.ts", "installedProvider !== undefined");
assertContains("packages/ts/src/gen/wasmModuleTypes.ts", "rsaVerifyPkcs1v15");
assertContains("packages/ts/src/gen/wasmModuleTypes.ts", "rsaVerifyPss");
assertContains("crates/wasm/src/rsa.rs", "use crypto_runtime::rsa::{");
assertContains("crates/wasm/src/rsa.rs", "RSA_PUBLIC_KEY_DER_MAX_LEN");
assertContains("crates/wasm/src/rsa.rs", "RSA_SIGNATURE_MAX_LEN");
assertContains(
  "crates/wasm/src/rsa.rs",
  "Zeroizing::new(copy_bounded(message, MAX_WASM_INPUT_LENGTH)?)",
);
assertNotContains("crates/wasm/src/rsa.rs", "message.to_vec()");
assertNotContains("crates/wasm/src/rsa.rs", "crypto_rsa::");
assertNotContains("crates/wasm/Cargo.toml", "crypto-rsa =");
assertContains(
  "crates/crypto/tests/rsa_operation_response_tests.rs",
  "every_public_rsa_suite_matches_semantic_owner_facade_and_generated_response",
);
assertContains(
  "crates/crypto/tests/rsa_operation_response_tests.rs",
  "CryptoOperationResultBranch::RsaVerify",
);
assertContains(
  "crates/rsa/tests/rsa_pss_edge_tests.rs",
  "pss_accepts_rfc8017_em_len_one_byte_shorter_than_modulus",
);
assertNotContains(
  "crates/crypto/tests/signature_operation_tests.rs",
  "rsa_pss_non_byte_aligned_modulus_fails_closed",
);
assertContains("packages/ts/src/gen/aead.ts", "requireTrustedReallyMeWasmProvider(resolve())");
assertContains("packages/ts/src/gen/aead.ts", "CHACHA20_POLY1305_KEY_LENGTH");
assertContains("packages/ts/src/gen/aead.ts", "...bindAead(requireReallyMeWasmProvider)");
assertContains("packages/ts/src/validateBytes.ts", "ensureByteArray");
assertContains("packages/ts/src/gen/wireErrors.ts", 'from "./errorProjections.js"');
assertContains("packages/ts/src/gen/errorProjections.ts", "Record<KnownErrorReason, ReallyMeCryptoErrorCode>");
assertContains("packages/ts/src/gen/cryptoFacade.ts", "createReallyMeCrypto");
assertContains("packages/ts/src/gen/cryptoFacade.ts", "ReallyMeCryptoProviders");
assertContains("packages/ts/src/gen/cryptoFacade.ts", "resolveWasmProvider");
assertContains("packages/ts/src/cryptoFacade.ts", "requireTrustedReallyMeWasmProvider(configuredProvider)");
assertContains("packages/ts/src/gen/cryptoFacadeSymmetric.ts", "deriveArgon2id");
assertContains("packages/ts/src/gen/cryptoFacadeAsymmetric.ts", "deriveKemKeyPair");
assertContains("packages/ts/src/index.ts", "createReallyMeCrypto");
assertContains("packages/ts/src/index.ts", "createReallyMeWasmProvider");
assertContains("packages/ts/src/index.ts", "bestEffortClear");
assertContains("packages/ts/src/validateBytes.ts", "bestEffortClear(value)");
for (const cleanup of ["bestEffortClear(block)", "bestEffortClear(output)", "state.destroy()"]) {
  assertContains("packages/ts/src/jwaConcatKdf.ts", cleanup);
}
assertNotContains("packages/ts/src/jwaConcatKdf.ts", "concatBytes(");
assertContains("packages/ts/src/primeAgreement.ts", "bestEffortClear(uncompressed)");
assertContains("packages/ts/src/primeKeys.ts", "bestEffortClear(secretKey)");
for (const curve of ["P256", "P384", "P521"]) {
  assertContains("packages/ts/src/gen/primeAgreement.ts", curve.toLowerCase() + "Agreement = bindPrimeAgreement(" + curve.toLowerCase());
}
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "explicit crypto provider instances isolate WASM-backed routes",
);
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "explicit facades reject untrusted WASM verification providers",
);
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "package-global WASM provider is frozen after first install",
);
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "JWK facade rejects malformed public-key inputs",
);
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "JSON and protobuf JWKS boundaries enforce the same key-count limit",
);
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "protobuf JWK boundaries reject oversized bytes and canonical JCS with typed errors",
);
assertContains(
  "packages/ts/test/provider-trust.test.mjs",
  "all explicit provider routes reject fabricated identities before reading hooks",
);
assertContains("packages/ts/src/signatureOperations.ts", "ensureBytes(signature, suite.signatureLength)");
assertContains("packages/ts/src/gen/latticeApi.ts", "signatureOperations.verify(suite, signature, message, publicKey)");
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "explicit crypto provider instances fail closed without WASM provider",
);
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "explicit crypto provider instances do not leak into one another",
);
assertContains("packages/ts/test/reallyme-crypto.test.mjs", "deriveArgon2id(Argon2idKdfVersion.V1");
assertContains("packages/ts/test/reallyme-crypto.test.mjs", "deriveJwaConcatKdfSha256(bad");
assertContains("packages/ts/test/reallyme-crypto.test.mjs", "deriveKeyPair(bad");
assertContains("packages/ts/test/reallyme-crypto.test.mjs", "deriveKeyAgreementKeyPair(bad");
assertContains(
  "packages/ts/test/reallyme-crypto.test.mjs",
  "best-effort memory cleanup overwrites caller-owned TypeScript bytes",
);
assertContains("packages/ts/README.md", "createReallyMeCrypto");
assertContains("packages/ts/README.md", "Only the package's initialized WASM module is accepted.");
assertContains("packages/ts/README.md", "bestEffortClear(secretBytes)");
assertContains("packages/ts/README.md", "Direct raw WASM calls are unsupported for application logic.");
assertContains("packages/ts/README.md", "Explicit facades reject");
assertContains(
  "packages/ts/test/wasm-boundary.test.mjs",
  "custom seed-derived providers cannot bypass package ownership",
);
assertContains(
  "packages/ts/src/validateBytes.ts",
  "readIndependentProviderBytes",
);
assertContains(
  "crates/wasm/src/gen/ml_kem.rs",
  "Zeroizing::new(copy_exact(randomness, ML_KEM_ENCAPS_RANDOMNESS_LEN)?)",
);

const kotlinBuild = readText("packages/kotlin/build.gradle.kts");
if (!kotlinBuild.includes(`version = "${kotlinPackageVersion}"`)) {
  fail(`packages/kotlin/build.gradle.kts is not versioned ${kotlinPackageVersion}`);
}
assertContains("Package.swift", 'url: "https://github.com/reallyme/codec"');
assertContains("Package.swift", swiftCodecRequirement);
assertContains("Package.swift", 'name: "ReallyMeCryptoFFI"');
assertContains("Package.swift", "ReallyMeCryptoFFI.xcframework.zip");
assertContains("Package.swift", 'let ffiArtifactLocalPathOverride = ""');
assertContains("Package.swift", "REALLYME_CRYPTO_SWIFTPM_RUNTIME_FFI");
assertContains("Package.swift", "runtimeFfiOverrideMarkerPath");
assertContains("Package.swift", "FileManager.default.fileExists(atPath: runtimeFfiOverrideMarkerPath)");
const swiftPackageManifest = readText("Package.swift");
if (!/let useRuntimeFfiProvider\s*=\s*runtimeFfiOverrideRequested\s*&&\s*FileManager\.default\.fileExists\(atPath: runtimeFfiOverrideMarkerPath\)/u.test(swiftPackageManifest)) {
  fail("Package.swift must require both the explicit runtime-FFI request and its marker file");
}
assertContains("Package.swift", "if !useRuntimeFfiProvider");
assertContains("Package.swift", 'cryptoTargetDependencies.append("ReallyMeCryptoFFI")');
assertContains("Package.swift", 'cryptoSwiftSettings.append(.define("REALLYME_CRYPTO_LINKED_FFI"))');
assertNotContains("Package.swift", "build/swift/ReallyMeCryptoFFI.xcframework");
assertContains(".github/workflows/release-readiness.yml", "touch .reallyme-crypto-runtime-ffi");
assertContains(".github/workflows/swift-package-preflight.yml", "touch .reallyme-crypto-runtime-ffi");
assertContains(".github/workflows/swift-package-preflight.yml", "rm .reallyme-crypto-runtime-ffi");
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/gen/RustCAbiLinkedTypes.swift",
  "enum LinkedRustCAbiSymbol: String, CaseIterable",
);
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/RustCAbiLibrary.swift",
  "guard let linkedSymbol = LinkedRustCAbiSymbol(symbol)",
);
assertNotContains("packages/swift/Sources/ReallyMeCrypto/RustCAbiLibrary.swift", 'case "rm_crypto_');
assertNotContains(
  "packages/swift/Sources/ReallyMeCrypto/RustCAbiLibrary.swift",
  "public func loadFunction",
);
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/RustCAbiLibrary.swift",
  "ObjectIdentifier(type) == ObjectIdentifier(linkedSymbol.functionType)",
);
const swiftRustCAbiLibrary = [
  "packages/swift/Sources/ReallyMeCrypto/RustCAbiLibrary.swift",
  "packages/swift/Sources/ReallyMeCrypto/gen/RustCAbiLinkedTypes.swift",
  "packages/swift/Sources/ReallyMeCrypto/gen/LinkedTransport.swift",
  "packages/swift/Sources/ReallyMeCrypto/gen/LinkedBuffers.swift",
  "packages/swift/Sources/ReallyMeCrypto/gen/LinkedKeyWrap.swift",
].map((path) => readText(path)).join("\n");
const swiftLinkedSymbols = new Set(
  [...swiftRustCAbiLibrary.matchAll(/case\s+\w+\s*=\s*"(rm_crypto_[a-z0-9_]+)"/gu)].map(
    (match) => match[1],
  ),
);
const swiftDeclaredLinkedSymbols = new Set(
  [...swiftRustCAbiLibrary.matchAll(/@_silgen_name\("(rm_crypto_[a-z0-9_]+)"\)/gu)].map(
    (match) => match[1],
  ),
);
if (
  swiftLinkedSymbols.size !== swiftDeclaredLinkedSymbols.size ||
  [...swiftLinkedSymbols].some((symbol) => !swiftDeclaredLinkedSymbols.has(symbol))
) {
  fail("Swift linked FFI symbol registry does not exactly cover its typed declarations");
}
const ffiHeader = readText("crates/ffi/abi/reallyme_crypto_ffi.h");
for (const symbol of swiftLinkedSymbols) {
  if (!ffiHeader.includes(`${symbol}(`)) {
    fail(`Swift linked FFI symbol ${symbol} is absent from the canonical C header`);
  }
}
const swiftLoaderNames = [...swiftRustCAbiLibrary.matchAll(/loadFunction\(\s*"(rm_crypto_[a-z0-9_]+)"/gu)]
  .map(match => match[1]);
if (swiftLoaderNames.length !== swiftLinkedSymbols.size ||
    new Set(swiftLoaderNames).size !== swiftLinkedSymbols.size ||
    swiftLoaderNames.some(name => !swiftLinkedSymbols.has(name))) {
  fail("Swift dynamic loaders must cover the linked registry exactly once");
}
const swiftSourceRoot = "packages/swift/Sources/ReallyMeCrypto";
for (const entry of readdirSync(swiftSourceRoot, { withFileTypes: true })) {
  if (!entry.isFile() || !entry.name.endsWith(".swift")) {
    continue;
  }
  const path = `${swiftSourceRoot}/${entry.name}`;
  const source = readText(path);
  if (/\bloadFunction\s*\(/u.test(source)) {
    fail('Swift FFI adapters must use a generated typed loader in ' + path);
  }
}
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoLinkedRustCAbiTypeSafetyTests.swift",
  "testLinkedSymbolRejectsMismatchedFunctionType",
);
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/OperationResponse.swift",
  "count: Self.maxOperationResponseBytes",
);
assertNotContains("packages/swift/Sources/ReallyMeCrypto/OperationResponse.swift", "let sizingStatus");
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoOperationResponseTests.swift",
  "testPrimaryOperationResponseProcessorExecutesNativeOnce",
);
const swiftBindings = `${swiftSourceRoot}/gen/RustCAbiLinkedTypes.swift`;
assertContains(swiftBindings, "private let library: ReallyMeRustCAbiLibrary");
assertContains(swiftBindings, "private let address: Function");
assertContains(swiftBindings, "withExtendedLifetime(library)");
assertContains(`${swiftSourceRoot}/RustCAbiLibrary.swift`, "-> RustCAbiBinding<Function>");
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoLinkedRustCAbiTypeSafetyTests.swift",
  "testDynamicProcessorOwnsLibraryUntilCallbacksAreReleased",
);
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/ProviderCatalog.swift", "public struct ReallyMeCryptoProviders");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/ProviderCatalog.swift", "public enum ReallyMeRustCAbiProviderDiagnostic");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/ProviderCatalog.swift", "rustCAbiDiagnostic");
assertContains("packages/swift/Sources/ReallyMeCrypto/CryptoFacade.swift", "bundledProviderNotLinked");
assertNotContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeModels.swift", "ReallyMeKemKeyPair: Equatable");
assertNotContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeModels.swift", "ReallyMeKeyAgreementKeyPair: Equatable");
assertNotContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeModels.swift", "ReallyMeKemEncapsulation: Equatable");
assertNotContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeModels.swift", "ReallyMeHpkeSealedMessage: Equatable");
assertNotContains(
  "packages/swift/Sources/ReallyMeCrypto/P256SecureEnclaveEcdh.swift",
  "ReallyMeKeyAgreementHandleKeyPair: Equatable",
);
assertNotContains(
  "packages/swift/Sources/ReallyMeCryptoProtoAdapters/gen/FacadeProtoModels.swift",
  "ReallyMeKeyAgreementKeyPairProtoValue: Equatable",
);
assertNotContains(
  "packages/swift/Sources/ReallyMeCryptoProtoAdapters/gen/FacadeProtoModels.swift",
  "ReallyMeKemKeyPairProtoValue: Equatable",
);
assertNotContains(
  "packages/swift/Sources/ReallyMeCryptoProtoAdapters/gen/FacadeProtoModels.swift",
  "ReallyMeKemEncapsulationProtoValue: Equatable",
);
assertNotContains(
  "packages/swift/Sources/ReallyMeCryptoProtoAdapters/gen/FacadeProtoModels.swift",
  "ReallyMeHpkeSealedMessageProtoValue: Equatable",
);
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/gen/ProviderCatalog.swift",
  "public init(providers: ReallyMeCryptoProviders = .default)",
);
assertContains("packages/swift/Sources/ReallyMeCrypto/CryptoFacade.swift", "ReallyMeRustCAbiLibrary.bundledProvider()");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeOperations.swift", "deriveArgon2idKey");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeOperations.swift", "auxRand32: [UInt8]");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeOperations.swift", "public func deriveKeyPair(");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/SlhDsaParameters.swift", "public func deriveSlhDsaKeyPair");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeOperations.swift", "public static func deriveKemKeyPair(");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeOperations.swift", "public func deriveKemKeyPair(");
assertNotContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeOperations.swift", "seed: [UInt8]");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeOperations.swift", "publicKeyDer: [UInt8]");
assertContains("packages/swift/Sources/ReallyMeCrypto/CryptoFacade.swift", "func requireRustCAbiLibrary()");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeModels.swift", "CustomDebugStringConvertible");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeModels.swift", "secretKey: <redacted>");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeModels.swift", "sharedSecret: <redacted>");
assertContains("packages/swift/Sources/ReallyMeCrypto/MemoryHygiene.swift", "ReallyMeCryptoMemory");
assertContains("packages/swift/Sources/ReallyMeCrypto/MemoryHygiene.swift", "memset_s");
assertContains("packages/swift/Sources/ReallyMeCrypto/JwaConcatKdf.swift", "defer { ReallyMeCryptoMemory.bestEffortClear(&otherInfo) }");
assertContains("packages/swift/Sources/ReallyMeCrypto/JwaConcatKdf.swift", "hasher.update(data: sharedSecret)");
assertNotContains("packages/swift/Sources/ReallyMeCrypto/JwaConcatKdf.swift", "Data(sharedSecret)");
assertContains("packages/swift/Sources/ReallyMeCrypto/Pbkdf2.swift", "clear(&derived)");
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/Pbkdf2SecurityTests.swift",
  "testProviderFailureClearsPreviouslyAccumulatedOutput",
);
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/Pbkdf2SecurityTests.swift",
  "testMalformedProviderBlockFailsClosedAndIsCleared",
);
assertContains("packages/swift/Sources/ReallyMeCrypto/SealAeadWithRustCAbi.swift", "withAuthenticatedPlaintext");
assertContains("packages/swift/Sources/ReallyMeCrypto/MapRustCAbiStatus.swift", "bestEffortClear(&plaintext)");
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/gen/AeadProviders.swift",
  "return try ReallyMeAesGcm.sealAes192Gcm",
);
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/gen/AeadProviders.swift",
  "return try ReallyMeAesGcm.openAes192Gcm",
);
assertContains("packages/swift/Sources/ReallyMeCrypto/SealHpkeWithRustCAbi.swift", "withAuthenticatedPlaintext");
assertContains("packages/swift/Sources/ReallyMeCrypto/WrapAesKwWithRustCAbi.swift", "bestEffortClear(&output)");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/Argon2id.swift", "bestEffortClear(&derivedKey)");
assertContains("packages/swift/Sources/ReallyMeCrypto/GenerateRustKeyPair.swift", "bestEffortClear(&secretKey)");
assertContains("packages/swift/Sources/ReallyMeCrypto/PrimeSignatureProvider.swift", "bestEffortClear(&secretKey)");
assertContains("packages/swift/Sources/ReallyMeCrypto/PrimeSignatureProvider.swift", "bestEffortClear(&returnedSecretKey)");
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/P256SecureEnclaveEcdh.swift",
  "kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave",
);
assertContains("packages/swift/Sources/ReallyMeCrypto/GenerateRustKeyPair.swift", "bestEffortClear(&publicKey)");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/SlhDsaParameters.swift", "return try rustKeyPair(");
assertContains("packages/swift/Sources/ReallyMeCrypto/EncapsulateWithRustCAbi.swift", "bestEffortClear(&sharedSecret)");
assertContains("packages/swift/Sources/ReallyMeCrypto/gen/LatticeSuites.swift", "try library.loadXWing768GenerateKeyPairDerand()");
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoTests.swift",
  "testBestEffortMemoryCleanupOverwritesCallerOwnedSwiftBytes",
);
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoTests.swift",
  "testSecretBearingContainersRedactStringDescriptions",
);
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoGenericFacadeTests.swift",
  "testDefaultProviderReportsBundledRustCAbiState",
);
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoGenericFacadeTests.swift",
  "testExplicitProviderContextFailsClosedWithoutRustProvider",
);
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoGenericFacadeTests.swift",
  "testConfiguredProviderContextPreservesAppleNativeSemantics",
);
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoGenericFacadeTests.swift",
  "testConfiguredProviderContextRoutesRustBackedAlgorithmsWhenConfigured",
);
assertContains(
  "packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoGenericFacadeTests.swift",
  "ciphertextWithTag: [UInt8](repeating: 0, count: ReallyMeAesGcm.tagLength - 1)",
);
assertContains("packages/swift/README.md", "ReallyMeCrypto(providers: ReallyMeCryptoProviders");
assertContains("packages/swift/README.md", "Released SwiftPM packages ship the `ReallyMeCryptoFFI` binary target");
assertContains("packages/swift/README.md", "ReallyMeCryptoMemory.bestEffortClear");
assertContains("packages/swift/README.md", "non-interactive `.privateKeyUsage`");
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/RustCAbiLibrary.swift",
  "isAbsolutePath",
);
assertContains("packages/kotlin/build.gradle.kts", "junit-jupiter-api");
assertContains(
  "packages/kotlin/build.gradle.kts",
  'environment("CARGO_ENCODED_RUSTFLAGS", "")',
);
assertContains("packages/kotlin/build.gradle.kts", "reallyme.crypto.nativeResourcesDir");
assertContains("packages/kotlin/build.gradle.kts", "verifyBundledNativeResources");
assertContains("packages/kotlin/build.gradle.kts", "verifyHostBundledNativeResource");
assertContains("packages/kotlin/build.gradle.kts", "verifyExactNativeResources");
assertContains(
  "packages/kotlin/build.gradle.kts",
  "ReallyMe crypto native resources do not match the exact required file set",
);
assertContains("packages/kotlin/build.gradle.kts", "writeHostNativeManifest");
assertContains("packages/kotlin/build.gradle.kts", "inputs.file(stagedLibraryFile)");
for (const build of ["packages/kotlin/build.gradle.kts", "packages/kotlin-android/build.gradle.kts"]) {
  assertContains(build, "native-manifest.pb");
  assertContains(build, "scripts/write_native_manifest.mjs");
  assertContains(build, "--from-digests");
  assertNotContains(build, "native-manifest.json");
}
assertContains("packages/kotlin/build.gradle.kts", "me/really/crypto/native/linux-x86_64/libcrypto_ffi.so");
assertContains("packages/kotlin/build.gradle.kts", "me/really/crypto/native/windows-x86_64/crypto_ffi.dll");
assertContains("packages/kotlin/build.gradle.kts", "hostNativeSupported");
assertNotContains("packages/kotlin/build.gradle.kts", 'throw GradleException("unsupported host operating system');
assertNotContains("packages/kotlin/build.gradle.kts", 'throw GradleException("unsupported host architecture');
const gradleWrapperPaths = [
  "packages/kotlin-android/gradle/wrapper/gradle-wrapper.properties",
  "packages/kotlin/gradle/wrapper/gradle-wrapper.properties",
  "crates/conformance/platform/kotlin/gradle/wrapper/gradle-wrapper.properties",
];
const gradleDistributionVersion = "9.9.3";
const gradleDistributionSha256 =
  "4f2135b741f272acc88c168a52202a0a63fceee0cd61ee753da79694cd2b1e4b";
const gradleNetworkTimeoutMs = 60_000;
const gradleDownloadRetries = 3;
const gradleRetryBackOffMs = 1_000;
for (const path of gradleWrapperPaths) {
  assertContains(path, `distributionUrl=https\\://services.gradle.org/distributions/gradle-${gradleDistributionVersion}-bin.zip`);
  assertContains(path, `distributionSha256Sum=${gradleDistributionSha256}`);
  // Hosted runners start with an empty wrapper cache. A transient publisher or
  // CDN failure must not turn the supply-chain-verified download into a flaky
  // build, while the finite retry budget still fails closed on persistent loss.
  assertContains(path, `networkTimeout=${gradleNetworkTimeoutMs}`);
  assertContains(path, `retries=${gradleDownloadRetries}`);
  assertContains(path, `retryBackOffMs=${gradleRetryBackOffMs}`);
}
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/CryptoFacade.kt", "@JvmStatic");
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/gen/CryptoFacadeModels.kt",
  "public class ReallyMeSignatureKeyPair",
);
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/CryptoFacadeModels.kt", "secretKey=<redacted>");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/CryptoFacadeModels.kt", "sharedSecret=<redacted>");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeResult.kt", "ReallyMeNativeStatus");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeResult.kt", "decodeRustNativeResult");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/Errors.kt", "ReallyMeNativeStatus.PROVIDER_UNAVAILABLE -> ReallyMeCryptoException.ProviderFailure()");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeResult.kt", "encoded.fill(0)");
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeResult.kt",
  "if (status == ReallyMeNativeStatus.OK)",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeResult.kt",
  "bytes=<redacted>",
);
assertNotContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeResult.kt",
  "data class ReallyMeNativeResult",
);
assertNotContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeResult.kt",
  "bytes.contentHashCode()",
);
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt", "loadedLibraryPath");
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt",
  "loadedLibraryPath == canonicalPath",
);
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/Digest.kt", "catch (_: NoSuchAlgorithmException)");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/Hmac.kt", "catch (_: GeneralSecurityException)");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/JceProviders.kt", "cipherProviderName");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/JceProviders.kt", "signatureProviderName");
for (const curve of ["P256", "P384", "P521"]) {
  assertContains(`packages/kotlin/src/main/kotlin/me/really/crypto/gen/${curve}Ecdsa.kt`, "PrimeEcdsa(");
}
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/PrimeEcdsa.kt", "decodeCanonicalEcdsaDer(signature, domain.n, maxDerLength)");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/PrimeEcdsa.kt", "requireStandardSec1PublicKey(publicKey, compressedLength, uncompressedLength)");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/CanonicalEcdsaDer.kt", "catch (_: RuntimeException)");
const aesKwSourcePath = "packages/kotlin/src/main/kotlin/me/really/crypto/AesKw.kt";
const aesKwSource = scrubCommentsForAssertion(aesKwSourcePath, readText(aesKwSourcePath));
if (!/\bval\s+cipher\s*=\s*try\s*\{/u.test(aesKwSource)) {
  fail(`${aesKwSourcePath} must guard AES key unwrap cipher initialization`);
}
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/AesKw.kt", "throw ReallyMeCryptoException.ProviderFailure()");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/AesKw.kt", "throw ReallyMeCryptoException.AuthenticationFailed()");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/ManagedCleanup.kt", "ReallyMeCryptoMemory");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/JwaConcatKdf.kt", "derived.fill(0)");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/JwaConcatKdf.kt", "otherInfo.fill(0)");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/Pbkdf2.kt", "derived.fill(0)");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/Pbkdf2.kt", "iterations > MAX_ITERATIONS");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/Pbkdf2.kt", "generator.init(password, salt, providerIterations)");
assertContains(
  "packages/kotlin/src/test/kotlin/me/really/crypto/ReallyMeCryptoSymmetricTest.kt",
  "pbkdf2IterationConversionEnforcesPublicWorkBounds",
);
for (const path of [
  "packages/kotlin/src/main/kotlin/me/really/crypto/PostQuantumProvider.kt",
  "packages/kotlin/src/main/kotlin/me/really/crypto/gen/CryptoFacade.kt",
]) {
  assertContains(path, "ReallyMeRustProtocols");
  assertNotContains(path, "org.bouncycastle");
}
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/PostQuantum.kt", "org.bouncycastle");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustProtocols.kt", "bytes.fill(0)");
assertContains("crates/ffi/src/kotlin_protocol_support.rs", "Zeroizing");
assertContains("crates/ffi/src/gen/kotlin_key_agreement.rs", "key_agreement::derive_shared_secret");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustKeyAgreement.kt", "bytes.fill(0)");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/P256Ecdh.kt", "ReallyMeRustKeyAgreement");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/P384Ecdh.kt", "ReallyMeRustKeyAgreement");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/P521Ecdh.kt", "ReallyMeRustKeyAgreement");
assertContains(
  "packages/kotlin/src/test/kotlin/me/really/crypto/ReallyMeCryptoTest.kt",
  "bestEffortMemoryCleanupOverwritesCallerOwnedKotlinBytes",
);
assertContains(
  "packages/kotlin/src/test/kotlin/me/really/crypto/ReallyMeCryptoTest.kt",
  "secretBearingContainersDoNotStringifyOrHashSecretBytes",
);
assertContains(
  "packages/kotlin/src/test/kotlin/me/really/crypto/ReallyMeCryptoTest.kt",
  "classpathNativeExtractionUsesPrivateDirectoryAndRehashesOnDiskFile",
);
assertContains(
  "packages/kotlin/src/test/kotlin/me/really/crypto/ReallyMeCryptoTest.kt",
  "secretBearingKeyPairResultsDoNotAliasCallerInputs",
);
assertContains(
  "packages/kotlin/src/test/kotlin/me/really/crypto/ReallyMeCryptoTest.kt",
  "jceProviderIdentityIsInspectableForProviderBackedPrimitives",
);
assertContains(
  "packages/kotlin/src/test/kotlin/me/really/crypto/ReallyMeCryptoSymmetricTest.kt",
  "ByteArray(ReallyMeAesGcm.TAG_LENGTH - 1)",
);
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustAead.kt", "requireRustNativeBytes");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/Argon2id.kt", "requireRustNativeBytes");
assertContains("crates/ffi/src/kotlin_result.rs", "status_from_crypto_status");
for (const module of ["aead", "argon2id", "hpke", "key_agreement", "kmac", "post_quantum", "proto"]) {
  const file = `kotlin_${module}.rs`;
  const source = `crates/ffi/src/${file}`;
  const generated = `crates/ffi/src/gen/${file}`;
  assertContains(source, `include!("gen/${file}")`);
  assertContains(generated, "Java_me_really_crypto_");
  for (const path of [source, generated]) {
    assertNotContains(path, "Java_com_reallyme_crypto");
  }
}
assertContains("crates/ffi/src/kotlin_proto.rs", "fn process_operation_response");
assertContains("crates/ffi/src/kotlin_proto.rs", "reallyme_crypto::operation_contract");
assertContains("crates/ffi/src/kotlin_proto.rs", "MAX_CRYPTO_OPERATION_RESPONSE_BYTES");
const kotlinProtoBridge = readText("crates/ffi/src/kotlin_proto.rs");
const operationResponseStart = kotlinProtoBridge.indexOf("fn process_operation_response");
if (operationResponseStart < 0) {
  fail("Kotlin operation-response JNI bridge must exist");
}
if (kotlinProtoBridge.includes("fn process_proto_envelope")) {
  fail("Kotlin process-proto forwarding bridge must be removed");
}
const operationResponseBridge = kotlinProtoBridge.slice(operationResponseStart);
if (operationResponseBridge.includes("process_output(") || operationResponseBridge.includes("rm_crypto_process_")) {
  fail("Kotlin operation-response JNI bridge must not use probe/fill process_output");
}
if (!operationResponseBridge.includes("let output = process(request.as_slice())")) {
  fail("Kotlin operation-response JNI bridge must call the canonical Rust operation boundary once");
}
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt", "extractNativeResourceForLoad");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt", "Files.createTempDirectory");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt", "channel.force(true)");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt", "verifyNativeResourceOnDisk");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt", "System.load(loadedPath.toString())");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt", "PosixFileAttributeView");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt", "Files.isSymbolicLink(path)");
const kotlinNativeLoader = readText(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt",
);
const extractedLoadStart = kotlinNativeLoader.indexOf("private fun loadExtractedLibraryStatus(");
const explicitLoadStart = kotlinNativeLoader.indexOf("internal fun loadLibraryStatus(");
if (extractedLoadStart < 0 || explicitLoadStart < extractedLoadStart) {
  fail("Kotlin classpath native loader must remain a focused adapter");
}
const extractedLoad = kotlinNativeLoader.slice(extractedLoadStart, explicitLoadStart);
const finalValidation = extractedLoad.indexOf("validateExtractedLibraryForLoad(resource, path)");
const systemLoad = extractedLoad.indexOf("System.load(loadedPath.toString())");
if (finalValidation < 0 || systemLoad <= finalValidation) {
  fail("Kotlin classpath native loader must revalidate the extracted library immediately before load");
}
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/P256Ecdh.kt", "org.bouncycastle");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/P384Ecdh.kt", "org.bouncycastle");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/P521Ecdh.kt", "org.bouncycastle");
assertNotContains(
  "packages/kotlin/src/test/kotlin/me/really/crypto/ReallyMeCryptoTest.kt",
  "loadCodecProviderForTest",
);
assertNotContains(
  "packages/kotlin/src/test/kotlin/me/really/crypto/ProtoAdapterTest.kt",
  "loadCodecProviderForTest",
);
for (const metadataPath of [
  "packages/kotlin/gradle/verification-metadata.xml",
  "packages/kotlin-android/gradle/verification-metadata.xml",
  "crates/conformance/platform/kotlin/gradle/verification-metadata.xml",
]) {
  assertContains(metadataPath, "<verification-metadata");
  assertContains(metadataPath, "<sha256 value=");
}
assertContains("packages/kotlin/README.md", "scripts/verify_gradle_checksum_provenance.py");
assertContains("packages/kotlin/README.md", "gradle/verification-metadata.xml");
assertContains("packages/kotlin/README.md", `Android package use Gradle ${gradleDistributionVersion}`);
assertContains("packages/kotlin/README.md", "Android package uses Android Gradle Plugin 9.5.3");

const kotlinAndroidBuild = readText("packages/kotlin-android/build.gradle.kts");
if (!kotlinAndroidBuild.includes(`version = "${kotlinAndroidPackageVersion}"`)) {
  fail(`packages/kotlin-android/build.gradle.kts is not versioned ${kotlinAndroidPackageVersion}`);
}
assertContains("packages/kotlin-android/settings.gradle.kts", 'rootProject.name = "reallyme-crypto-android"');
assertContains("packages/kotlin-android/build.gradle.kts", 'artifactId = "crypto-android"');
assertContains(
  "packages/kotlin-android/build.gradle.kts",
  `implementation("me.really:codec-android") {\n        version { strictly("${mavenCodecRequirement}") }\n    }`,
);
assertContains("packages/kotlin-android/build.gradle.kts", "patchAndroidModuleCapabilities");
assertContains("packages/kotlin-android/build.gradle.kts", '"name" to "crypto-android"');
assertContains("packages/kotlin-android/build.gradle.kts", '"name" to "crypto"');
assertContains("packages/kotlin-android/build.gradle.kts", "releaseVariantReleaseApiPublication");
assertContains("packages/kotlin-android/build.gradle.kts", "releaseVariantReleaseRuntimePublication");
assertContains("packages/kotlin-android/build.gradle.kts", "reallyme.crypto.androidJniLibsDir");
assertContains("packages/kotlin-android/build.gradle.kts", "jniLibs.directories.clear()");
assertContains("packages/kotlin-android/build.gradle.kts", "jniLibs.directories += jniLibsDir.get().path");
assertContains("packages/kotlin-android/build.gradle.kts", "verifyReleaseAarContainsJniLibs");
assertContains("packages/kotlin-android/build.gradle.kts", "verifyAndroidNativeManifest");
assertContains("packages/kotlin-android/build.gradle.kts", "Android native manifest does not match packaged JNI bytes");
assertContains("packages/kotlin-android/build.gradle.kts", "release AAR JNI entry set does not match the approved ABI set");
assertContains("packages/kotlin-android/build.gradle.kts", 'ndkVersion = androidNdkVersion');
assertContains("packages/kotlin-android/build.gradle.kts", 'keepDebugSymbols.add("**/libcrypto_ffi.so")');
assertContains("packages/kotlin-android/build.gradle.kts", "assets.directories += nativeAssetsDir.get().path");
assertContains("packages/kotlin-android/build.gradle.kts", "reallyme-crypto/native-manifest.pb");
assertContains("packages/kotlin-android/build.gradle.kts", "buildAndroidJniLibs");
assertContains("packages/kotlin-android/build.gradle.kts", "androidJniLib64BitLoadAlignments");
assertContains("packages/kotlin-android/build.gradle.kts", "verifyElf64LoadAlignment");
assertContains("packages/kotlin-android/build.gradle.kts", "16_384L");
assertContains("packages/kotlin-android/build.gradle.kts", "androidJniLib32BitAlignmentPolicy");
assertContains("scripts/build_android_native_resources.sh", "max-page-size=16384");
assertContains("scripts/build_android_native_resources.sh", 'llvm-strip" --strip-debug');
assertContains("packages/kotlin-android/scripts/build-jni-libs.sh", "30.0.16248370");
assertContains(
  "packages/kotlin-android/gradle/verification-metadata.xml",
  "aapt2-9.5.3-16666295-linux.jar",
);
assertContains(
  "packages/kotlin-android/gradle/verification-metadata.xml",
  "aapt2-9.5.3-16666295-osx.jar",
);
assertContains(
  "packages/kotlin-android/gradle/verification-metadata.xml",
  "aapt2-9.5.3-16666295.pom",
);
assertContains("packages/kotlin-android/build.gradle.kts", 'testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"');
assertContains("packages/kotlin-android/build.gradle.kts", 'consumerProguardFiles("consumer-rules.pro")');
assertContains("packages/kotlin-android/build.gradle.kts", 'androidTestImplementation("androidx.test.ext:junit:1.3.0")');
assertContains("packages/kotlin-android/gradle.properties", "android.useAndroidX=true");
assertContains("packages/kotlin-android/scripts/build-jni-libs.sh", "scripts/build_android_native_resources.sh");
assertContains("packages/kotlin-android/consumer-rules.pro", "org.bouncycastle.**");
assertContains("packages/kotlin-android/consumer-rules.pro", "GeneratedMessageLite");
assertContains("packages/kotlin-android/consumer-rules.pro", "native <methods>");
assertContains("packages/kotlin-android/src/androidTest/kotlin/me/really/crypto/ReallyMeCryptoAndroidInstrumentedTest.kt", "aesGcmRoundTripsOnAndroidProviderLane");
assertContains("packages/kotlin-android/src/androidTest/kotlin/me/really/crypto/ReallyMeCryptoAndroidInstrumentedTest.kt", "aesKwUsesBundledBouncyCastleProviderOnAndroid");
assertContains("packages/kotlin-android/src/androidTest/kotlin/me/really/crypto/ReallyMeCryptoAndroidInstrumentedTest.kt", "rsaPkcs1v15AndPssVerifyOnAndroid");
assertContains("packages/kotlin-android/src/androidTest/kotlin/me/really/crypto/ReallyMeCryptoAndroidInstrumentedTest.kt", "rustJniArgon2idRouteLoadsFromBundledAndroidLibrary");
assertContains("packages/kotlin-android/src/androidTest/kotlin/me/really/crypto/ReallyMeCryptoAndroidInstrumentedTest.kt", "bip340SchnorrSignsAndVerifiesOnAndroidSecp256k1Lane");
assertContains("packages/kotlin-android/README.md", "native-manifest.pb` is a release and");
assertContains("packages/kotlin-android/README.md", "ReallyMeAndroidPlatformKeys");
assertContains("packages/kotlin-android/README.md", "A StrongBox request is strict and never");
assertContains("packages/kotlin/README.md", "`me.really:crypto`");
assertContains("packages/kotlin-android/README.md", "`me.really:crypto`");
assertContains("provider_manifest.json", '"api": "ReallyMeP256Ecdsa and ReallyMeAndroidPlatformKeys"');
assertContains("provider_manifest.json", '"api": "ReallyMeP256Ecdh and ReallyMeAndroidPlatformKeys"');
assertContains("packages/kotlin-android/src/main/kotlin/me/really/crypto/AndroidPlatformKeySupport.kt", "KeyProperties.PURPOSE_AGREE_KEY");
assertContains("packages/kotlin-android/src/main/kotlin/me/really/crypto/AndroidPlatformKeySupport.kt", "KeyProperties.SECURITY_LEVEL_STRONGBOX");
assertContains(
  "packages/kotlin-android/src/main/kotlin/me/really/crypto/AndroidPlatformKeySupport.kt",
  "KeyFactory.getInstance(EC_ALGORITHM, ANDROID_OPENSSL)",
);
assertContains(
  "packages/kotlin-android/src/main/kotlin/me/really/crypto/AndroidPlatformKeys.kt",
  "return withMappedPlatformErrors {",
);
assertContains(
  "packages/kotlin-android/src/main/kotlin/me/really/crypto/gen/AndroidPlatformHandles.kt",
  "public fun newKeyAgreementOperation(privateKeyHandle: ByteArray): KeyAgreement",
);
assertNotContains(
  "packages/kotlin-android/src/main/kotlin/me/really/crypto/AndroidPlatformKeySupport.kt",
  "challenge.fill(0)",
);
assertContains("packages/kotlin-android/src/main/kotlin/me/really/crypto/AndroidPlatformKeySupport.kt", "requireNonExportable(privateKey)");
assertContains("packages/kotlin-android/src/main/kotlin/me/really/crypto/HardwareKeyStore.kt", "requireNonExportable(key)");
assertContains("packages/kotlin-android/src/main/kotlin/me/really/crypto/AndroidPlatformKeySupport.kt", "internal fun requirePlatformKeyApi()");
assertNotContains("packages/kotlin-android/src/main/kotlin/me/really/crypto/AndroidPlatformKeySupport.kt", "isInsideSecureHardware");
assertNotContains("packages/kotlin-android/src/main/kotlin/me/really/crypto/AndroidPlatformKeySupport.kt", '@Suppress("DEPRECATION")');
assertContains("packages/kotlin-android/src/androidTest/kotlin/me/really/crypto/ReallyMeCryptoAndroidInstrumentedTest.kt", "p256AndroidKeystoreSigningIsHardwareBackedOrFailsClosed");
assertContains("packages/kotlin-android/src/androidTest/kotlin/me/really/crypto/ReallyMeCryptoAndroidInstrumentedTest.kt", "p256AndroidKeystoreEcdhIsHardwareBackedOrFailsClosed");
assertContains("packages/kotlin-android/src/androidTest/kotlin/me/really/crypto/ReallyMeCryptoAndroidInstrumentedTest.kt", "p256AndroidStrongBoxSigningWhenAdvertised");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/JceProviders.kt", "BouncyCastleProvider()");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/JceProviders.kt", "isBundledBouncyCastleProvider");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/JceProviders.kt", "Security.getProvider");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/JceProviders.kt", "takeUnless");
assertNotContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/JceProviders.kt",
  "Cipher.getInstance(transformation)",
);
assertNotContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/JceProviders.kt",
  "Signature.getInstance(algorithm)",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/AesGcm.kt",
  "ReallyMeJceProviders.bouncyCastleCipher",
);
assertNotContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/AesGcm.kt",
  "ReallyMeJceProviders.cipher(",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RsaVerify.kt",
  "ReallyMeJceProviders.bouncyCastleSignature",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RsaVerify.kt",
  "ReallyMeJceProviders.bouncyCastleKeyFactory",
);
assertNotContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RsaVerify.kt",
  "ReallyMeJceProviders.signature(",
);
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/AesKw.kt", "ReallyMeJceProviders.bouncyCastleCipher");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/AesKw.kt", "ReallyMeJceProviders.cipher(");
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/AesKw.kt",
  "wrapped.size != keyToWrap.size + INTEGRITY_LENGTH",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/AesKw.kt",
  "encoded.size != wrappedKey.size - INTEGRITY_LENGTH",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/Kmac.kt",
  "derived.size != outputLength",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt",
  "loadBundledLibrary",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt",
  "platformNativeResource",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt",
  "/me/really/crypto/native",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt",
  "RESOURCE_MANIFEST_PATH",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt",
  "verifyNativeResource(resource, bytes)",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/RustNativeProvider.kt",
  "sha256Hex(bytes)",
);

assertContains("README.md", "actions/workflows/ci.yml/badge.svg");
assertContains("README.md", "provider_manifest.json");
assertContains("README.md", "CONTRACT.md");
assertContains("README.md", "The protobuf schema is the source of truth");
assertContains("SECURITY.md", "provider_manifest.json");
assertContains("SECURITY.md", "Portable Brainpool");
assertContains("SECURITY.md", "Caller-owned copies");
assertContains(".github/workflows/rust-ci.yml", "node scripts/publish_crates_in_order.mjs inspect");
assertContains(".github/workflows/rust-ci.yml", "Verify OpenMLS HPKE dependency isolation");
for (const [path, requiredCommands] of REQUIRED_WORKFLOW_GATES) {
  assertUnconditionalRequiredWorkflow(path, requiredCommands);
}
// Proof results describe one source revision. Keeping this lane unscoped makes
// release qualification require fresh proofs instead of ancestor evidence.
const formalLane = readJson(".github/release-readiness.json").lanes?.formal;
if (formalLane?.mode !== "required" || (formalLane.paths ?? []).length !== 0) {
  fail("formal verification must be required for every candidate without path exclusions");
}
readinessContext.assertFormalVerificationWorkflow(".github/workflows/formal-verification.yml", "proofs");
for (const command of [
  "cargo clippy --locked --workspace --all-targets --all-features -- -D warnings",
  "cargo nextest run --locked --workspace --no-default-features --features native",
  "cargo +1.100.1 test --locked --workspace --all-features",
]) {
  assertContains(".github/workflows/rust-ci.yml", command);
}
assertContains(
  ".github/workflows/rust-ci.yml",
  "--no-default-features --features native,hpke-openmls -e normal,build",
);
assertContains(
  ".github/workflows/rust-ci.yml",
  "p256|p521|k256|x448|reallyme-crypto-secp256k1|reallyme-crypto-x448",
);
assertContains(".github/workflows/rust-ci.yml", "node scripts/check_provider_routing.mjs");
assertContains(".github/workflows/release-readiness.yml", "REALLYME_CRYPTO_SWIFTPM_RUNTIME_FFI");
assertContains(".github/workflows/release-readiness.yml", "node packages/ts/scripts/browser-wasm-test.mjs");
assertContains(".github/workflows/rust-ci.yml", "bash scripts/check_wasm_browser_backends.sh");
assertContains(".github/workflows/rust-ci.yml", "toolchain: 1.100.1");
assertContains(".github/workflows/rust-ci.yml", "--target aarch64-linux-android");
assertContains(".github/workflows/rust-ci.yml", "--target aarch64-apple-ios");
assertContains(".github/workflows/rust-ci.yml", "bash scripts/test_native_sanitizers.sh");
assertContains(".github/workflows/rust-ci.yml", "bash scripts/test_ffi_abi_release_artifact.sh");
assertContains(".github/workflows/rust-ci.yml", "miri test --locked -p crypto-ffi --lib pointer::tests");
assertContains(".github/workflows/dependency-security.yml", "packages/kotlin/runtime/gradle.lockfile");
assertContains(".github/workflows/dependency-security.yml", "packages/kotlin-android/runtime/gradle.lockfile");
assertContains(".github/workflows/dependency-security.yml", "verify_gradle_checksum_provenance.py");
assertContains(".github/workflows/codeql.yml", "javascript-typescript");
assertContains(".github/workflows/codeql.yml", "java-kotlin");
assertContains(".github/workflows/codeql.yml", "language: actions");
assertContains(".github/workflows/codeql.yml", "language: rust");
assertContains(".github/workflows/codeql.yml", "language: swift");
assertContains(".github/workflows/codeql.yml", "swift package --manifest-cache none resolve --force-resolved-versions");
assertContains(".github/workflows/codeql.yml", "swift build --arch arm64");
for (const workflow of [
  ".github/workflows/kotlin-android-package-preflight.yml",
  ".github/workflows/swift-package-preflight.yml",
]) {
  assertNotContains(workflow, "tool: wasm-pack@");
  assertNotContains(workflow, "tool: wasm-bindgen-cli@");
  assertNotContains(workflow, "npm ci --prefix packages/ts");
}
assertContains("scripts/maven-central-bundle.local.sh", "scripts/stage-maven-central-bundle.sh");
assertContains(".github/workflows/fuzz.yml", "cargo install cargo-fuzz --version 0.13.2 --locked");
assertContains(".github/workflows/fuzz.yml", "cargo +nightly-2026-11-19 fuzz build");
assertContains(".github/workflows/fuzz-scheduled.yml", "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9");
assertContains(".github/workflows/fuzz-scheduled.yml", "cargo +nightly-2026-11-19 fuzz run");
for (const target of ["operation_response", "jwk_multikey", "key_encodings", "post_quantum_encodings", "operation_family_boundaries"]) {
  assertContains(".github/workflows/fuzz-scheduled.yml", target);
}
assertNotContains(".github/workflows/fuzz-scheduled.yml", "proto_result_envelope");
assertContains("fuzz/Cargo.toml", 'name = "operation_response"');
assertContains("fuzz/Cargo.toml", 'name = "jwk_multikey"');
assertContains("fuzz/Cargo.toml", 'name = "key_encodings"');
assertNotContains("fuzz/Cargo.toml", 'name = "proto_result_envelope"');
assertContains("fuzz/Cargo.toml", 'name = "post_quantum_encodings"');
assertContains("fuzz/Cargo.toml", 'name = "operation_family_boundaries"');
assertContains("fuzz/Cargo.toml", 'crypto-hpke = { package = "reallyme-crypto-hpke"');
assertContains("fuzz/Cargo.toml", 'crypto-pbkdf2 = { package = "reallyme-crypto-pbkdf2"');
assertContains("fuzz/Cargo.toml", '"hpke"');
assertContains("fuzz/Cargo.toml", '"ml-dsa-44"');
assertContains("fuzz/Cargo.toml", '"rsa"');
assertContains("fuzz/Cargo.toml", '"x-wing"');
assertContains("fuzz/Cargo.toml", '"aes-kw"');
assertContains("fuzz/Cargo.toml", '"argon2id"');
assertContains("fuzz/fuzz_targets/operation_response.rs", "process_operation_response(data)");
assertContains(
  "fuzz/fuzz_targets/operation_response.rs",
  "process_operation_response_json(data)",
);
assertNotContains(
  "fuzz/fuzz_targets/operation_response.rs",
  "from_utf8(data)",
);
assertContains(
  "crates/proto/tests/operation_request_wire_tests.rs",
  "proto_json_policy_classifies_every_operation_selector_in_the_schema",
);
assertContains(
  "crates/proto/src/generated/buffa/reallyme.crypto.v1.crypto.__view.rs",
  "::buffa::json_helpers::ViewJsonErrorReason::Denied",
);
assertContains("fuzz/fuzz_targets/jwk_multikey.rs", "Jwk::from_json_bytes(data)");
assertContains("fuzz/fuzz_targets/jwk_multikey.rs", "Jwks::from_json_bytes(data)");
assertContains("fuzz/fuzz_targets/jwk_multikey.rs", "multikey_to_jwk(input, JwkOptions::default())");
assertNotContains("crates/jwk/src/jwk.rs", "serde(untagged)");
assertContains("crates/jwk/src/jwk/deserialize.rs", "CryptoError::PRIMITIVE_MALFORMED_JSON");
assertContains("crates/jwk/src/jwk/deserialize.rs", "MAX_JWK_MEMBER_COUNT");
assertContains("crates/jwk-multikey/src/to_multikey.rs", ".public_key_bytes()");
assertContains("crates/jwk/tests/public_jwk_envelope_tests.rs", "mismatched_same_parity_y_coordinates");
assertContains("crates/jwk/tests/public_jwk_envelope_tests.rs", "rejects_duplicate_members");
assertContains("packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoJwkTests.swift", "testJwkParserRejectsMismatchedEcCoordinates");
assertContains("packages/kotlin/src/test/kotlin/me/really/crypto/ReallyMeCryptoTest.kt", "jwkParserRejectsMismatchedEcCoordinates");
assertContains("packages/ts/test/reallyme-crypto.test.mjs", "rejects mismatched EC coordinates in both parity classes");
assertContains("packages/swift/Sources/ReallyMeCrypto/Jwk.swift", "canonicalizeJson(json)");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/Jwk.kt", "ReallyMeCodec.canonicalizeJson(json)");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/JwkDocument.kt", "JsonParser.parseString(canonical)");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/Jwk.kt", "FlatJwkJsonParser");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/Jwk.kt", "FlatJwksJsonParser");
assertContains("packages/swift/Tests/ReallyMeCryptoTests/ReallyMeCryptoJwkTests.swift", "testJwkParserRejectsDuplicateUnknownAndMixedShapeMembers");
assertContains("packages/kotlin/src/test/kotlin/me/really/crypto/ReallyMeCryptoTest.kt", "jwkParserRejectsDuplicateUnknownAndMixedShapeMembers");
assertContains("vectors/negative/fail_closed.json", "jwk-ec-mismatched-y-same-parity");
assertContains("vectors/negative/fail_closed.json", "jwk-ec-mismatched-y-opposite-parity");
assertContains("fuzz/fuzz_targets/key_encodings.rs", "private_key_from_pkcs8_der(data)");
assertContains("fuzz/fuzz_targets/key_encodings.rs", "verify_p384_sha384_message_der");
assertContains("fuzz/fuzz_targets/key_encodings.rs", "verify_p521_sha512_message_der");
assertContains("fuzz/fuzz_targets/key_encodings.rs", "secp256k1_ecdsa_der_to_jose_signature(data)");
assertNotContains("crates/p256/src/lib.rs", "der_to_jose_signature_permissive");
assertNotContains("crates/secp256k1/src/lib.rs", "der_to_jose_signature_permissive");
assertNotContains("fuzz/fuzz_targets/key_encodings.rs", "der_to_jose_signature_permissive");
for (const curve of ["p256", "secp256k1"]) {
  assertContains(`crates/${curve}/src/gen/signature_transcode.rs`, "codec_der::der::decode_unsigned_integer_pair");
}
assertContains("crates/p256/src/jose_signature.rs", "P256_CURVE_ORDER");
assertContains("crates/secp256k1/src/jose_signature.rs", "SECP256K1_CURVE_ORDER");
assertContains(
  "crates/p256/tests/jose_signature_tests.rs",
  "rejects_zero_and_out_of_range_p256_scalars",
);
assertContains(
  "crates/secp256k1/tests/jose_signature_tests.rs",
  "rejects_zero_and_out_of_range_secp256k1_scalars",
);
if (readdirSync("fuzz/fuzz_targets").includes("proto_result_envelope.rs")) {
  fail("removed proto_result_envelope fuzz target must not return");
}
assertContains("fuzz/fuzz_targets/post_quantum_encodings.rs", "ml_kem_512_decapsulate");
assertContains("fuzz/fuzz_targets/post_quantum_encodings.rs", "verify_ml_dsa_87");
assertContains("fuzz/fuzz_targets/post_quantum_encodings.rs", "verify_slh_dsa_sha2_128s");
assertContains("fuzz/fuzz_targets/operation_family_boundaries.rs", "HpkeKemId::try_from");
assertContains("fuzz/fuzz_targets/operation_family_boundaries.rs", "Pbkdf2Iterations::from_u32_modern");
assertContains(
  "crates/pbkdf2/src/constants.rs",
  "crypto_core::contract_constants::pbkdf2::PBKDF2_MAX_ITERATIONS",
);
assertContains("crates/pbkdf2/src/types.rs", 'include!("gen/iterations.rs");');
assertContains(
  "crates/pbkdf2/src/gen/iterations.rs",
  "PBKDF2_MODERN_MIN_ITERATIONS..=PBKDF2_MAX_ITERATIONS",
);
assertContains(
  "crates/crypto/tests/kdf_operation_response_tests.rs",
  "operation_response_rejects_excessive_pbkdf2_work_before_derivation",
);
assertContains(
  "packages/ts/src/gen/algorithms.ts",
  "export type ReallyMePbkdf2Algorithm = Extract<",
);
assertContains(
  "packages/ts/src/gen/operations.ts",
  "deriveKey: (algorithm: ReallyMePbkdf2Algorithm,",
);
assertContains(
  "packages/ts/src/gen/cryptoFacadeSymmetric.ts",
  "): SymmetricOperations => ({",
);
assertContains(
  "packages/ts/src/gen/cryptoFacadeSymmetric.ts",
  "deriveArgon2id: bindArgon2id(resolveWasmProvider)",
);
assertNotContains(
  "packages/ts/src/gen/cryptoFacadeSymmetric.ts",
  'case "Argon2id":\n        throw new ReallyMeCryptoError("unsupported-algorithm")',
);
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeOperations.swift",
  "case .argon2id:\n      throw ReallyMeCryptoError.unsupportedAlgorithm",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/gen/CryptoFacade.kt",
  "public fun deriveArgon2id(",
);
assertContains(
  "packages/ts/src/gen/pbkdf2Limits.ts",
  "PBKDF2_MAX_ITERATIONS = 10000000",
);
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/gen/Pbkdf2Limits.swift",
  "maxIterations: UInt32 = 10000000",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/gen/Pbkdf2Limits.kt",
  "MAX_ITERATIONS: UInt = 10000000u",
);
assertContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "RM_CRYPTO_PBKDF2_ITERATIONS_MAX     10000000",
);
assertContains("fuzz/fuzz_targets/operation_family_boundaries.rs", "derive_jwa_concat_kdf_sha256");
assertContains("fuzz/fuzz_targets/operation_family_boundaries.rs", "open_psk");
assertContains("fuzz/README.md", "`operation_response`");
assertContains("fuzz/README.md", "`jwk_multikey`");
assertContains("fuzz/README.md", "`key_encodings`");
assertNotContains("fuzz/README.md", "`proto_result_envelope`");
assertContains("fuzz/README.md", "`post_quantum_encodings`");
assertContains("fuzz/README.md", "`operation_family_boundaries`");
assertContains("fuzz/README.md", "cargo install cargo-fuzz --version 0.13.2 --locked");
assertContains("crates/p256/src/import_pem.rs", "validate_der_input(der)?");
assertContains(
  "crates/p256/src/import_pem.rs",
  "P256_MIN_KEY_DER_LEN..=P256_MAX_KEY_DER_LEN",
);
assertContains("README.md", "AES-128/192/256-KW");
assertContains("packages/kotlin/README.md", "BouncyCastle for SHA-3, AES-GCM, AES-KW");
assertContains("CONTRACT.md", "## Canonical Contract");
assertContains("CONTRACT.md", "CryptoOperationRequest");
assertContains("CONTRACT.md", "provider_manifest.json");
assertContains("CONTRACT.md", "`vectors/`");
assertContains("CONTRACT.md", "Rust remains the reference implementation");
assertContains("vectors/manifest.json", '"negative_vectors"');
assertContains("vectors/manifest.json", '"lifecycle_vectors"');
assertContains("vectors/negative/fail_closed.json", '"schemaVersion": 1');
assertContains("vectors/negative/fail_closed.json", "pbkdf2-hmac-sha256-below-public-minimum");
assertContains("vectors/negative/fail_closed.json", "platform-key-secure-enclave-duplicate-tag");
assertContains("vectors/platform_key_lifecycle.json", "swift-secure-enclave-ecdh-duplicate-tag");
assertContains("vectors/platform_key_lifecycle.json", "swift-secure-enclave-ecdh-round-trip");
assertContains("vectors/platform_key_lifecycle.json", "swift-secure-enclave-ecdh-idempotent-delete");
assertContains("vectors/platform_key_lifecycle.json", "swift-secure-enclave-signing-duplicate-tag");
assertContains("vectors/platform_key_lifecycle.json", "swift-secure-enclave-signing-round-trip");
assertContains("vectors/platform_key_lifecycle.json", '"outcome": "success"');
assertContains("vectors/platform_key_lifecycle.json", '"evidence"');
assertContains("vectors/platform_key_lifecycle.json", "android-strongbox-signing-round-trip");
assertContains("crates/conformance/src/bin/gen_vectors/gen/models.rs", "lifecycle_vectors");
assertContains("crates/conformance/src/bin/gen_vectors/manifest.rs", "platform_key_lifecycle.json");
assertContains("crates/conformance/scripts/verify-ts-native-vectors.mjs", '"hmac_sha384"');
assertContains("crates/conformance/scripts/verify-ts-native-vectors.mjs", '"hkdf_sha384.json"');
assertContains(
  "crates/conformance/tests/vectors/manifest_tests.rs",
  "platform_key_lifecycle_vectors_pin_hardware_provider_policy",
);
assertContains(
  "crates/crypto/tests/provider_manifest_tests.rs",
  "hardware_backed_providers_are_explicit_handle_backed_routes_only",
);
assertContains("scripts/check_negative_vectors.mjs", "negative vector check passed");
assertNotContains("buf.yaml", "reallyme/codec/v1/codec.proto");
assertContains("docs/protobuf.md", "not a generated mirror of the Rust package API");
assertContains("docs/protobuf.md", "CryptoOperationResponse");
assertContains("docs/protobuf.md", "reallyme_crypto::operation_contract::process_operation_response");
assertContains("README.md", "reallyme_crypto::operation_contract::process_operation_response");
assertNotContains("README.md", "reallyme_crypto::operation_response::process_operation_response");
assertContains("docs/protobuf.md", "PROVIDER_UNSUPPORTED_ALGORITHM");
assertContains("docs/conformance.md", "Provider tests compare input validation");
assertContains("crates/crypto/Cargo.toml", "operation-response = [");
assertNotContains("crates/crypto/src/lib.rs", "pub mod constant_time");
assertNotContains("crates/crypto/src/lib.rs", "pub mod proto_process");
assertContains("crates/ffi/src/lib.rs", "pub mod operation_response");
assertNotContains("crates/ffi/src/lib.rs", "pub mod proto_process");
assertContains(
  "crates/ffi/src/gen/operation_response.rs",
  "rm_crypto_process_operation_response",
);
assertContains("crates/ffi/src/operation_response.rs", "fn process_request(");
assertContains("crates/ffi/src/operation_response.rs", "let mut result = process(request);");
assertContains("crates/ffi/src/operation_response.rs", "result.zeroize();");
assertNotContains("crates/ffi/src/status.rs", "CRYPTO_PROTO_ERROR");
assertNotContains("crates/ffi/src/gen/status.rs", "CRYPTO_PROTO_ERROR");
assertNotContains("crates/ffi/abi/reallyme_crypto_ffi.h", "RM_CRYPTO_PROTO_ERROR");
assertNotContains("crates/ffi/abi/reallyme_crypto_ffi.h", "RM_CRYPTO_PROTO_OP_");
assertNotContains("crates/ffi/abi/reallyme_crypto_ffi.h", "rm_crypto_process_proto");
assertContains("crates/ffi/abi/reallyme_crypto_ffi.h", "RM_CRYPTO_CHACHA20_POLY1305_NONCE_LEN");
assertContains("crates/ffi/abi/reallyme_crypto_ffi.h", "RM_CRYPTO_XCHACHA20_POLY1305_NONCE_LEN");
assertContains("crates/ffi/abi/reallyme_crypto_ffi.h", "rm_crypto_chacha20_poly1305_encrypt");
assertContains("crates/ffi/abi/reallyme_crypto_ffi.h", "rm_crypto_xchacha20_poly1305_encrypt");
assertContains("crates/ffi/tests/ffi_boundary_tests.rs", "exported_ffi_symbol_names");
assertContains("crates/ffi/tests/ffi_boundary_tests.rs", "header_declares_every_exported_ffi_symbol");
assertContains("crates/ffi/src/kotlin_result.rs", "backend_internal_result");
assertContains("crates/ffi/src/kotlin_result.rs", "clear_pending_exception");
assertContains("crates/ffi/src/kotlin_result.rs", "CRYPTO_BUFFER_TOO_SMALL => KOTLIN_NATIVE_BACKEND_INTERNAL");
assertContains(
  "crates/ffi/src/gen/kotlin_result.rs",
  "Java_me_really_crypto_ReallyMeRustNativeProvider_probeNative<'local>",
);
assertContains("crates/wasm/src/ml_kem.rs", "use crate::validate_bytes::copy_exact;");
assertContains("crates/wasm/src/ml_kem.rs", "copy_exact(secret_key, ML_KEM_SECRET_KEY_LEN).map(Zeroizing::new)");
assertNotContains("crates/wasm/src/ml_kem.rs", "fn require_len(");
assertNotContains("crates/wasm/src/ml_kem.rs", "let bytes = bytes.to_vec();");
assertContains("crates/wasm/src/ml_dsa.rs", "copy_exact(secret_key, ML_DSA_SECRET_KEY_LEN).map(Zeroizing::new)");
assertContains("crates/proto/src/lib.rs", "pub mod wire");
assertContains("crates/proto/src/wire/error.rs", 'include!("../generated/wire_error.rs");');
assertContains("crates/proto/src/generated/wire_error.rs", "CryptoWireErrorBranch");
assertNotContains("crates/proto/src/wire/mod.rs", "CryptoProtoResult");
assertContains("crates/proto/src/generated/wire_error.rs", "reason_code");
assertContains("crates/proto/src/operation_response_wire.rs", "Zeroizing<Vec<u8>>");
assertNotContains("crates/proto/src/operation_response_wire.rs", "serde_json::Value");
assertContains("crates/proto/src/operation_response_wire.rs", 'include!("generated/response_admission.rs");');
assertContains("crates/proto/src/operation_response_wire.rs", "validate_operation_response(&response)?;");
assertContains("crates/proto/src/operation_response_wire.rs", ".and_then(validate_result)");
assertContains("crates/proto/src/operation_response_wire.rs", "CryptoOperationResponse");
assertContains("crates/proto/src/generated/wire_error.rs", "pub use crate::error_types::CryptoErrorBranch as CryptoWireErrorBranch;");
assertContains("crates/proto/src/generated/wire_error.rs", "pub fn try_new");
assertContains("crates/proto/src/wire/codec.rs", "decode_protobuf_with_limit");
assertNotContains("crates/proto/src/wire/codec.rs", "decode_json");
assertContains("crates/proto/src/operation_request_wire.rs", "decode_admitted_json(bytes, decode_reviewed_request)");
assertContains("crates/proto/src/generated/json_admission.rs", "serde_json::from_slice::<CryptoOperationRequest>");
assertContains("crates/proto/src/generated/json_admission.rs", "None => return Err(malformed_json_error())");
assertContains("crates/proto/src/operation_response_wire.rs", "encode_operation_response");
assertContains(
  "crates/proto/src/generated/wire_messages.rs",
  "pub fn encode_protobuf<M: WireMessage>(message: &M) -> Result<Zeroizing<Vec<u8>>, CryptoWireError>",
);
assertContains(
  "crates/proto/src/operation_response_wire.rs",
  ") -> Result<Zeroizing<Vec<u8>>, CryptoWireError>",
);
assertContains("crates/proto/src/operation_response_wire.rs", "decode_operation_response");
assertContains("crates/proto/src/operation_response_wire.rs", "let response = decode_response_message(bytes)?;");
assertContains("crates/proto/src/wire/codec.rs", "with_max_message_size(max_bytes)");
assertContains("crates/proto/src/generated/wire_error.rs", "CryptoError::PRIMITIVE_MALFORMED_PROTOBUF");
assertContains("crates/proto/src/generated/wire_error.rs", "limits::CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT");
assertContains("crates/proto/src/operation_request_wire.rs", "CryptoError::PRIMITIVE_MALFORMED_JSON");
assertContains(
  "crates/proto/src/wire/codec.rs",
  "CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED",
);
assertContains("crates/proto/src/generated/contract_constants.rs", "MAX_CRYPTO_PROTO_MESSAGE_BYTES");
assertContains("crates/crypto/core/src/error/taxonomy.rs", "crypto_proto::error_types");
assertNotContains("crates/crypto/core/src/error/taxonomy.rs", "pub enum CryptoError");
assertContains(
  "crates/crypto/src/lib.rs",
  "AeadAlgorithm, Algorithm, CryptoError, HashAlgorithm, KeyWrapAlgorithm, MacAlgorithm",
);
assertContains("crates/crypto/signer/src/lib.rs", "pub use crypto_core::CryptoError;");
for (const role of ["signer", "verifier"]) {
  const path = "crates/crypto/signer/src/gen/" + role + ".rs";
  assertContains(path, ", CryptoError>;");
}
// Native areas expose the same validated schema error; independent error
// enums would recreate the vocabulary and lossy-conversion drift.
assertContains("crates/crypto/src/operations/mod.rs", "pub use crypto_core::CryptoError;");
for (const crate of ["crypto/dispatch", "hpke", "jwk", "jwk-multikey"]) {
  const root = "crates/" + crate + "/src/lib.rs";
  assertContains(root, "pub use crypto_core::CryptoError;");
  assertNotContains(root, "CryptoError as ");
}
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn keygen(");
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn derive_keypair(");
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn derive_keypair_from_ikm(");
assertContains(
  "crates/crypto/src/operations/hpke.rs",
  "crypto_core::contract_constants::operation_hpke::HPKE_OPERATION_MIN_INPUT_KEY_MATERIAL_LEN",
);
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn setup_sender_psk(");
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn seal_base(");
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn open_base(");
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn sender_export(");
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn receiver_export(");
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn seal_psk(");
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn open_psk(");
assertContains("crates/crypto/src/operations/platform_key.rs", 'include!("../gen/operations/platform_key.rs");');
assertContains("crates/crypto/src/gen/operations/platform_key.rs", "pub enum PlatformKeyOperation");
assertContains("crates/crypto/src/gen/operations/convert_platform_key.rs", "impl TryFrom<EnumValue<ProtoPlatformKeyOperation>>");
for (const method of ["family", "requires_existing_key", "produces_secret_material"]) {
  assertContains("crates/crypto/src/gen/operations/platform_key.rs", "pub const fn " + method + "(");
}
assertContains("crates/crypto/src/hpke.rs", "pub use crate::operations::hpke");
const hpkeSurface = readText("crates/crypto/src/hpke.rs")
  .match(/pub use crate::operations::hpke::\{([^}]+)\}/u)?.[1].split(",").map(name => name.trim());
for (const hpkeFunction of [
  "keygen",
  "derive_keypair",
  "derive_keypair_from_ikm",
  "setup_sender_psk",
  "setup_receiver_psk",
  "seal_base",
  "open_base",
  "sender_export",
  "receiver_export",
  "seal_psk",
  "open_psk",
]) {
  if (!hpkeSurface?.includes(hpkeFunction)) fail("missing HPKE facade operation " + hpkeFunction);
  assertContains("crates/crypto/src/operations/hpke.rs", `pub fn ${hpkeFunction}(`);
  assertNotContains("crates/crypto/src/hpke.rs", `${hpkeFunction}_raw`);
  assertNotContains("crates/crypto/src/hpke.rs", `${hpkeFunction}_operation`);
}
assertNotContains("crates/crypto/src/hpke.rs", "RawHpke");
assertContains("crates/crypto/src/hpke.rs", "HpkePskRef");
assertContains("crates/crypto/src/hpke.rs", "HpkePskIdRef");
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn seal_base_derand(");
assertContains("crates/crypto/src/operations/hpke.rs", "pub fn sender_export_derand(");
assertContains("crates/hpke/src/lib.rs", "sender_export_derand");
assertContains("crates/hpke/src/lib.rs", "setup_receiver_psk");
assertContains("crates/hpke/src/lib.rs", "setup_sender_psk_derand");
assertContains("crates/hpke/src/lib.rs", "HpkeSenderContext");
assertNotContains("crates/hpke/src/lib.rs", "HpkePskSenderContext");
assertNotContains("crates/hpke/src/setup_sender.rs", "pub type HpkePskSenderContext");
// Keep the compatibility one-shot API as a facade over the stateful PSK
// implementation. A second PSK key schedule here would recreate the exact
// protocol divergence that the OpenMLS context API is intended to remove.
assertContains(
  "crates/hpke/src/seal.rs",
  "setup_sender_psk(&HpkePskSenderSetupRequest",
);
assertContains(
  "crates/hpke/src/seal.rs",
  "setup_receiver_psk(&HpkePskReceiverSetupRequest",
);
assertNotContains("crates/hpke/src/seal.rs", "OpModeS::Psk");
assertNotContains("crates/hpke/src/seal.rs", "OpModeR::Psk");
assertContains(
  "crates/hpke/src/identifiers.rs",
  "MLS_192_MLKEM1024_AES256GCM_SHA384_P384",
);
assertContains(
  "crates/hpke/src/identifiers.rs",
  "MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87",
);
assertContains(
  "crates/hpke/tests/identifier_tests.rs",
  "assert_eq!(suite.kdf_id(), 0x0002)",
);
assertContains(
  "crates/hpke/src/identifiers.rs",
  "HPKE_MLKEM1024_HKDF_SHA384_AES256GCM",
);
assertContains(
  "crates/hpke/src/identifiers.rs",
  "HPKE_MLKEM1024P384_HKDF_SHA384_AES256GCM",
);
assertContains(
  "crates/hpke/tests/hpke_pq_vector_tests.rs",
  "ml_kem_768_kem_matches_hpke_pq_draft_vector",
);
const hpkeManifest = readText("crates/hpke/Cargo.toml");
const openMlsFeatureStart = hpkeManifest.indexOf("openmls = [");
const openMlsFeatureEnd = hpkeManifest.indexOf("\n]", openMlsFeatureStart);
if (openMlsFeatureStart < 0 || openMlsFeatureEnd < 0) {
  fail("crates/hpke/Cargo.toml is missing the OpenMLS feature aggregate");
}
const openMlsFeature = hpkeManifest.slice(openMlsFeatureStart, openMlsFeatureEnd);
if (!openMlsFeature.includes('"kdf-hkdf-sha384"')) {
  fail("OpenMLS HPKE feature aggregate must enable HKDF-SHA384");
}
if (openMlsFeature.includes('"kdf-shake256"')) {
  fail("OpenMLS HPKE feature aggregate must not enable SHAKE256");
}
assertContains(
  "crates/hpke/tests/openmls_compatibility_tests.rs",
  "xwing_arbitrary_ikm_matches_the_deployed_openmls_libcrux_vector",
);
assertContains(
  "crates/crypto/src/operation_contract/hpke.rs",
  "crate::operations::hpke::derive_keypair_from_ikm",
);
assertContains(
  "crates/crypto/tests/hpke_operation_contract_tests.rs",
  "post_quantum_hpke_suites_execute_through_the_serialized_contract",
);
assertContains(
  "crates/ffi/tests/operation_response_ffi_tests.rs",
  "ffi_operation_contract_executes_post_quantum_hpke_suite_matrix",
);
assertContains("crates/crypto/src/gen/hash_operations.rs", "SecretMaterialOperation::Hash");
assertNotContains("crates/crypto/src/gen/hash_operations.rs", ".into_bytes()");
assertContains("crates/crypto/src/operations/random.rs", "pub fn fill_bytes(");
assertNotContains("crates/crypto/src/operations/key_encoding.rs", "copy_fixed_public_key");
assertContains("crates/ffi/src/key_buffers.rs", "match validate(public_key)");
for (const suite of ["ml_kem_512", "ml_kem_768", "ml_kem_1024", "ml_dsa_44", "ml_dsa_65", "ml_dsa_87"]) {
  assertContains("crates/crypto/src/gen/key_encoding.rs", "crypto_" + suite + "::assert_public_key(public_key)");
  assertContains("crates/ffi/src/gen/" + suite + ".rs", "key_encoding::validate_" + suite + "_public_key");
}
assertContains(
  "crates/proto/src/generated/response_admission.rs",
  "pub const MAX_CRYPTO_OPERATION_RESPONSE_BYTES",
);
assertContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "rm_crypto_process_operation_response(",
);
assertNotContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "RM_CRYPTO_ED25519_EXPANDED_SECRET_KEY_LEN",
);
assertContains("crates/ffi/src/pointer_range_registry.rs", "if ranges.active");
assertContains("crates/ffi/src/lib.rs", "pub(crate) mod pointer;");
assertNotContains("crates/ffi/src/lib.rs", "pub mod pointer;");
assertContains(
  "crates/ffi/src/pointer_tests.rs",
  "nested_ffi_guard_fails_without_clearing_outer_input_ranges",
);
assertContains(
  "crates/ffi/src/aead_buffers.rs",
  "reallyme_crypto::operations::aead::seal",
);
assertContains(
  "crates/ffi/src/hpke.rs",
  "reallyme_crypto::operations",
);
assertContains(
  "crates/ffi/src/hmac.rs",
  "reallyme_crypto::operations::mac::authenticate",
);
assertContains(
  "crates/ffi/src/csprng.rs",
  "reallyme_crypto::operations::random::fill_bytes",
);
assertNotContains("crates/crypto/src/operation_contract/hpke.rs", "crypto_hpke::");
assertContains(
  "crates/crypto/tests/hpke_operation_contract_tests.rs",
  "primary_operation_contract_executes_all_hpke_branches",
);
assertNotContains("Cargo.toml", '"crates/operation-contract"');
assertContains("crates/crypto/src/lib.rs", "pub mod secret_material;");
const policyRoot = "crates/crypto/src/gen/secret_material/";
for (const policyType of [
  "SecretMaterialOperation", "DestructionPolicy", "ExportPolicy", "OutputMaterial",
  "BufferOwner", "RetentionPolicy", "SecretSensitivity", "ZeroizationPolicy",
]) {
  assertContains(policyRoot + "enums.rs", "pub enum " + policyType + " {");
  assertContains(policyRoot + "convert_enums.rs", "impl TryFrom<EnumValue<Proto" + policyType + ">> for " + policyType);
  assertContains(policyRoot + "convert_enums.rs", "impl From<" + policyType + "> for Proto" + policyType);
}
assertContains(policyRoot + "policy_views.rs", "pub struct OperationSecretMaterialPolicy");
assertContains("crates/crypto/src/secret_material/policy.rs", 'include!("../gen/secret_material/enums.rs");');
assertContains("crates/crypto/src/secret_material/convert_proto_policy.rs", 'include!("../gen/secret_material/convert_enums.rs");');
assertContains("crates/crypto/src/gen/kdf_operations.rs", "bind_operation_policy(SecretMaterialOperation::KeyDerivation)");
for (const operation of ["AeadOpen", "AeadSeal"]) {
  assertContains("crates/crypto/src/gen/aead_operations.rs", `bind_operation_policy(SecretMaterialOperation::${operation})`);
}
for (const [operationFile, policyBinding] of [
  ["aead.rs", 'include!("../gen/aead_operations.rs");'],
  ["constant_time.rs", "SecretMaterialOperation::ConstantTimeCompare"],
  ["hash.rs", 'include!("../gen/hash_operations.rs");'],
  ["hpke.rs", "SecretMaterialOperation::HpkeOpen"],
  ["kdf.rs", 'include!("../gen/kdf_operations.rs");'],
  ["kem.rs", "SecretMaterialOperation::KemDecapsulate"],
  ["key_agreement.rs", "SecretMaterialOperation::KeyAgreementSharedSecret"],
  ["key_encoding.rs", "SecretMaterialOperation::PublicKeyEncoding"],
  ["key_wrap.rs", "SecretMaterialOperation::KeyUnwrap"],
  ["mac.rs", "SecretMaterialOperation::MacAuthenticate"],
  ["random.rs", "bind_random_fill_policy(kind)"],
  ["signature.rs", "SecretMaterialOperation::SignatureSign"],
]) {
  assertContains(`crates/crypto/src/operations/${operationFile}`, policyBinding);
}
assertContains(
  "crates/crypto/dispatch/src/gen/provider.rs",
  "pub struct ProviderDecision",
);
for (const field of [
  "pub operation: ProviderOperation",
  "pub algorithm: Algorithm",
  "pub provider_kind: ProviderKind",
  "pub lane: ProviderLane",
  "pub disposition: ProviderDisposition",
  "pub reason: ProviderPolicyReason",
  "pub key_residency: KeyResidency",
  "pub key_copy_boundary: KeyCopyBoundary",
  "pub output_policy: ProviderOutputPolicy",
  "pub fallback: FallbackPolicy",
]) {
  assertContains("crates/crypto/dispatch/src/gen/provider.rs", field);
}
for (const registryFile of ["key_exchange.rs", "key_management.rs", "signature.rs"]) {
  assertContains(
    `crates/crypto/dispatch/src/registry/${registryFile}`,
    "require_provider(",
  );
}
for (const source of collectRustProductionSources("crates/crypto/src/operations")) {
  assertNotContains(source, "ContractErrorReason");
  assertNotContains(source, "MalformedProtobuf");
}
assertContains("vectors/manifest.json", '"vectors"');
assertContains("crates/crypto/dispatch/README.md", "inspectable `ProviderDecision`");
assertContains("packages/ts/src/proto.ts", "ReallyMeCryptoWireError");
assertNotContains("packages/ts/src/proto.ts", "ReallyMeCryptoProtoResult");
assertNotContains("packages/ts/src/proto.ts", "cryptoProtoResult");
assertNotContains("packages/ts/src/proto.ts", "cryptoProtoErrorResult");
assertContains("packages/swift/Sources/ReallyMeCryptoProtoAdapters/gen/WireError.swift", "ReallyMeCryptoWireError");
assertNotContains("packages/swift/Sources/ReallyMeCryptoProtoAdapters/gen/WireError.swift", "ReallyMeCryptoProtoResult");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/proto/WireError.kt", "ReallyMeCryptoWireError");
assertNotContains("packages/kotlin/src/main/kotlin/me/really/crypto/proto/ProtoAdapters.kt", "ReallyMeCryptoProtoResult");
if (readdirSync("gen/java/me/really/crypto/v1").some((name) => name.startsWith("CryptoProtoResult"))) {
  fail("retired Java result-envelope bindings must remain absent");
}
if (readdirSync("gen/kotlin/me/really/crypto/v1").some((name) => name.startsWith("CryptoProtoResult"))) {
  fail("retired Kotlin result-envelope bindings must remain absent");
}
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/proto/WireErrorAdapters.kt", "wireErrorFromNativeStatus");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/proto/WireError.kt", "nativeStatusError");
assertContains("buf.yaml", "modules:");
assertContains("buf.yaml", "- path: crates/proto/proto");
assertContains(".github/workflows/protobuf-ci.yml", `BUFFA_VERSION: ${buffaVersion}`);
assertContains(".github/workflows/protobuf-ci.yml", "BUF_VERSION: 1.76.0");
assertContains(".github/workflows/protobuf-ci.yml", "setup_only: true");
assertContains(".github/workflows/protobuf-ci.yml", "scripts/run_pinned_release_readiness.mjs");
assertContains(".github/workflows/protobuf-ci.yml", "buf breaking --against '.git#ref=ea731e6f2366d68bf4dc4a9d4ac7ce35a49e592f,subdir=crates/proto/proto'");
// The full Rust suite executes immutable-selector and wire-golden tests once.
// Protobuf CI independently verifies generation against committed bytes.
assertNotContains(".github/workflows/protobuf-ci.yml", "cargo test -p");
assertContains(".github/workflows/rust-ci.yml", "cargo +1.100.1 test --locked --workspace --all-features");
if (typeof readinessContext.assertReallyMeProtobufReleasePolicy !== "function") {
  fail("the reviewed package must enforce protobuf release policy");
}
const primaryOperationBoundaryPolicy = {
  protoPath: "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  operationRequest: "CryptoOperationRequest",
  operationResponse: "CryptoOperationResponse",
  operationResult: "CryptoOperationResult",
  errorMessage: "CryptoError",
  protoReadme: "crates/proto/README.md",
  protoCargo: "crates/proto/Cargo.toml",
  wirePath: "crates/crypto/src/operation_contract/boundary.rs",
  codecPath: "crates/proto/src/wire/codec.rs",
  binaryResponseNeedle: "CryptoOperationResponse",
  requiredCodecNeedles: ["decode_protobuf_with_limit(bytes, MAX_CRYPTO_OPERATION_RESPONSE_BYTES)", ".reject_unknown_fields()"],
  forbiddenCodecNeedles: ["serde_json::Value"],
  allowServices: false,
  sdkAdapters: [
    {
      path: "crates/wasm/src/gen/operation_response.rs",
      processOperationNeedle: "pub fn process_operation_response(",
      processOperationJsonNeedle: "pub fn process_operation_response_json(",
      binaryResponseNeedle: "process_operation_response_request(request.as_slice())",
    },
    {
      path: "packages/ts/src/gen/operationResponse.ts",
      processOperationNeedle: "export const processOperationResponse =",
      processOperationJsonNeedle: "export const processOperationResponseJson =",
      binaryResponseNeedle: "provider[method](request)",
    },
    {
      path: "packages/swift/Sources/ReallyMeCrypto/gen/CryptoFacadeOperations.swift",
      processOperationNeedle: "public func processOperationResponse(",
      processOperationJsonNeedle: "public func processOperationResponseJson(",
      binaryResponseNeedle: "ReallyMeRustCAbiOperationResponseProcessor(library: library)",
    },
    {
      path: "packages/kotlin/src/main/kotlin/me/really/crypto/gen/CryptoFacade.kt",
      processOperationNeedle: "public fun processOperationResponse(",
      processOperationJsonNeedle: "public fun processOperationResponseJson(",
      binaryResponseNeedle: "ReallyMeCryptoSymmetricFacade.processOperationResponse(request)",
    },
  ],
};

const repositoryPolicy = {
  generatedFreshnessMode,
  releasePackage: {
    version: "0.9.24",
    scriptPath: "scripts/check_release_readiness.mjs",
  },
  workflowActions: {},
  nodeWorkflows: {
    nodeVersion: "26",
  },
  cargoFuzz: [
    { workflow: ".github/workflows/fuzz.yml", job: "build" },
    { workflow: ".github/workflows/fuzz-scheduled.yml", job: "scheduled" },
  ],
  cargoWorkspace: {
    requireWorkspaceLints: true,
    requirePublishInclude: true,
    validatePublishablePathDependencies: true,
  },
  rustSource: {
    roots: ["."],
    generatedPrefixes: [
      "crates/proto/src/generated.rs",
      "crates/proto/src/generated",
      "crates/proto/tests/fixtures/guarded/generated",
    ],
    // The umbrella facade is documentation-heavy but contains only declarations
    // and re-exports. Keep a bounded allowance without relaxing implementation
    // modules beyond the shared 500-line production ceiling.
    moduleHardLines: 250,
  },
  // SDK jobs own source policy and runtime checks in CI. Full local and release
  // validation still execute all three policies through this same definition.
  typescriptSource: {
    roots: ["."],
    generatedPrefixes: [
      "gen/es",
      "packages/ts/src/proto/generated",
    ],
    tsconfigPaths: ["packages/ts/tsconfig.json"],
    staticAnalysis: {
      files: [
        {
          path: "packages/ts/tsconfig.json",
          required: [
            '"strict": true',
            '"noImplicitAny": true',
            '"noUncheckedIndexedAccess": true',
            '"exactOptionalPropertyTypes": true',
            '"useUnknownInCatchVariables": true',
          ],
        },
      ],
    },
    verification: [
      {
        roles: ["test"],
        command: "npm",
        args: ["--prefix", "packages/ts", "test"],
      },
      {
        roles: ["typecheck", "lint"],
        command: "npm",
        args: ["--prefix", "packages/ts", "run", "build:ts", "--", "--noEmit"],
      },
    ],
  },
  swiftSource: {
    roots: ["."],
    generatedPrefixes: [
      "gen/swift",
      "packages/swift/Sources/ReallyMeCrypto/gen",
      "packages/swift/Sources/ReallyMeCryptoProtoAdapters/gen",
    ],
    configuration: {
      files: [
        {
          path: "Package.swift",
          required: ["import PackageDescription"],
        },
        {
          path: "crates/conformance/platform/swift/Package.swift",
          required: ["import PackageDescription"],
        },
        {
          path: "scripts/check_swift_source_policy.sh",
          required: [
            "swift format lint",
            '"$(uname -s)" != "Darwin"',
            "-warnings-as-errors",
          ],
        },
        {
          path: ".github/workflows/release-readiness.yml",
          required: [
            "runs-on: macos-26",
            "run: node .release-readiness/scripts/run-consumer-check.mjs",
            "REALLYME_CRYPTO_SWIFTPM_RUNTIME_FFI",
          ],
        },
      ],
    },
    verification: [
      {
        roles: ["format", "lint", "build", "test"],
        command: "scripts/check_swift_source_policy.sh",
        args: [],
      },
    ],
  },
  kotlinSource: {
    roots: ["."],
    generatedPrefixes: [
      "gen/kotlin",
      "packages/kotlin/src/main/kotlin/me/really/crypto/gen",
      "packages/kotlin-android/src/main/kotlin/me/really/crypto/gen",
    ],
    houseStyle: {
      gradleBuildFiles: [
        "packages/kotlin/build.gradle.kts",
        "packages/kotlin-android/build.gradle.kts",
        "crates/conformance/platform/kotlin/build.gradle.kts",
      ],
    },
    configuration: {
      files: [
        {
          path: "packages/kotlin/build.gradle.kts",
          required: ["jvmToolchain(21)", "allWarningsAsErrors.set(true)"],
        },
        {
          path: "packages/kotlin-android/build.gradle.kts",
          required: ["allWarningsAsErrors.set(true)"],
        },
        {
          path: "crates/conformance/platform/kotlin/build.gradle.kts",
          required: ["jvmToolchain(21)", "allWarningsAsErrors.set(true)"],
        },
        {
          path: "scripts/check_kotlin_source_policy.sh",
          required: ["--dependency-verification", "check"],
        },
      ],
    },
    verification: [
      {
        roles: ["format", "static-analysis", "compile", "test"],
        command: "scripts/check_kotlin_source_policy.sh",
        args: [],
      },
    ],
  },
  spdx: {
    // License identifiers belong on source, scripts, and TOML configuration,
    // not documentation. Vendored sources retain their upstream licensing.
    extensions: [".rs", ".ts", ".js", ".mjs", ".py", ".sh", ".swift", ".kt", ".kts", ".java", ".h", ".c", ".proto", ".spthy", ".toml"],
    names: [],
    copyright: "SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited",
    license: "SPDX-License-Identifier: MIT OR Apache-2.0",
    exclusions: [
      { path: "crates/proto/src/generated", reason: "generated" },
      { path: "crates/proto/tests/fixtures/guarded/generated", reason: "generated" },
      { path: "packages/ts/src/proto/generated", reason: "generated" },
      { path: "gen", reason: "generated" },
    ],
    requireExclusionsMatched: true,
    requireExclusionReasons: true,
  },
  protobufBoundary: primaryOperationBoundaryPolicy,
  cargoMetadata: {
    packages: [
      {
        name: "reallyme-crypto",
        version: rustRootVersion,
        publish: "public",
        dependencies: [
          {
            name: "reallyme-codec",
            requirement: `^${codecMinimumVersion}`,
            source: "registry",
            optional: true,
            defaultFeatures: false,
            features: ["der"],
          },
          {
            name: "reallyme-crypto-core",
            requirement: `^${rustRootVersion}`,
            source: "path",
          },
          {
            name: "reallyme-crypto-dispatch",
            requirement: `^${rustRootVersion}`,
            source: "path",
            optional: true,
            defaultFeatures: false,
          },
          {
            name: "reallyme-crypto-proto",
            requirement: `^${cryptoProtoPackageVersion}`,
            source: "path",
            optional: true,
            defaultFeatures: false,
            features: ["generated"],
          },
          {
            name: "reallyme-crypto-signer",
            requirement: `^${rustRootVersion}`,
            source: "path",
            optional: true,
            defaultFeatures: false,
          },
        ],
      },
      {
        name: "reallyme-crypto-proto",
        version: cryptoProtoPackageVersion,
        publish: "public",
      },
      {
        name: "reallyme-crypto-dispatch",
        version: rustRootVersion,
        publish: "public",
        dependencies: [
          {
            name: "reallyme-codec-multikey",
            requirement: `^${codecMinimumVersion}`,
            source: "registry",
          },
        ],
      },
      {
        name: "reallyme-crypto-p256",
        version: rustRootVersion,
        publish: "public",
        dependencies: [
          {
            name: "reallyme-codec",
            requirement: `^${codecMinimumVersion}`,
            source: "registry",
            defaultFeatures: false,
            features: ["der"],
          },
          {
            name: "reallyme-codec-pem",
            requirement: `^${codecMinimumVersion}`,
            source: "registry",
            optional: true,
          },
        ],
      },
      {
        name: "reallyme-crypto-jwk",
        version: rustRootVersion,
        publish: "public",
        dependencies: [
          {
            name: "reallyme-codec-base64url",
            requirement: `^${codecMinimumVersion}`,
            source: "registry",
          },
          {
            name: "reallyme-codec-jcs",
            requirement: `^${codecMinimumVersion}`,
            source: "registry",
          },
        ],
      },
      {
        name: "reallyme-crypto-jwk-multikey",
        version: rustRootVersion,
        publish: "public",
        dependencies: [
          {
            name: "reallyme-codec-multikey",
            requirement: `^${codecMinimumVersion}`,
            source: "registry",
          },
          {
            name: "reallyme-codec-base64url",
            requirement: `^${codecMinimumVersion}`,
            source: "registry",
          },
        ],
      },
      {
        name: "crypto-ffi",
        version: rustRootVersion,
        publish: "private",
      },
      {
        name: "reallyme-crypto-wasm",
        version: rustRootVersion,
        publish: "private",
      },
    ],
  },
  text: {
    files: [
      {
        path: "Cargo.toml",
        required: ["overflow-checks = true"],
        forbidden: ["[patch.crates-io]"],
      },
      {
        path: "scripts/run_pinned_release_readiness.mjs",
        required: [
          `const RELEASE_READINESS_COMMIT = "${releaseReadinessCommit}";`,
          'const RELEASE_READINESS_CORE_SHA256 =\n  "67f6aa98c1bf85c5defcf2fe41d076e4f50f3ab46a1fad9577fa0a168e029f7f";',
          "const LOCAL_CHECKER_SHA256 =",
          "const LOCAL_CHECKER_DEPENDENCIES =",
          "scripts/crypto_operation_route_readiness.mjs",
          "scripts/workflow_gate_policy.mjs",
        ],
        forbidden: [
          "RELEASE_READINESS_COMMIT = \"main\"",
          "RELEASE_READINESS_COMMIT = \"master\"",
        ],
      },
    ],
  },
  workflows: [
    {
      path: ".github/workflows/rust-ci.yml",
      runSteps: [
        { name: "Dependency policy", job: "rust", run: LOCKED_DEPENDENCY_AUDIT },
      ],
      usesSteps: [{ name: "Install cargo-deny", job: "rust", action: "taiki-e/install-action" }],
    },
    {
      path: ".github/workflows/protobuf-ci.yml",
      runSteps: [
        {
          name: "Check protobuf compatibility",
          run: "buf breaking --against '.git#ref=ea731e6f2366d68bf4dc4a9d4ac7ce35a49e592f,subdir=crates/proto/proto'",
        },
        {
          name: "Check release readiness generated freshness",
          run: `${releaseReadinessCommand} --generated-freshness`,
        },
      ],
    },
  ],
};

// Full policy runs collect every source receipt. Package and generation
// jobs verify their own outputs against the independently checked source.
if (managedPolicy) assertRustSourcePolicy(repositoryPolicy.rustSource);
if (managedPolicy || sdkSourceMode === "--typescript-source") assertTypeScriptSourcePolicy(repositoryPolicy.typescriptSource);
if (managedPolicy || sdkSourceMode === "--swift-source") assertSwiftSourcePolicy(repositoryPolicy.swiftSource);
if (managedPolicy || sdkSourceMode === "--kotlin-source") assertKotlinSourcePolicy(repositoryPolicy.kotlinSource);
if (sdkSourceMode !== undefined) process.exit(0);

const assertReleaseWorkflowCredentialGates = () => {
  const lanes = [
    ["crates", "crates-package-preflight", "crates-release"],
    ["npm", "npm-package-preflight", "npm-package-release"],
    ["swift", "swift-package-preflight", "swift-package-release"],
    ["maven", "kotlin-android-package-preflight", "kotlin-android-package-release"],
  ];
  for (const [ecosystem, preflight, publish] of lanes) {
    const preflightPath = `.github/workflows/${preflight}.yml`;
    const publishPath = `.github/workflows/${publish}.yml`;
    assertContains(preflightPath, `run-name: Preflight ${ecosystem} ` + "${{ inputs.version }} ${{ inputs.source_sha }}");
    assertContains(preflightPath, "Show release form inputs");
    assertContains(preflightPath, "Verify dependency security for the candidate");
    assertContains(preflightPath, "Record verified CI");
    assertContains(publishPath, "git merge-base --is-ancestor");
    assertContains(publishPath, "Download verified package");
    assertContains(publishPath, "digest-mismatch: error");
    assertNotContains(publishPath, "if: inputs.publish");
  }

  assertContains(".github/workflows/crates-release.yml", "environment: crates-io-release");
  for (const [ecosystem, path] of [
    ["crates", ".github/workflows/crates-release.yml"],
    ["npm", ".github/workflows/npm-package-release.yml"],
  ]) {
    const violation = publishingCredentialViolation(readText(path), ecosystem);
    if (violation !== null) fail(`${path} violates publishing credential policy: ${violation}`);
  }
  assertContains(".github/workflows/crates-release.yml", "CRATE_ARCHIVE_DIR:");
  assertContains("scripts/publish_crates_in_order.mjs", "packaged bytes differ from the reviewed preflight archive");

  assertContains(".github/workflows/npm-package-release.yml", "environment: npm-release");
  assertNotContains(".github/workflows/npm-package-release.yml", "secrets.NPM_TOKEN");
  assertContains(".github/workflows/npm-package-release.yml", "--provenance --access public --ignore-scripts");
  assertContains(".github/workflows/npm-package-release.yml", "sha256sum --check");
  assertNotContains(".github/workflows/npm-package-release.yml", "npm ci");

  assertContains(".github/workflows/kotlin-android-package-release.yml", "environment: maven-release");
  assertContains(".github/workflows/kotlin-android-package-release.yml", "promote_maven_publications.sh");
  assertNotContains(".github/workflows/kotlin-android-package-release.yml", "gradlew");

  assertContains(".github/workflows/swift-package-release.yml", "environment: github-release");
  assertContains(".github/workflows/swift-package-release.yml", "GitHub release v${RELEASE_VERSION} already exists");
  assertContains(".github/workflows/swift-package-release.yml", "Git tag v${RELEASE_VERSION} already targets a different commit");
  assertNotContains(".github/workflows/swift-package-release.yml", "--clobber");
  assertNotContains(".github/workflows/swift-package-release.yml", "gh release edit");
};

const assertReleaseWorkflowPermissions = () => {
  const readOnlyWorkflow = { contents: "read" };
  for (const path of [
    ".github/workflows/dependency-security.yml",
    ".github/workflows/osv-lockfile-scan.yml",
  ]) {
    assertWorkflowPermissionsPolicy({ path, workflow: readOnlyWorkflow, jobs: {} });
  }
  assertWorkflowPermissionsPolicy({
    path: ".github/workflows/cla.yaml",
    workflow: readOnlyWorkflow,
    jobs: {
      "cla-signatures": { actions: "write", contents: "write", "pull-requests": "write" },
      "cla-merge-queue": { actions: "read", contents: "read", "pull-requests": "read" },
      CLAAssistant: { contents: "none" },
    },
  });
  for (const path of [
    ".github/workflows/rust-ci.yml",
    ".github/workflows/fuzz.yml",
    ".github/workflows/protobuf-ci.yml",
    ".github/workflows/jvm-native-resources.yml",
  ]) {
    assertWorkflowPermissionsPolicy({ path, workflow: readOnlyWorkflow, jobs: {} });
  }
  for (const name of ["crates", "npm", "swift", "kotlin-android"]) {
    assertWorkflowPermissionsPolicy({
      path: `.github/workflows/${name}-package-preflight.yml`,
      workflow: readOnlyWorkflow,
      jobs: { "verify-source-sha": { actions: "read", contents: "read" } },
    });
  }
  assertWorkflowPermissionsPolicy({
    path: ".github/workflows/crates-release.yml",
    workflow: readOnlyWorkflow,
    jobs: {
      "verify-release-sha": { actions: "read", contents: "read" },
      publish: { actions: "read", contents: "read" },
    },
  });
  assertWorkflowPermissionsPolicy({
    path: ".github/workflows/npm-package-release.yml",
    workflow: readOnlyWorkflow,
    jobs: {
      "verify-release-sha": { actions: "read", contents: "read" },
      publish: { actions: "read", contents: "read", "id-token": "write" },
    },
  });
  assertWorkflowPermissionsPolicy({
    path: ".github/workflows/swift-package-release.yml",
    workflow: readOnlyWorkflow,
    jobs: {
      "verify-release-sha": { actions: "read", contents: "read" },
      "swift-verify": { actions: "read", contents: "read" },
      "swift-release": { actions: "read", contents: "write" },
    },
  });
  assertWorkflowPermissionsPolicy({
    path: ".github/workflows/kotlin-android-package-release.yml",
    workflow: readOnlyWorkflow,
    jobs: {
      "verify-release-sha": { actions: "read", contents: "read" },
      publish: { actions: "read", contents: "read" },
    },
  });
};

const assertNoTemplateMarkers = (value, path = "repositoryPolicy") => {
  if (typeof value === "string") {
    if (value.includes("REPLACE_")) {
      fail(`${path} still contains an unresolved template marker`);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const [index, entry] of value.entries()) {
      assertNoTemplateMarkers(entry, `${path}[${index}]`);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [name, entry] of Object.entries(value)) {
      assertNoTemplateMarkers(entry, `${path}.${name}`);
    }
  }
};

const assertCryptoOperationBindings = (policy) => {
  const { extractProtoBlocks, stripProtoLineComments } = readinessContext;
  assertProtoContract(policy.protoPath);
  const proto = stripProtoLineComments(readText(policy.protoPath));
  const messages = new Map(extractProtoBlocks(proto, "message").map(({ name, body }) => [name, body]));
  if (extractProtoBlocks(proto, "service").length !== 0 ||
      !/\boneof\s+operation\s*\{/u.test(messages.get(policy.operationRequest) ?? "") ||
      !/\boneof\s+result\s*\{/u.test(messages.get(policy.operationResult) ?? "") ||
      !/\boneof\s+outcome\s*\{\s*CryptoOperationResult\s+result\s*=\s*1\s*;\s*CryptoError\s+error\s*=\s*2\s*;/u.test(messages.get(policy.operationResponse) ?? "")) {
    fail("protobuf operation request, result or error boundary changed");
  }
  assertContains(policy.protoReadme, "JSON is a generated ProtoJSON request convenience. Results remain one fully");
  for (const needle of [policy.operationRequest, policy.operationResponse, "Zeroizing<Vec<u8>>",
    "pub fn process_operation_response(", "pub fn process_operation_response_json("]) assertContains(policy.wirePath, needle);
  for (const needle of ["pub fn process_json(", "pub fn process_proto_with_operation", "pub fn process_proto_operation", "CodecProtoResultEnvelope"]) assertNotContains(policy.wirePath, needle);
  for (const needle of ["DecodeOptions::new()", policy.binaryResponseNeedle, ...policy.requiredCodecNeedles]) assertContains(policy.codecPath, needle);
  for (const needle of policy.forbiddenCodecNeedles) assertNotContains(policy.codecPath, needle);
  for (const adapter of policy.sdkAdapters) {
    for (const needle of [adapter.processOperationNeedle, adapter.processOperationJsonNeedle, adapter.binaryResponseNeedle]) assertContains(adapter.path, needle);
  }
};

const assertRepositoryPolicy = () => {
  assertNoTemplateMarkers(repositoryPolicy);
  assertReallyMeReleasePackagePolicy(repositoryPolicy.releasePackage);
  assertWorkflowActionsPinned(repositoryPolicy.workflowActions);
  assertNodeWorkflowJobsPinNode(repositoryPolicy.nodeWorkflows);
  for (const { workflow, job } of repositoryPolicy.cargoFuzz) {
    assertFuzzLockfileWorkflow(workflow, job);
    assertCargoFuzzWorkflowPolicy({
      workflow, version: "0.13.2", minimumInstallations: 1,
      requiredInstallSteps: [{ job, name: "Install cargo-fuzz" }],
    });
  }
  assertCargoWorkspacePolicy(repositoryPolicy.cargoWorkspace);
  if (managedPolicy) {
    const workspace = decodeCargoMetadata(run("cargo", ["metadata", "--locked", "--no-deps", "--format-version", "1"], { capture: true }).stdout);
    const workflow = ".github/workflows/rust-ci.yml";
    assertRustReleasePolicy({
      release: { workflow, job: "rust", step: "Test on the release toolchain" },
      msrv: workspace.packages.filter(({ publish }) => publish?.length !== 0)
        .map(({ name }) => ({ package: name, workflow, job: "rust-msrv", step: `Test ${name} at its declared MSRV` })),
      artifacts: [],
      dependencyReview: { workflow, job: "rust", step: "Dependency policy" },
    });
  }
  assertSpdxHeaders(repositoryPolicy.spdx);
  // The shared Buffa policy does not recognize rustfmt's multiline trait
  // implementations. Verify the generated owners with Crypto's checker.
  assertCryptoOperationBindings(primaryOperationBoundaryPolicy);
  assertNativeBuffaReadiness(readinessContext, {
    generatedFreshnessMode,
    buffaVersion,
    protoPath: primaryOperationBoundaryPolicy.protoPath,
  });
  assertCargoMetadataPolicy(repositoryPolicy.cargoMetadata);
  assertTextPolicy(repositoryPolicy.text);
  for (const workflow of repositoryPolicy.workflows) assertWorkflowPolicy(workflow);
  assertReleaseWorkflowCredentialGates();
  assertReleaseWorkflowPermissions();
};

assertCryptoOperationRouteReadiness({
  readJson,
  readText,
  fail,
  releasePackagesMode,
});
assertRepositoryPolicy();

assertContains("crates/proto/Cargo.toml", '"/proto/**/*.proto"');
assertContains("buf.gen.yaml", "json=true");
assertContains("crates/proto/Cargo.toml", '"buffa/json"');
assertNotContains("Cargo.toml", 'buffa = { version = "0.8.1", features = ["json"] }');
assertNotContains("crates/crypto/Cargo.toml", 'buffa = { version = "0.8.1", features = ["json"] }');
assertNotContains(
  "crates/crypto/src/operation_contract/response.rs",
  "CryptoProtoResult::from_message",
);
assertNotContains(
  "crates/crypto/src/operation_contract/request.rs",
  "decode_protobuf(",
);
assertDocumented(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "Potentially privacy-bearing protocol context",
);
assertContains(
  "packages/ts/src/aesKw.ts",
  "readIndependentProviderBytes(\n      wrap(wrappingKey, keyToWrap),",
);
assertContains(
  "packages/ts/src/aesKw.ts",
  "readIndependentProviderBytes(\n      unwrap(wrappingKey, wrappedKey),",
);
assertContains("packages/ts/src/gen/kmac.ts", "const inputs = [key, context, customization];");
assertContains("packages/ts/src/gen/kmac.ts", "readIndependentProviderBytes(value, outputLength, inputs)");
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/WrapAesKwWithRustCAbi.swift",
  "guard producedLength == output.count else",
);
assertContains(
  "crates/proto/src/generated/buffa/reallyme.crypto.v1.crypto.rs",
  "impl ::core::ops::Drop for CryptoAeadSealRequest",
);
assertContains(
  "crates/proto/src/generated/buffa/reallyme.crypto.v1.crypto.rs",
  "::buffa::json_helpers::bytes_policy::deserialize(d)",
);
assertContains(
  "crates/crypto/core/tests/wire_tests.rs",
  "public_wire_error_constructor_rejects_invalid_branch_reason_pairs",
);
assertContains(
  "crates/proto/tests/generated_tests.rs",
  "operation_response_codec_rejects_absent_semantic_oneofs",
);
assertContains(
  "crates/proto/tests/operation_contract_schema_tests.rs",
  "opaque_result_envelope_is_absent_from_the_v03_schema",
);
assertContains("packages/ts/src/proto.ts", "cryptoWireErrorTryNew");
assertContains("packages/swift/Sources/ReallyMeCryptoProtoAdapters/gen/WireError.swift", "tryNew");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/gen/proto/WireError.kt", "tryNew");
assertContains("scripts/stage_kotlin_native_resource.mjs", '["me", "really", "crypto", "native"]');
assertContains("scripts/write_native_manifest.mjs", "nativeManifestBytes");
assertContains("scripts/native_manifest.mjs", "reallyme-crypto-native");
assertContains("packages/kotlin/src/main/kotlin/me/really/crypto/NativeResourceManifest.kt", "NativeManifest.parseFrom(bytes)");
assertContains("scripts/verify_native_artifact_handoff.mjs", "NATIVE_SHA256_LINUX_X86_64");
assertContains("scripts/verify_native_artifact_handoff.mjs", "exact expected file set");
assertContains("scripts/verify_native_artifact_handoff.test.mjs", "rejects a substituted native library");
assertContains(
  "scripts/verify_native_artifact_handoff.test.mjs",
  "rejects a non-native class file anywhere in the artifact tree",
);
assertContains(
  ".github/workflows/external-vectors-audit.yml",
  "node scripts/vendor_external_vectors.mjs --check",
);
const externalVectorWorkflow = ".github/workflows/external-vectors-audit.yml";
assertContains(externalVectorWorkflow, '- "crates/hpke/**"');
const hpkeCorpusStep = extractWorkflowSteps(externalVectorWorkflow).filter(
  ({ name }) => name === "Execute HPKE RFC 9180 and PQ draft corpora",
);
if (hpkeCorpusStep.length !== 1 || hpkeCorpusStep[0].job !== "integrity" ||
    hpkeCorpusStep[0].condition !== null || hpkeCorpusStep[0].continueOnError !== null ||
    hpkeCorpusStep[0].run !== "cargo test --locked -p external-vector-audit --no-default-features --features native --test rfc9180_hpke --test hpke_pq") {
  fail(`${externalVectorWorkflow} must execute both HPKE corpora in its unconditional integrity job`);
}
for (const adapter of ["rfc9180_hpke", "hpke_pq"]) {
  const path = `tools/external-vector-audit/tests/${adapter}.rs`;
  assertContains(path, '#![cfg(feature = "native")]');
  assertNotContains(path, "#[ignore");
}
assertContains(
  "scripts/vendor_external_vectors.mjs",
  "await checkCommittedCorpus(provenance, requested.map((name) => SOURCES[name].source_id))",
);
assertNotContains(".github/workflows/kotlin-android-package-release.yml", "write_native_manifest.mjs");
assertContains(
  ".github/workflows/kotlin-android-package-preflight.yml",
  "write_native_manifest.mjs build/kotlin-native-resources/me/really/crypto/native build/kotlin-native-resources/me/really/crypto/native/native-manifest.pb",
);
assertContains("Cargo.toml", "[profile.release-ffi]");
assertContains("Cargo.toml", 'panic = "unwind"');
assertNotContains("crates/ffi/Cargo.toml", "require-unwind");
assertContains("crates/ffi/src/lib.rs", '#[cfg(not(panic = "unwind"))]');
assertDocumented(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "A probe executes the complete operation",
);
assertDocumented(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "Callers must discard every output",
);
assertContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "RM_CRYPTO_P256_SIGNATURE_DER_MAX_LEN        72",
);
assertContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "RM_CRYPTO_P256_SIGNATURE_JOSE_LEN           64",
);
assertContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "rm_crypto_p256_normalize_ecdsa_der_low_s",
);
assertContains(
  "crates/ffi/abi/reallyme_crypto_ffi.h",
  "rm_crypto_p256_normalize_ecdsa_jose_low_s",
);
assertContains("crates/p256/abi/p256_abi.h", "P256_SIGNATURE_DER_MAX_LEN       72");
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/P256SecureEnclaveEcdsa.swift",
  "signature.count <= signatureDerMaxLength",
);
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/gen/SecureEnclaveHandles.swift",
  "signatureDerMaxLength = CurveWidths.p256EcdsaDerSignatureMaxLength",
);
assertContains(
  "packages/swift/Sources/ReallyMeCrypto/gen/CurveWidths.swift",
  "static let p256EcdsaDerSignatureMaxLength = 72\n",
);
assertContains("scripts/build_kotlin_native_resource.sh", "--profile release-ffi");
assertNotContains("scripts/build_kotlin_native_resource.sh", "-C panic=unwind");
assertContains("scripts/build_kotlin_native_resource.sh", "unset CARGO_ENCODED_RUSTFLAGS");
assertContains("scripts/build_android_native_resources.sh", "cargo build --locked -p crypto-ffi");
assertContains("scripts/build_android_native_resources.sh", "libcrypto_ffi.so");
assertContains("scripts/build_android_native_resources.sh", "--profile release-ffi");
assertNotContains("scripts/build_android_native_resources.sh", "-C panic=unwind");
assertContains("scripts/build_android_native_resources.sh", "unset CARGO_ENCODED_RUSTFLAGS");
assertContains("scripts/build_android_native_resources.sh", "--strip-debug");
assertContains("scripts/build_swift_xcframework.sh", "cargo build --locked -p crypto-ffi");
assertContains("scripts/build_swift_xcframework.sh", "ReallyMeCryptoFFI.xcframework.zip");
assertContains("scripts/build_swift_xcframework.sh", "--profile release-ffi");
assertNotContains("scripts/build_swift_xcframework.sh", "-C panic=unwind");
assertContains("scripts/build_swift_xcframework.sh", "unset CARGO_ENCODED_RUSTFLAGS");
assertContains("scripts/build_swift_xcframework.sh", "Modules/module.modulemap");
assertNotContains("scripts/build_swift_xcframework.sh", "HEADERS_DIR}/module.modulemap");
assertContains("scripts/build_swift_xcframework.sh", "verify_xcframework_layout");
assertContains("scripts/build_swift_xcframework.sh", "normalize_xcframework_info_plist");
assertContains("scripts/build_swift_xcframework.sh", "framework module ReallyMeCryptoFFI");
assertContains("scripts/build_swift_xcframework.sh", "install_name_tool -id");
assertContains("scripts/build_swift_xcframework.sh", "@rpath/ReallyMeCryptoFFI.framework/ReallyMeCryptoFFI");
assertContains("scripts/prepare_swift_release_candidate.sh", "build_swift_xcframework.sh");
assertContains("scripts/prepare_swift_release_candidate.sh", "prepare_swift_binary_manifest.mjs");
assertContains("scripts/prepare_swift_release_candidate.sh", "verify_swift_release_artifact.mjs");
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/OperationResponse.kt",
  "processOperationResponseNative(request: ByteArray): ByteArray?",
);
assertContains(
  "packages/kotlin/src/main/kotlin/me/really/crypto/OperationResponse.kt",
  "requireNativeOperationResponse(response: ByteArray?)",
);
assertContains(
  "packages/kotlin-android/consumer-rules.pro",
  "ReallyMeCryptoException$ProviderFailure",
);
assertContains("scripts/prepare_swift_binary_manifest.mjs", "ffiArtifactChecksum");
assertContains("scripts/prepare_swift_binary_manifest.mjs", "--local-artifact-path");
assertContains("scripts/verify_swift_release_artifact.mjs", '"compute-checksum"');
assertContains("scripts/verify_swift_release_artifact.mjs", "Package.swift checksum does not match");
assertContains("scripts/verify_swift_release_artifact.test.mjs", "rejects a forged sidecar");
assertContains(".github/workflows/rust-ci.yml", "tool: nextest@0.9.152");
const rustWorkflow = ".github/workflows/rust-ci.yml";
const rustSteps = extractWorkflowSteps(rustWorkflow).filter(({ job }) => job === "rust");
const denyInstaller = rustSteps.find(({ name }) => name === "Install cargo-deny");
const denyAudit = rustSteps.find(({ name }) => name === "Dependency policy");
if (denyInstaller === undefined || denyAudit === undefined || denyInstaller.index >= denyAudit.index) {
  fail(`${rustWorkflow} must install Cargo Deny before the dependency audit`);
}
const denyInstallerInputs = readWorkflowStepInputs(
  `${rustWorkflow} rust/Install cargo-deny`, denyInstaller, readText(rustWorkflow).split(/\r?\n/u),
);
if (denyInstallerInputs.size !== 3 || denyInstallerInputs.get("tool") !== "cargo-deny@0.22.3" ||
    denyInstallerInputs.get("checksum") !== "true" || denyInstallerInputs.get("fallback") !== "none") {
  fail(`${rustWorkflow} must install the pinned Cargo Deny binary with checksum verification`);
}
assertContains(".github/workflows/rust-ci.yml", "tool: cargo-audit@0.23.0");
for (const path of [
  ".github/workflows/dependency-security.yml",
  ".github/workflows/codeql.yml",
]) {
  assertContains(path, "group: ${{ github.workflow }}-${{ github.event_name }}-${{ github.event.pull_request.number || (github.event_name == 'push' && github.ref) || github.sha }}");
  assertContains(path, "cancel-in-progress: ${{ github.event_name == 'pull_request' || github.event_name == 'push' }}");
}
for (const path of [
  ".github/workflows/rust-ci.yml",
  ".github/workflows/crates-package-preflight.yml",
]) {
  assertContains(
    path,
    `cargo install cargo-semver-checks --version ${cargoSemverChecksVersion} --locked`,
  );
  assertNotContains(path, `tool: cargo-semver-checks@${cargoSemverChecksVersion}`);
}
assertContains(rustWorkflow, "Cache Rust semver tooling and dependencies");
assertContains(rustWorkflow, `shared-key: semver-${cargoSemverChecksVersion}-baseline-0.5.1`);
assertContains(rustWorkflow, "cache-bin: true");
for (const cacheAction of ["Swatinem/rust-cache@", "actions/cache@", "actions/cache/restore@"]) {
  assertNotContains(".github/workflows/crates-package-preflight.yml", cacheAction);
}
for (const path of trackedFiles) {
  if (!/^\.github\/workflows\/[^/]+\.ya?ml$/u.test(path)) continue;
  const source = readText(path);
  const installers = extractWorkflowSteps(path).filter(({ uses }) => uses?.startsWith("taiki-e/install-action@"));
  for (const step of installers) {
    const inputs = readWorkflowStepInputs(`${path} ${step.job}/${step.name}`, step, source.split(/\r?\n/u));
    if (inputs.get("fallback") !== "none") fail(`${path} ${step.name} must disable installer fallbacks`);
  }
  if (path !== ".github/workflows/codeql.yml" && /^\s*security-events:\s*write\b/mu.test(source)) {
    fail(`${path} must not request unused security event write access`);
  }
}
assertContains(".github/workflows/rust-ci.yml", "scripts/audit_committed_lockfiles.sh");
assertContains(".github/workflows/rust-ci.yml", "cargo metadata --locked --format-version 1 --no-deps");
assertContains("packages/ts/scripts/build-wasm.mjs", '"--locked"');
assertContains(".github/workflows/jvm-native-resources.yml", "jvm native resources");
assertContains(".github/workflows/jvm-native-resources.yml", "kotlin-native-");
assertContains(".github/workflows/jvm-native-resources.yml", "build_kotlin_native_resource.sh");
assertContains(
  ".github/workflows/jvm-native-resources.yml",
  "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
);

const kotlinPreflightWorkflow = ".github/workflows/kotlin-android-package-preflight.yml";
assertContains(kotlinPreflightWorkflow, "jvm native preflight");
assertContains(kotlinPreflightWorkflow, "android aar preflight");
assertContains(kotlinPreflightWorkflow, "android instrumented preflight");
assertContains(kotlinPreflightWorkflow, "connectedDebugAndroidTest");
assertContains(kotlinPreflightWorkflow, 'ADB="${ANDROID_HOME}/platform-tools/adb"');
assertContains(kotlinPreflightWorkflow, "ANDROID_AVD_HOME");
assertContains(kotlinPreflightWorkflow, 'emulator" -list-avds');
assertContains(kotlinPreflightWorkflow, 'kill -0 "${EMULATOR_PID}"');
assertNotContains(kotlinPreflightWorkflow, '"${ADB}" wait-for-device');
assertContains(kotlinPreflightWorkflow, "build_kotlin_native_resource.sh");
assertContains(kotlinPreflightWorkflow, "linux_x86_64_sha256:");
assertContains(
  kotlinPreflightWorkflow,
  "verify_native_artifact_handoff.mjs verify build/kotlin-native-resources",
);
assertContains(
  kotlinPreflightWorkflow,
  "NATIVE_SHA256_WINDOWS_X86_64: ${{ needs.jvm-native.outputs.windows_x86_64_sha256 }}",
);
assertContains(kotlinPreflightWorkflow, "verifyReleaseAarContainsJniLibs");
assertContains(kotlinPreflightWorkflow, "verifyAndroidJniLibs");
assertContains(kotlinPreflightWorkflow, "publishAndroidReleasePublicationToLocalReleaseRepository");
assertContains(kotlinPreflightWorkflow, "packages/kotlin-android/gradlew");
assertContains(kotlinPreflightWorkflow, gradleWrapperValidationAction);
assertContains(kotlinPreflightWorkflow, "--dependency-verification strict");
assertNotContains(kotlinPreflightWorkflow, "--no-dependency-verification");
assertNotContains(kotlinPreflightWorkflow, "--dependency-verification off");

const kotlinReleaseWorkflow = ".github/workflows/kotlin-android-package-release.yml";
assertContains(kotlinReleaseWorkflow, "Sign and publish verified Maven packages");

const swiftPreflightWorkflow = ".github/workflows/swift-package-preflight.yml";
assertContains(swiftPreflightWorkflow, "REALLYME_CRYPTO_FFI_LIBRARY_PATH");
assertContains(swiftPreflightWorkflow, "REALLYME_CRYPTO_SWIFTPM_RUNTIME_FFI");
assertContains(swiftPreflightWorkflow, "Build SwiftPM binary artifact");
assertContains(swiftPreflightWorkflow, "Upload Swift release candidate");
assertContains(swiftPreflightWorkflow, "Bind manifest to Swift release candidate");
assertContains(swiftPreflightWorkflow, "Prepare local SwiftPM binary manifest");
assertContains(swiftPreflightWorkflow, "--local-artifact-path build/swift/ReallyMeCryptoFFI.xcframework");
assertContains(swiftPreflightWorkflow, "Test Swift package with linked binary target");
assertContains(swiftPreflightWorkflow, "node scripts/run_pinned_release_readiness.mjs --release-packages");
assertSubstringsInOrder(swiftPreflightWorkflow, [
  "Build SwiftPM binary artifact",
  "Bind manifest to Swift release candidate",
  "Verify generated SwiftPM manifest and release candidate",
  "Test Swift package with linked binary target",
  "Verify published dependency metadata",
  "Upload Swift release candidate",
]);

const swiftReleaseWorkflow = ".github/workflows/swift-package-release.yml";
assertContains(swiftReleaseWorkflow, "ReallyMeCryptoFFI.xcframework.zip");
assertContains(swiftReleaseWorkflow, "Download verified package");
assertContains(swiftReleaseWorkflow, "preflight_run_id");
assertContains(swiftReleaseWorkflow, "run-id: ${{ needs.verify-release-sha.outputs.preflight_run_id }}");
assertContains(swiftReleaseWorkflow, "Bind release manifest to verified Swift artifact");
assertContains(swiftReleaseWorkflow, "Verify SwiftPM manifest and downloaded artifact");
assertNotContains(swiftReleaseWorkflow, "run_pinned_release_readiness.mjs --release-packages");
assertContains(swiftReleaseWorkflow, "Create immutable GitHub release with Swift artifact");
assertContains(swiftReleaseWorkflow, "verify_swift_release_artifact.mjs");
assertContains(swiftReleaseWorkflow, 'git show "${tag_target}:Package.swift"');
assertContains(swiftReleaseWorkflow, '"${RUNNER_TEMP}/tagged-Package.swift"');
assertContains(swiftReleaseWorkflow, 'node scripts/extract_release_notes.mjs "${RELEASE_VERSION}"');
assertContains(swiftReleaseWorkflow, '--notes-file "${RUNNER_TEMP}/release-notes.md"');
assertContains(swiftReleaseWorkflow, "gh release create");
assertContains(swiftReleaseWorkflow, "--verify-tag");
assertNotContains(swiftReleaseWorkflow, "scripts/build_swift_xcframework.sh");
assertSubstringsInOrder(swiftReleaseWorkflow, [
  "Download verified package",
  "Bind manifest to attested Swift artifact",
  "Verify SwiftPM manifest and downloaded artifact",
  "Download verified Swift artifact",
  "Bind release manifest to verified Swift artifact",
  "Verify published Swift dependencies",
  "Create immutable GitHub release with Swift artifact",
]);
const swiftReleaseArtifactVerificationCount = readText(swiftReleaseWorkflow).match(
  /node scripts\/verify_swift_release_artifact[.]mjs/gu,
)?.length;
if (swiftReleaseArtifactVerificationCount !== 3) {
  fail("Swift release workflow must verify the downloaded archive and tagged manifest before publication");
}

assertContains(".github/workflows/npm-package-preflight.yml", "npm package preflight");
assertContains(".github/workflows/npm-package-preflight.yml", "npm run pack:check");
assertContains(".github/workflows/npm-package-release.yml", "npm Package Release");
for (const workflow of [
  "crates-package-preflight",
  "crates-release",
  "kotlin-android-package-preflight",
  "kotlin-android-package-release",
  "npm-package-preflight",
  "npm-package-release",
  "swift-package-preflight",
  "swift-package-release",
]) {
  assertContains(`.github/workflows/${workflow}.yml`, `default: ${rustRootVersion}`);
}
assertContains(".github/workflows/npm-package-preflight.yml", "node scripts/run_pinned_release_readiness.mjs --release-packages");
assertContains(".github/workflows/npm-package-preflight.yml", "wasm-pack@0.15.2");
assertContains(".github/workflows/npm-package-preflight.yml", "wasm-bindgen-cli@0.2.130");
assertContains(".github/workflows/npm-package-preflight.yml", "npm test");
assertContains(".github/workflows/npm-package-preflight.yml", "npm run pack:check");
assertContains(".github/workflows/npm-package-preflight.yml", 'node scripts/pack.mjs "$GITHUB_WORKSPACE/build/npm"');
assertContains("packages/ts/scripts/pack.mjs", '"pack", "--ignore-scripts"');
assertContains(".github/workflows/npm-package-release.yml", "reallyme-crypto-${RELEASE_VERSION}.tgz");

assertContains(".github/workflows/crates-package-preflight.yml", "node scripts/check_rust_semver.mjs");
assertContains(".github/workflows/crates-package-preflight.yml", "cargo publish --workspace --dry-run --locked");
assertNotContains(".github/workflows/crates-package-preflight.yml", "node scripts/publish_crates_in_order.mjs inspect");
assertContains("deny.toml", 'yanked = "deny"');
assertNotContains(".github/workflows/crates-release.yml", "node scripts/publish_crates_in_order.mjs inspect");
assertNotContains("scripts/publish_crates_in_order.mjs", "REALLYME_CRATES_ALLOW_ALREADY_PUBLISHED");
assertContains("scripts/publish_crates_in_order.mjs", "publishWithRetries");
assertContains(
  "scripts/publish_crates_in_order.mjs",
  "verify its packaged contents and dependency lock before any manual resume",
);
assertContains("scripts/publish_retry_policy.mjs", "RateLimitExhausted");
assertContains("scripts/publish_retry_policy.mjs", "IndexLagExhausted");
assertContains("scripts/publish_retry_policy.test.mjs", "permanent rate limiting fails terminally");
assertContains(
  "scripts/publish_retry_policy.test.mjs",
  "already-published output is never accepted without artifact identity proof",
);
if (releasePackagesMode) {
  const swiftPackage = readText("Package.swift");
  // Swift's workflows verify the checksum against the preflight archive.
  // npm and Maven preflight validate the source before that archive is bound.
  if (!swiftPackage.includes('let ffiArtifactLocalPathOverride = ""')) {
    fail("Package.swift must use the release URL artifact in release package mode");
  }
  assertContains("Package.swift", 'cryptoTargetDependencies.append("ReallyMeCryptoFFI")');
  assertContains("Package.swift", 'cryptoSwiftSettings.append(.define("REALLYME_CRYPTO_LINKED_FFI"))');
}
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "package reallyme.crypto.v1;");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", 'option swift_prefix = "ReallyMeProto";');
assertDocumented(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "Secret-bearing AEAD key",
);
assertDocumented(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "Secret-bearing derived key material",
);
assertDocumented(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "Secret-bearing KEM shared secret",
);
assertDocumented(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "Decrypted plaintext may contain secret",
);
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "message CryptoError");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "message CryptoPrimitiveError");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "message CryptoProviderError");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "message CryptoBackendError");
assertNotContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "message CryptoProtoResultEnvelope");
assertNotContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "enum CryptoProtoResultStatus");
assertNotContains("docs/proto-json.md", "CRYPTO_PROTO_RESULT_STATUS");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "enum CryptoErrorReason");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "enum HpkeKemId");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "enum HpkeKdfId");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "enum HpkeAeadId");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "message HpkeSuiteIdentifier");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", "reserved 4;");
assertContains("crates/proto/proto/reallyme/crypto/v1/crypto.proto", 'reserved "hpke";');
assertContains("gen/es/reallyme/crypto/v1/crypto_pb.ts", "export enum HpkeKemId");
assertContains("gen/swift/reallyme/crypto/v1/crypto.pb.swift", "enum ReallyMeProtoHpkeKemId");
assertContains("gen/java/me/really/crypto/v1/HpkeKemId.java", "public enum HpkeKemId");
assertContains("gen/kotlin/me/really/crypto/v1/HpkeSuiteIdentifierKt.kt", "HpkeSuiteIdentifierKt");
assertContains(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PARAMETER = 100;",
);
assertContains(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "CRYPTO_ERROR_REASON_PROVIDER_UNSUPPORTED_ALGORITHM = 200;",
);
assertContains(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "CRYPTO_ERROR_REASON_BACKEND_INVALID_STATE = 300;",
);
assertContains(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "CRYPTO_ERROR_REASON_PRIMITIVE_MALFORMED_PROTOBUF = 130;",
);
assertContains(
  "crates/proto/proto/reallyme/crypto/v1/crypto.proto",
  "CRYPTO_ERROR_REASON_PRIMITIVE_RESOURCE_LIMIT_EXCEEDED = 132;",
);

const orderedCounts = [...statusCounts.entries()].sort(([left], [right]) =>
  left.localeCompare(right),
);
for (const [key, count] of orderedCounts) {
  console.log(`${key} ${count}`);
}
