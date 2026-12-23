#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash, timingSafeEqual } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// The upstream core and this repository's policy checker are separate inputs.
// Pinning both makes an unreviewed policy edit fail before the checker runs.
const RELEASE_READINESS_COMMIT = "63277c04fdd26e291052ab21604d0adc7dec1160";
const RELEASE_READINESS_CORE_SHA256 =
  "74223345c31a1bb8018139b0e2626d2127900ec7fac20315142e551d86c08e6d";
const LOCAL_CHECKER_SHA256 =
  "7149f4dd0f960e7c5013326ba60c901d6223e258354291ad052dba8fc1e3c7a8";
// The checker imports local policy modules. Pinning only its entry file
// would let an unreviewed dependency change the release decision.
const LOCAL_CHECKER_DEPENDENCIES = [
  ["scripts/load_release_readiness_core.mjs", "ed03fb58241acde5cc565cb17e025e6c306de29098ee131acfe972ea8ea39712"],
  ["scripts/read_bounded_file.mjs", "4bc8516fd12972477ddf740bad58c155fd49f38962288bf1e3d71c077afde640"],
  ["scripts/publish_crates_in_order.mjs", "81b8fc59e98f72a4baaac7bc5d1fc72e9ed2c90b51dc35a20764f5a87d0e4002"],
  ["scripts/publish_retry_policy.mjs", "2a49eb365ccc0f1f4a1d40a02b7ed4287d3f7f6ca30fc06794e56d3e7e6dc7b3"],
  ["crates/proto/tests/fixtures/guarded/buf.gen.yaml", "e5e3d6f6616c4823f99aa07bbdb64f6b806455cf3f89d510e05c9889aa4683d6"],
  ["scripts/generate_descriptor_reader.mjs", "d11bd776b84325bea2bd05868365b51765a2a76652e3f9a2e9f31dae75b2a3e2"],
  ["scripts/gen/file_descriptor_set.mjs", "802f9aac58be9ff0c733fc836a173aa9e79283d07d1594542536b8643655aee1"],
  ["scripts/generate_publication.mjs", "8ba3fb0daa2cad185828c560dfb8f40a6265b35698d11bf4efdc09df75ad147b"],
  ["scripts/gen/publication.mjs", "70a8417d8253f0665d85eeb7d3e08efef84e673314cf6d974356b0c2b71fae42"],
  ["contracts/tooling/reallyme/crypto/tooling/v1/publication.proto", "0faff0b53a6f8470646407b4aa3afaa36ca574b2aefefd764579c856b9531cd5"],
  ["contracts/tooling/buf.yaml", "ea5e48d0c6a5933e7fd5af913365301ed08a1fea2f3491f3a93d2e9e0221bd98"],
  ["scripts/gen/cargo_metadata.py", "634a8576d3aa3da04e024b05857d61d15582e637f571bdfd398eb2e976fd3ab2"],
  ["scripts/generate_python_readers.mjs", "81d0c95ad6a8c4febea87f4b36468d93f59df93d4ba4616a0a4f7af543f38458"],
  ["scripts/gen/vector_metadata.py", "51f0140725f81ef56686bffbf67eb859259383545b441f424871def2ce1cc1f9"],
  ["scripts/gen/external_provenance.py", "667df7f70ce8e0ab53a92f6ff40b9da3cdcefa627421e3dc01e295fe41ac34ef"],
  ["scripts/gen/fixture_records.py", "adb8544024f33aa1b8b6b35c9da6de4ab0902aa9cd8bf64f27fb6d6128a81c58"],
  ["scripts/gen/reference_vectors.rs", "51ab1ec9fb41f3e7e24a5f43e30f2845dade87322300e4afd9952b27d97866d3"],
  ["scripts/generate_protobuf.mjs", "4b5f270c7c0b9dcb2f5edce8e5e7f556b75ba09d7fff0775d5a04b1b6d1bd68d"],
  ["scripts/generate_facade_views.mjs", "a9d4bd7d523aaa5657938d17ca900edbe456608fc914c60b48fd729a6e9ef134"],
  ["scripts/generate_jwk_views.mjs", "93dec7e28453c100e9e9bc2ca413399eb645ceff80661911099c1a4c4bbe7781"],
  ["scripts/generate_request_views.mjs", "0d253e59d5ff01e66ab6b262c9633111b1c1434069c9f3d884e9eca61f3e81ba"],
  ["scripts/generate_key_wrap_views.mjs", "e7e74be97f6bcb60362e16d9a1de94c7994246c1b94cde46582d1cc59e159abd"],
  ["packages/ts/scripts/protoc-gen-crypto-views.mjs", "644b218223204be17f22e7aab9e8152471b2ba08010b670a43bf9d32da77a472"],
  ["scripts/generate_aead_views.mjs", "c8e177df43029da8c77a2c8d81c733f04621efff496f0b097feade02264a4592"],
  ["scripts/generate_rust_views.mjs", "352db934ddebbf0784faed168f003a49087f9fcf79bc12a7a15a808be515e54a"],
  ["scripts/generate_error_contract.mjs", "bd3509d66d3f45cfeb7fe8a37f04e5ce4e91cacae8c0ca6a94ca1fe6024c7024"],
  ["scripts/generate_contract_constants.mjs", "78aa1a26c3f47dd099c8f23b5850280f9a42c16fc7ab1e7c9ac828c1921775ed"],
  ["scripts/generate_hpke_constants.mjs", "a60ec510575c25262f18bfa4d5d2c7cb9188fe550aeb02e3f3030eade6b721d1"],
  ["scripts/generate_argon_views.mjs", "91a66ddc0bd51ef363b497d89fa9e10f0b94f77542004ef19280280c877f40ce"],
  ["scripts/generate_concat_views.mjs", "cec8779659feec5d3b8517ef0896461d835fcc8694d80b5534ed55bbbbb3b01e"],
  ["scripts/generate_sdk_views.mjs", "ad72f7ad42b1ad997d603fa5aa6c27559669d7c6073c141d063a43752a5fcafa"],
  ["scripts/generate_vector_views.mjs", "e3d215e5ca929101143d0dc06497433d5fc87b6eaa7285dd55c04a3da870574f"],
  ["scripts/redact_sdk_proto_debug.mjs", "f94f96df2d58f333d9a0a52808d2a8fd25d154c161fc20b7ae1ff9f843a60691"],
  ["scripts/generate_compare_views.mjs", "756488aa9a993ddd96b255f093903526efec0a952661bcb51258198dccb89a26"],
  ["scripts/generate_algorithm_views.mjs", "1f8d96b60244b4405550001389584270bd1d0e6ea32f9796c0c217f5c5e970ae"],
  ["scripts/generate_dispatch_views.mjs", "fd3ae9cd39758d3f937c989a40e111f394a2d853298c75ff91b35f2aaaa5fea3"],
  ["scripts/generate_kotlin_jwk.mjs", "5d1a5d5a7c85769c6ee2ae3f40cb97a074bdddb2e5d2612d2409e8ff7f4a94e6"],
  ["scripts/generate_dispatch_proofs.mjs", "aba79cd82cc5c172859eebfe23cb464dc25331ee401353a3547c3122c5552737"],
  ["scripts/generate_jwk_profiles.mjs", "65549a124df205e3a94ec7ba5376c8c12c17659427bceed91e5dc722235e7172"],
  ["scripts/generate_sdk_algorithms.mjs", "795646c17db823c85474b176b0e4f861a3648fdf3eef5f53677778cc45c2c532"],
  ["scripts/generate_wasm_declarations.mjs", "bc52dd5ee858874eecdbf8188fb649caf2854b13dcafc69673e66e19a7b8e83b"],
  ["scripts/generate_value_adapters.mjs", "effd7986b0482c76e6e8318f0350b1acb5daa3e899e417a6f2c7e83140e30992"],
  ["scripts/generate_native_adapters.mjs", "f695e8dc2145497ce4b871e83c07e834096ce83eef6b439768a75d9fb1597bb8"],
  ["scripts/generate_policy_enums.mjs", "7d6d82a4029b3fbdcf167d938b4656e737f5decd15de371ca977c47a1b476955"],
  ["scripts/generate_jni_bindings.mjs", "7d468ac0fdcad1e837c43b94df8c80b6323d8f078c2378452034cef7b9858f6b"],
  ["scripts/generate_kotlin_facade.mjs", "dafffc9e183d8f2c6b03202d39170b809f52add633e5ec0e2f304358a8cbbbf6"],
  ["scripts/generate_random_views.mjs", "146039d0bb8e5b95e3b00a1624379fb6887b4bb86743dbd5be500571f5543769"],
  ["scripts/generate_sdk_operations.mjs", "7e363e65c8bae8d0d2ea90afc6cede75cd44bc494e74dfd9f9b57dd7aa6be0c7"],
  ["scripts/generate_swift_facade.mjs", "1d0c345297f49e8017360d62c5cc7aa0364aaa90a1afccfa835bda2d190cbcb7"],
  ["scripts/generate_typescript_facade.mjs", "7a622c043534c8af5b8879d629506a9a486a904aee658ab5b069e9b9f34dfc43"],
  ["scripts/generate_transport_bindings.mjs", "9abbf8b1959bcff631bf3a744b560db0f58a1828627c82893eee324801f89fdb"],
  ["scripts/generate_sdk_errors.mjs", "c441be82726a142d3bedd27400e6ad241fd889013b879f154ad4da6f07fb4eff"],
  ["scripts/generate_hpke_proofs.mjs", "bad631f334d58eccfca45e65d859ace306e5137b4d2f7400f0c16a1f9cd4d3b2"],
  ["scripts/generate_prime_agreement.mjs", "0ebb310c138b581069aeb38b8f0fc35e6508ba39259b9393da8eba56bb20a2c6"],
  ["scripts/generate_hkdf_views.mjs", "9e93f0b39c331b815a264570dcd77893567beff8ea63c4ffc86c03a0f28c9338"],
  ["scripts/generate_kdf_operations.mjs", "ae2be42c48c947b61f3fc06a8bc7b4d56de1d2a35d2a6f2802bde6b6e63b0407"],
  ["scripts/generate_hash_operations.mjs", "dd4756145eabd1eb149ccfc3ba197086e924777a7d4332f2fb1f831c73f6a559"],
  ["scripts/generate_identity_encodings.mjs", "93dbbb9b9ca6bf1a38bd066d02571c853e27e9f9d1eec2015b7b846f83a789bb"],
  ["scripts/generate_bip340_bindings.mjs", "69782f6cfe4708fc2d52dd8c5bacf671344db61aded5ccb3ff5dd296f7a39b67"],
  ["scripts/generate_curve_keypairs.mjs", "ac5d45663ed6739ecdb7ce211409d8131e0b2b18e658ddc4ce2282719df8bac4"],
  ["scripts/generate_swift_seed_providers.mjs", "49d84dd0454039a76107ce9625bcd63d15dde2fd8e20d7cca804acc237fdfa57"],
  ["scripts/generate_domain_views.mjs", "8557e7ce5d9ebb045ebb02c841319a9b8fd69818a6e14b462baa5a2b8beb64ac"],
  ["scripts/generate_jwk_admission.mjs", "0e55f42691f9e36a45cf5eb6e80dab91ab34c3554a9830e02e9fc53b66595fae"],
  ["scripts/generate_hpke_backends.mjs", "b99f128ab49d414d80794134e7494c4459a29a20f2bdc16c5e4f195d1d424f6e"],
  ["scripts/generate_x448_bindings.mjs", "c71f281111c76cd377cc05addc7e703830be05826cec250519e834570a84bb35"],
  ["scripts/generate_signing_owners.mjs", "5d6787d2d7bb5e378b09386b67b626636aee2a0083a8fa56c6ae767fc4db1c87"],
  ["scripts/generate_platform_handles.mjs", "6d97a4d5d7cee2bb82d00ce3b4ed1b57616f9c8e1152ac73f5be7114a3f9d04d"],
  ["scripts/generate_wire_error_owners.mjs", "c8bde82e04567e95f8625c623679cd5d0d742c3503514ee138d6d08e47e9ac85"],
  ["scripts/generate_native_jwk.mjs", "68b9072987f982fd0196e5fd4e823bbadc55011a0b8f1578c84442f4f10adb4f"],
  ["scripts/generate_lattice_widths.mjs", "61fc4775e80340f40fe6f19d8522a5676ff4b4fde91663cadeb146a4f04c0d71"],
  ["scripts/generate_json_admission.mjs", "d6a000fef055e0748a62f6d54a0cf8e416077b6a93dd440b3dfbd058d6a22305"],
  ["scripts/generate_curve_widths.mjs", "392aef32fcb804b792145fac707520b803eea4ef476578bbb5f876b2e66ecd56"],
  ["scripts/generate_sdk_widths.mjs", "7991c9ab98e48d7d74e4d68859615b711c5cf81be1f730a8c9da03cb1ee0a98b"],
  ["scripts/generate_wire_limits.mjs", "43a7c548f5418c53d76d5ba424b7f74d487bd2ca6ab4cd8e39d4e70a0e88c856"],
  ["scripts/generate_jwk_identifiers.mjs", "7f066b996ca9655d6938b9882c2e91a134f1efaecaf2190c4f611d7316e77e28"],
  ["scripts/generate_aead_bindings.mjs", "4e9e21ec8b4cc14d9c9cfadd9c9cd6b5aa36f365aa41615209c48699ad4ff6d1"],
  ["scripts/generate_buffer_bindings.mjs", "5aa25ad89c089de2860eb53ef39299eafa6900b991df589282b0d534ead57fb5"],
  ["scripts/check_local_proto_tools.mjs", "3f1dc5ec8bead4194323253597ce00aea41a4dd206f81b36c65ea7151e2e3c8c"],
  ["scripts/install_local_proto_tools.sh", "acf16acbddf58d75efabe661057ec86fc92e34ee57c7a6aadf3381e12cb3bc70"],
  ["scripts/native_buffa_readiness.mjs", "bd0d1d53ed9c8a6e2683e9f71640f83624da98f5524c6d7c234ba5554ac8b363"],
  ["scripts/proto_scalar_policy.mjs", "f7b071722aa93a0f75a7fe57f994ae7a12e030ee0bedb1be7058e48543cac377"],
  ["scripts/crypto_operation_route_readiness.mjs", "3e3521d7c046cca2318ef4a63f2b5dd456ed347ccd4d0c2c6e16f253e1f3de7e"],
  ["scripts/workflow_gate_policy.mjs", "f268eedc7ff95c566c4a54ebe4bb7462e5a85c38772570c3791442ea32cb6ccf"],
  ["scripts/release-readiness/tooling-compatibility.mjs", "ff77be5f6a388ab72646451e7e64fc8ba67062eb205d2826da7baafce4678bdd"],
  ["scripts/verify_release_attestation.mjs", "b76df8a9c15626d20cca480fe1c28a58511c931d39f1cf2899d09b22cbc653c7"],
];
const RELEASE_READINESS_CORE_URL =
  `https://raw.githubusercontent.com/reallyme/release-readiness/${RELEASE_READINESS_COMMIT}/core.mjs`;
const PACKAGE_CORE_PATH = ".release-readiness/core.mjs";
const LOCAL_CHECKER_PATH = "scripts/check_release_readiness.mjs";
const MAX_CORE_BYTES = 262_144;
const MAX_CHECKER_BYTES = 524_288;
const FETCH_TIMEOUT_MILLISECONDS = 30_000;
const repositoryUrl = new URL("../", import.meta.url);
const repositoryRoot = fileURLToPath(repositoryUrl);

const fail = (message) => {
  console.error(`pinned release readiness failed: ${message}`);
  process.exit(1);
};

const supportedArguments = new Set([
  "--check-pins", "--refresh-checker-pin", "--verify-upstream", "--print-commit",
  "--generated-freshness", "--release-packages", "--ci-policy",
  "--typescript-source", "--swift-source", "--kotlin-source",
]);
const suppliedArguments = new Set();
for (const argument of process.argv.slice(2)) {
  if (!supportedArguments.has(argument) || suppliedArguments.has(argument)) {
    fail("unsupported or duplicate argument");
  }
  suppliedArguments.add(argument);
}
const refreshCheckerPin = suppliedArguments.has("--refresh-checker-pin");
if (suppliedArguments.has("--print-commit")) {
  if (suppliedArguments.size !== 1) fail("commit lookup must be used on its own");
  console.log(RELEASE_READINESS_COMMIT);
  process.exit(0);
}
if (refreshCheckerPin && suppliedArguments.size !== 1) {
  fail("checker pin refresh cannot be combined with checks");
}
// A checksum refresh records reviewed policy; CI must never approve its own
// changed inputs simply to make an integrity check pass.
if (refreshCheckerPin && process.env.CI !== undefined) {
  fail("checker pin refresh is a local review operation and is forbidden in CI");
}
const checkerModes = new Set([
  "--generated-freshness", "--release-packages", "--ci-policy",
  "--typescript-source", "--swift-source", "--kotlin-source",
]);
const checkerArguments = [...suppliedArguments].filter((argument) => checkerModes.has(argument));
if (checkerArguments.length > 1) {
  fail("checker modes are mutually exclusive");
}
if (suppliedArguments.has("--check-pins") && checkerArguments.length !== 0) {
  fail("--check-pins cannot be combined with a full checker mode");
}

const sha256 = (value) => createHash("sha256").update(value).digest();

const readBoundedRegularFile = (path, maximumBytes, label) => {
  if (!Number.isInteger(constants.O_NOFOLLOW)) {
    fail("this platform cannot enforce no-follow file reads");
  }
  let descriptor;
  try {
    descriptor = openSync(
      new URL(path, repositoryUrl),
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    const status = fstatSync(descriptor);
    if (!status.isFile()) {
      fail(`${label} must be a regular file`);
    }
    if (status.size === 0 || status.size > maximumBytes) {
      fail(`${label} size is outside the accepted boundary`);
    }

    // Read through the already-validated descriptor. Besides closing the
    // check/use race, the extra byte keeps a concurrent growth attempt inside
    // the same fail-closed size boundary.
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
        fail(`${label} size is outside the accepted boundary`);
      }
    }
    if (totalLength === 0 || totalLength !== status.size) {
      fail(`${label} size is outside the accepted boundary`);
    }
    return buffer.subarray(0, totalLength);
  } finally {
    if (descriptor !== undefined) {
      closeSync(descriptor);
    }
  }
};

const expectedDigest = Buffer.from(RELEASE_READINESS_CORE_SHA256, "hex");
if (expectedDigest.length !== 32) {
  fail("configured core digest is invalid");
}
const expectedCheckerDigest = Buffer.from(LOCAL_CHECKER_SHA256, "hex");
if (expectedCheckerDigest.length !== 32) {
  fail("configured local checker digest is invalid");
}

let localCore;
let localChecker;
try {
  localChecker = readBoundedRegularFile(LOCAL_CHECKER_PATH, MAX_CHECKER_BYTES, "local checker");
  localCore = readBoundedRegularFile(PACKAGE_CORE_PATH, MAX_CORE_BYTES, "package core");
} catch {
  fail("release readiness inputs are missing or inaccessible");
}
if (!timingSafeEqual(sha256(localCore), expectedDigest)) {
  fail(`package core does not match the reviewed upstream pin at ${RELEASE_READINESS_COMMIT}`);
}
for (const [path, digestHex] of LOCAL_CHECKER_DEPENDENCIES) {
  const expected = Buffer.from(digestHex, "hex");
  if (expected.length !== 32) {
    fail(`configured local dependency digest is invalid: ${path}`);
  }
  let source;
  try {
    source = readBoundedRegularFile(path, MAX_CHECKER_BYTES, `local checker dependency ${path}`);
  } catch {
    fail(`local checker dependency is missing or inaccessible: ${path}`);
  }
  if (!timingSafeEqual(sha256(source), expected)) {
    fail(`local checker dependency does not match the reviewed pin: ${path}`);
  }
}

try {
  const { captureReleasePackage } = await import("./load_release_readiness_core.mjs");
  captureReleasePackage(process.env.RELEASE_READINESS_CORE_URL);
} catch {
  fail("release readiness package does not match the reviewed pin");
}

if (refreshCheckerPin) {
  try {
    const source = readBoundedRegularFile(import.meta.url, MAX_CHECKER_BYTES, "runner").toString("utf8");
    const declaration = /const LOCAL_CHECKER_SHA256 =\n  "[0-9a-f]{64}";/gu;
    if ([...source.matchAll(declaration)].length !== 1) {
      fail("local checker pin declaration is missing or ambiguous");
    }
    const updated = source.replace(
      declaration,
      `const LOCAL_CHECKER_SHA256 =\n  "${sha256(localChecker).toString("hex")}";`,
    );
    if (updated !== source) {
      // Only the fixed-width digest changes. Avoid following a substituted
      // symlink or truncating the runner before its content is validated.
      writeFileSync(new URL(import.meta.url), updated, {
        flag: constants.O_WRONLY | constants.O_NOFOLLOW,
      });
    }
  } catch {
    fail("local checker pin could not be refreshed");
  }
  console.log("local checker pin refreshed; review the checker and pin diff together");
  process.exit(0);
}

if (!timingSafeEqual(sha256(localChecker), expectedCheckerDigest)) {
  fail("local checker does not match the reviewed repository policy pin; after reviewing the policy change, run node scripts/run_pinned_release_readiness.mjs --refresh-checker-pin");
}

// Upstream provenance verification is explicit maintenance. Routine CI
// authenticates the identical committed bytes without requiring this service.
if (suppliedArguments.has("--verify-upstream")) {
  let response;
  try {
    response = await fetch(RELEASE_READINESS_CORE_URL, {
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MILLISECONDS),
    });
  } catch {
    fail("pinned upstream core could not be fetched");
  }
  if (!response.ok || response.body === null) {
    fail("pinned upstream core returned an invalid response");
  }

  const contentLength = response.headers.get("content-length");
  if (contentLength !== null) {
    if (!/^[1-9][0-9]*$/u.test(contentLength)) {
      fail("pinned upstream core returned an invalid content length");
    }
    const parsedLength = Number.parseInt(contentLength, 10);
    if (!Number.isSafeInteger(parsedLength) || parsedLength <= 0 || parsedLength > MAX_CORE_BYTES) {
      fail("pinned upstream core length is outside the accepted boundary");
    }
  }

  const reader = response.body.getReader();
  const chunks = [];
  let totalLength = 0;
  while (true) {
    let result;
    try {
      result = await reader.read();
    } catch {
      fail("pinned upstream core response could not be read");
    }
    if (result.done) {
      break;
    }
    const chunk = result.value;
    if (!(chunk instanceof Uint8Array) || chunk.length > MAX_CORE_BYTES - totalLength) {
      fail("pinned upstream core exceeds the accepted boundary");
    }
    chunks.push(chunk);
    totalLength += chunk.length;
  }
  if (totalLength === 0) {
    fail("pinned upstream core is empty");
  }
  const upstreamCore = Buffer.concat(chunks, totalLength);
  if (!timingSafeEqual(sha256(upstreamCore), expectedDigest)) {
    fail("pinned upstream core digest does not match the reviewed commit");
  }
}

// Local development and the first CI steps need to detect stale policy pins
// without the cost of running the full release gate.
if (suppliedArguments.has("--check-pins")) {
  process.exit(0);
}

// The reviewed digest authenticates the committed upstream bytes. Downloading
// the identical file again adds an availability dependency without adding an
// integrity guarantee; policy upgrades must update the package core and pin.
const officialRunner = ".release-readiness/scripts/run-consumer-check.mjs";
// Artifact jobs validate a specific output independently of the full CI
// source-policy receipts. Always authenticate the same package and workflow
// configuration first. Only the official full run can attest all SDKs.
const scoped = ["--generated-freshness", "--release-packages", "--swift-source",
  "--typescript-source", "--kotlin-source"].includes(checkerArguments[0]);
const runnerEnvironment = { ...process.env, RELEASE_READINESS_PUBLIC_REPO: "true" };
if (scoped) {
  const workflows = spawnSync(process.execPath, [officialRunner, "--check-workflows"], {
    cwd: repositoryRoot, env: runnerEnvironment, stdio: "inherit",
  });
  if (workflows.error || workflows.status !== 0) fail("shared workflow verification failed");
  const { loadReleaseReadinessCore } = await import("./load_release_readiness_core.mjs");
  const core = await loadReleaseReadinessCore();
  runnerEnvironment.RELEASE_READINESS_CORE_URL = new URL("../.release-readiness/core.mjs", import.meta.url).href;
  runnerEnvironment.RELEASE_READINESS_ENFORCED_VERSION = core.RELEASE_READINESS_VERSION;
  delete runnerEnvironment.RELEASE_READINESS_SOURCE_POLICY_FD;
}
const checker = spawnSync(process.execPath, [scoped ? LOCAL_CHECKER_PATH : officialRunner, ...checkerArguments], {
  cwd: repositoryRoot,
  // Local runs need the verified caller's path coverage for workflow_call
  // jobs. On Actions the runner derives visibility from the event payload.
  env: runnerEnvironment,
  stdio: "inherit",
});
if (checker.error !== undefined) {
  fail("official release readiness runner could not be started");
}
if (!Number.isInteger(checker.status)) {
  fail("local release readiness checker ended without a deterministic status");
}
process.exit(checker.status);
