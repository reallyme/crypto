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
const RELEASE_READINESS_COMMIT = "4221096d62e0a92cfb517045be9f2d0b31949a18";
const RELEASE_READINESS_CORE_SHA256 =
  "2e200704940b08f5a2167cccf5763ade4b177cb707c85f552a5b82c6f232c6dc";
const LOCAL_CHECKER_SHA256 =
  "ce3a04ba30039a18050b9056b7cfa152aedb3e85266c11c14c2f09b96bad3673";
// The checker imports local policy modules. Pinning only its entry file
// would let an unreviewed dependency change the release decision.
const LOCAL_CHECKER_DEPENDENCIES = [
  ["scripts/load_release_readiness_core.mjs", "f010639263303996d178319492543befcd718adf9788246a7323d2302e8dba68"],
  ["scripts/read_bounded_file.mjs", "4bc8516fd12972477ddf740bad58c155fd49f38962288bf1e3d71c077afde640"],
  ["scripts/generate_protobuf.mjs", "804df42fbd8c2898b4cc282bcfef188606faf6560f84c40e962b76029d744062"],
  ["scripts/generate_facade_views.mjs", "93dbe0e5d37e0148d1a35b453bc699f28022469fcbae0e2e2a5ca186df13e52f"],
  ["scripts/generate_jwk_views.mjs", "5456acfc5c04a0a881d2f3adf8454327e7df6958832ccd7e9ab2348e4544245a"],
  ["scripts/generate_request_views.mjs", "08e648f085a88110681b517d92ca5193b0649273eb7b4d5c35cb07931c406af1"],
  ["scripts/generate_key_wrap_views.mjs", "e7e74be97f6bcb60362e16d9a1de94c7994246c1b94cde46582d1cc59e159abd"],
  ["packages/ts/scripts/protoc-gen-crypto-views.mjs", "c3bd235ad492e5e4c6e2f92b6599686bc8816f3c04025436bb5b0b5f55dac4da"],
  ["scripts/generate_aead_views.mjs", "c8e177df43029da8c77a2c8d81c733f04621efff496f0b097feade02264a4592"],
  ["scripts/generate_rust_views.mjs", "352db934ddebbf0784faed168f003a49087f9fcf79bc12a7a15a808be515e54a"],
  ["scripts/generate_error_contract.mjs", "d50df9d76d1fada2c8b552709e874fc9c90aa0532b1162d54449bf327169c02b"],
  ["scripts/generate_contract_constants.mjs", "78aa1a26c3f47dd099c8f23b5850280f9a42c16fc7ab1e7c9ac828c1921775ed"],
  ["scripts/generate_hpke_constants.mjs", "4f49b5d7a4f3009a9a66f7c6c796b43636383b5f1e45aaa9f711bc3a54232aee"],
  ["scripts/generate_argon_views.mjs", "073a36a6d5535afbe318e3ba66b82128d8b9df29f72d1911f3186367f960df3a"],
  ["scripts/generate_concat_views.mjs", "3a8f925d0fe77e3a0cc5964a29f555488587f93eac5d01e5ad794d88d5a7cd3c"],
  ["scripts/generate_sdk_views.mjs", "38af94ce8163d235c4132d613574db0e59199df08de298509248053fb77f623b"],
  ["scripts/generate_vector_views.mjs", "d4a0fbdeb14d2d8b9e2a14556adc0463056cb0c2bd5fec0eeabd9b8f79e10376"],
  ["scripts/redact_sdk_proto_debug.mjs", "f94f96df2d58f333d9a0a52808d2a8fd25d154c161fc20b7ae1ff9f843a60691"],
  ["scripts/generate_compare_views.mjs", "6bd922152f670865dc5b5bef1f0a5bc7c1764b134134f40acd97b4cdc43d2ec5"],
  ["scripts/generate_algorithm_views.mjs", "1a875195a8598d4ac0beb8aa805f6b8b159117d424bfbd141a761a0d79365d89"],
  ["scripts/generate_dispatch_views.mjs", "fd3ae9cd39758d3f937c989a40e111f394a2d853298c75ff91b35f2aaaa5fea3"],
  ["scripts/generate_kotlin_jwk.mjs", "f41e94e8608b1933cd1d4617cdc5f4615ca72a11a44c47d10d37acf355e76be9"],
  ["scripts/generate_dispatch_proofs.mjs", "d216ba73920d1e62ca10e909619f3011bd667200c9ca88330ecf9bc97116e621"],
  ["scripts/generate_jwk_profiles.mjs", "d5b0ff964973fed7c678d84d2160538ed2475fa34a75807c1a285426cf09588b"],
  ["scripts/generate_sdk_algorithms.mjs", "e2c55f6b6a45235a5d083c764ada237bc3a76464b400325769be468860d477eb"],
  ["scripts/generate_wasm_declarations.mjs", "11d8495069c98ecc97ae4f66d9f1b3857db92aeddb4fc03b6ec1132f51b6210c"],
  ["scripts/generate_value_adapters.mjs", "f078c31c6737915f23274273dc5b945ea836b5dec44ffdaaf352e1d8a275cab5"],
  ["scripts/generate_native_adapters.mjs", "0f67bfe77fda4a2ac30b570b7021112d7cd6762835edd4cc31a791b2ad87ad6f"],
  ["scripts/generate_policy_enums.mjs", "292f00a48f58676a05343eaf678eb036683e4066abba7f74dcdfbf65f9f1fe7a"],
  ["scripts/generate_jni_bindings.mjs", "df6c0636e4eb585a3d481ba798c6fba9b0610fad1cc99ede1bff192b7123fd9a"],
  ["scripts/generate_kotlin_facade.mjs", "dafffc9e183d8f2c6b03202d39170b809f52add633e5ec0e2f304358a8cbbbf6"],
  ["scripts/generate_random_views.mjs", "32b3a6453e65ceca608d3cf3132dc6a69a7fb02da6faf855c7a9d5e620c37df1"],
  ["scripts/generate_sdk_operations.mjs", "7e363e65c8bae8d0d2ea90afc6cede75cd44bc494e74dfd9f9b57dd7aa6be0c7"],
  ["scripts/generate_swift_facade.mjs", "03c23bda4e9c6f3b8cecce7c9d709e9c283880dfa6306c03c8f4000765e952dc"],
  ["scripts/generate_typescript_facade.mjs", "2deb0b396057dbcd114461b4fdfd22d9ff7850237c992a826e051e737d4ae336"],
  ["scripts/generate_transport_bindings.mjs", "2ce15b4a40c31774c51af5a1da6cb1813ef336b7da756a2cf45dafead1b518ad"],
  ["scripts/generate_sdk_errors.mjs", "c441be82726a142d3bedd27400e6ad241fd889013b879f154ad4da6f07fb4eff"],
  ["scripts/generate_hpke_proofs.mjs", "cd9b42c09f7a60a56de645ee6b87f158c8d1602f09b5e825901e52ef48fb8512"],
  ["scripts/generate_prime_agreement.mjs", "758177d4a77320c64dc53c91784055d6eb155795d719c57ac34c7519c547f001"],
  ["scripts/generate_hkdf_views.mjs", "3462bf221785d4676aae8d98ae483e711e66c5ec0ffbe9fda63f75400d31db9c"],
  ["scripts/generate_kdf_operations.mjs", "1e816044abafcad087f1e2e82e45511beb7a2c4d410525f75e3c5b186dba1364"],
  ["scripts/generate_hash_operations.mjs", "51b3294c674f892ba9004bbf19d5e3f2bab72529d9f3ed29942a39eae26c5941"],
  ["scripts/generate_identity_encodings.mjs", "4c6585533ad2cd8aff6d70471cf34a6903110d7db18667ab23cc465b374fb0ba"],
  ["scripts/generate_bip340_bindings.mjs", "406c8aa2aacdcbfccae40aa44ec02c104e80bc671b7d09cddb7ddf09c5c3fee1"],
  ["scripts/generate_curve_keypairs.mjs", "02d2c6a9011503ecdd1f26c74b0ef913e5eaf90ceb6e6c9354304f2a1c838784"],
  ["scripts/generate_swift_seed_providers.mjs", "59d3d4be7209ae39f2cee4dc1d0a797f1b19c55ab04665c44881df0edc948101"],
  ["scripts/generate_domain_views.mjs", "8557e7ce5d9ebb045ebb02c841319a9b8fd69818a6e14b462baa5a2b8beb64ac"],
  ["scripts/generate_jwk_admission.mjs", "88678f9c8551d386eaf5b7fbe99bdead7303738fbc2d355cd2e5609ef3385ec9"],
  ["scripts/generate_hpke_backends.mjs", "afc87f49bad81d619c40ea7dbbac39c9bc725553a13586586c07caa05fea88b9"],
  ["scripts/generate_x448_bindings.mjs", "00cdab1e23a8226b072aaa4c7843b9b068c48f011d305c36b2f73675e21fb581"],
  ["scripts/generate_signing_owners.mjs", "5d6787d2d7bb5e378b09386b67b626636aee2a0083a8fa56c6ae767fc4db1c87"],
  ["scripts/generate_platform_handles.mjs", "c072927facc7257998efab6b98d5b101281946ba03848fa788d0ba3d0774df8b"],
  ["scripts/generate_wire_error_owners.mjs", "14deca2b1ec22f8ae92628365648a94045c52ca82743c652c2a97840e33d086d"],
  ["scripts/generate_native_jwk.mjs", "e176fcb72a1fe36989e45010e6e65ad6ef3cbc640638474188b4e16e181c3679"],
  ["scripts/generate_lattice_widths.mjs", "a45fc26801109254328e10cd50a3693fbbc0267347b4217021a9370a358fffb7"],
  ["scripts/generate_json_admission.mjs", "d6a000fef055e0748a62f6d54a0cf8e416077b6a93dd440b3dfbd058d6a22305"],
  ["scripts/generate_curve_widths.mjs", "483ee165c0223e25ddb308aea7a29f6ba963dd20af3e9e837a1a86ae79fdc674"],
  ["scripts/generate_sdk_widths.mjs", "b6744b36a27e3fc06d7c3ade1b1f5663a8ba455dbf1770d94993c8d7d6dd3072"],
  ["scripts/generate_wire_limits.mjs", "0489a3a4c41545453e1890aac89170bf967560cb11fab45cf1d9d7d5576d6e90"],
  ["scripts/generate_jwk_identifiers.mjs", "f4dd0a58777035b7cb68980db92fbed0499086de2462ff43e4caf9593b1e7acb"],
  ["scripts/generate_aead_bindings.mjs", "c7b00892890089fca0449b262fc83efdb5de4773486687a1b1b533e4bd9a5a0f"],
  ["scripts/generate_buffer_bindings.mjs", "fbb911836aeb34dd21e2ef5d62342a64f0615dc81f1c1fa5312ba66af4eb291c"],
  ["scripts/check_local_proto_tools.mjs", "3f1dc5ec8bead4194323253597ce00aea41a4dd206f81b36c65ea7151e2e3c8c"],
  ["scripts/install_local_proto_tools.sh", "acf16acbddf58d75efabe661057ec86fc92e34ee57c7a6aadf3381e12cb3bc70"],
  ["scripts/native_buffa_readiness.mjs", "e658cd0418bd8400ea8ebdc23a0c97ee4f28f3cb2e4406fdc7ada84201e3f164"],
  ["scripts/proto_scalar_policy.mjs", "f7b071722aa93a0f75a7fe57f994ae7a12e030ee0bedb1be7058e48543cac377"],
  ["scripts/crypto_operation_route_readiness.mjs", "bdf17385307501ad925432da79f8ec574f7426191411e21fbbcc65ec1f5f5fbe"],
  ["scripts/workflow_gate_policy.mjs", "5c65867869928bcff46245f4800826134a03c39b7d422ca2c76ca5bcc56d7b09"],
  ["scripts/release-readiness/tooling-compatibility.mjs", "d85475e125c45bdf95dd048f87c6695172a59a4045f4df07e3dd3e1d35394a51"],
  ["scripts/verify_release_attestation.mjs", "a1b6977f3ebe60c96680b6de5c3ad52a7ea3f946a5d779bb1256ca661649797e"],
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
const checker = spawnSync(process.execPath, [officialRunner, ...checkerArguments], {
  cwd: repositoryRoot,
  env: process.env,
  stdio: "inherit",
});
if (checker.error !== undefined) {
  fail("official release readiness runner could not be started");
}
if (!Number.isInteger(checker.status)) {
  fail("local release readiness checker ended without a deterministic status");
}
process.exit(checker.status);
