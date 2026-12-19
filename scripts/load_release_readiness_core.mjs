// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash, timingSafeEqual } from "node:crypto";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { registerHooks } from "node:module";
import { readBoundedFile } from "./read_bounded_file.mjs";

const MAX_CORE_BYTES = 262_144;
const packageRoot = new URL("../.release-readiness/", import.meta.url);
const packageFiles = [
  ["templates/cla.yaml", "7330ffa42b9a514642b4c59755164fe8d612661d4c216590fc24d991f80c045b"],
  ["core.mjs", "67f6aa98c1bf85c5defcf2fe41d076e4f50f3ab46a1fad9577fa0a168e029f7f"],
  ["package.json", "f2af0795df496d592bb194b3cfadadf04b1947780c8bc8ad404e4c90cb55f402"],
  ["scripts/android-publication.mjs", "539660a91b7b9150a9d85cafff35c5bbefd97a57541d2343f55f1d1243e3be7b"],
  ["scripts/android-runtime.mjs", "5e80d5dee4a1ac225dfe155dd6d5477e1c52bc18be103f7b6fef181a0d4cb3c9"],
  ["scripts/cargo-dependencies.mjs", "cfb17590efff98e5ae79dcba220732ed924580a56be142b008f3815e2793f4e3"],
  ["scripts/check-before-push.mjs", "17de38284d5a654e296898ee0e25b73a98846ad2b7368e805fc0a5c221ed534e"],
  ["scripts/check_release_readiness.mjs", "dca83df62b4c288609d0cf2b7819925a0478034e845e03acd23100352831ce78"],
  ["scripts/core-protobuf.mjs", "a68d95374c8a4bd28279d16ef09aef8c64538eb76937f15f10692699a406b644"],
  ["scripts/core-repository-shape.mjs", "e86a20b72b4b33e49573eb65bec885ed25ad8491edeea5a148d2129ffe8acd92"],
  ["scripts/core-scrub.mjs", "b75802eaabceac00b8e40d9d231602b500fa8c85884ff8ceb70b68f7965aa15e"],
  ["scripts/core-source-policies.mjs", "4034cfe6aff3d47f6d0e35d4df57745e3d16a42cfde35fbed6b3c73be48cbf33"],
  ["scripts/core-workflows.mjs", "a55bb0ee381637a4f3515f55d703762f2ee4dd87d6b1c2238e735c6f10cdbcb0"],
  ["scripts/dependency-compatibility.mjs", "76f79f2f4260295f4e11ba24224826f563f9799157b4dee16f74d05ec5f4dbe6"],
  ["scripts/dependency-maintenance.mjs", "e3cb190b12699ab0904792ca2a8b4a675732043facfdc819cf2768783a08e9eb"],
  ["scripts/dependency-metadata.py", "4c01a8ce235f0475f931924117424abf52effaaa8acbd66784ae19c2efa87fb0"],
  ["scripts/dependency-updates.mjs", "eb5f4dc38aef38112f7b17a2996df1eb2b489916e4f1f03b452bd1f50fa57203"],
  ["scripts/dependency-versions.mjs", "1beca109d0630a14aee63c85d51e12be3bbbe359f247d4f5de4f66257c3f8a6c"],
  ["scripts/documentation-policy.mjs", "4fa4bd08e01bca59e9ef3c80e331c371b56ab769195be84366f5a71a6c548859"],
  ["scripts/protobuf-bindings.mjs", "d976c763884e01d2a91af9d4569be729aa11dc7320ea32a53dc943a1649a18e2"],
  ["scripts/protobuf-buffa.mjs", "e5a143cf5f95a2accbdc9a7761b062398f4a2a05475041b1c81b4cc67f007f4e"],
  ["scripts/protobuf-cose-sdk.mjs", "7ee955d83d34d1c676d2b5d39a91fe04feef51ba01b2f9e9ba87fbb589168355"],
  ["scripts/protobuf-cose.mjs", "51593ba5ccf033bc4851ccc3a672c515529adc515d85a6e939da6be5b6fa85ca"],
  ["scripts/protobuf-jose-rust.mjs", "9ca828b2bb1ad676dd4b6d16a269fdccec20e0df275f062f2a40e2e8b83f0198"],
  ["scripts/protobuf-jose-sdk.mjs", "b8e7d950e93b28a445a4c83fff28a3e5690438f2808e8bf3baf419f7742b07c5"],
  ["scripts/protobuf-json.mjs", "151960decc69dd603ff0c3b8972638ef1bea8333c1b45bdd54617088df82c293"],
  ["scripts/protobuf-rust.mjs", "6141d713c119a4e71f6d13ee9fd86290b6fb422a3f90698316d3609c8d1762c3"],
  ["scripts/protobuf-source.mjs", "6cfe69fb96eedf93c950e855a1183984470aa44319033ed9935f653320b111bf"],
  ["scripts/protobuf-typescript.mjs", "993bc8ceb62cecd29ffb562581adc55a2934caa06caa10e0bbf4dc2bac215114"],
  ["scripts/public-ci.mjs", "1d22c142b996f83b5d711504ccc368be1bdfb5f2e10aaefca98005d1f0f6286c"],
  ["scripts/public-release.mjs", "976038933cd1b13abd2a3e439961c0e2ae412f5963a1c21aa881025d34eb3dba"],
  ["scripts/public-repo-policy.mjs", "6ab3e85f5bc49e4af13d14c3648ad60a8137dc76dc6095be1dd261e99c9891e5"],
  ["scripts/publication-paths.py", "34de1a347aae95feb873f978ccf1357e5c9ee0d668965c669f636163c6eabe18"],
  ["scripts/repository-privacy.mjs", "878906732964991aa2f06332446137accc6f697b5211e34abbc60fe8e3b8d843"],
  ["scripts/run-consumer-check.mjs", "848123d9bea1c266c15cce5fec7947d893d87070d449e2c027b42299a0d0e69d"],
  ["scripts/secondary-dependencies.mjs", "9566914e80b66afc965d87339ff39641255b407eed009a5cf948b8a2dfb58f3a"],
  ["scripts/tooling-compatibility.mjs", "b7681ffb8cb08f446e8f65a1e36b7dc2897fc36758eba7cab46e3a206035e797"],
];

export class ReadinessCoreError extends Error {
  constructor() {
    super("release readiness core does not match the reviewed bytes");
    this.name = "ReadinessCoreError";
    this.code = "unreviewed-core";
  }
}

// The core imports policy modules. Authenticate the entire package before
// starting its runner and retain the verified bytes for the consumer import.
export function captureReleasePackage(managedCoreUrl) {
  try {
    const expected = new URL("core.mjs", packageRoot).href;
    if (managedCoreUrl !== undefined && managedCoreUrl !== expected) throw new ReadinessCoreError();
    const sources = new Map();
    for (const [path, sha256] of packageFiles) {
      const url = new URL(path, packageRoot);
      if (realpathSync(url) !== fileURLToPath(url)) throw new ReadinessCoreError();
      const bytes = readBoundedFile(url, MAX_CORE_BYTES);
      const digest = createHash("sha256").update(bytes).digest();
      if (!timingSafeEqual(digest, Buffer.from(sha256, "hex"))) throw new ReadinessCoreError();
      sources.set(url.href, bytes);
    }
    return sources;
  } catch {
    throw new ReadinessCoreError();
  }
}

export async function loadReleaseReadinessCore(managedCoreUrl) {
  const sources = captureReleasePackage(managedCoreUrl);
  const hooks = registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier.startsWith("node:")) return nextResolve(specifier, context);
      if (sources.has(specifier)) return { url: specifier, shortCircuit: true };
      if (!sources.has(context.parentURL)) return nextResolve(specifier, context);
      const url = new URL(specifier, context.parentURL).href;
      if (!sources.has(url)) throw new ReadinessCoreError();
      return { url, shortCircuit: true };
    },
    load(url, context, nextLoad) {
      if (!sources.has(url)) return nextLoad(url, context);
      return { format: "module", source: sources.get(url), shortCircuit: true };
    },
  });
  try {
    const core = await import(new URL("core.mjs", packageRoot).href);
    if (core.RELEASE_READINESS_VERSION !== "0.9.24") throw new ReadinessCoreError();
    return core;
  } finally {
    hooks.deregister();
  }
}
