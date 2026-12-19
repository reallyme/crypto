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
  ["core.mjs", "2e200704940b08f5a2167cccf5763ade4b177cb707c85f552a5b82c6f232c6dc"],
  ["package.json", "2196326e74b64dbb853d5a3e98de0f666886fcb820fdfd5a7c9ad9f172609659"],
  ["scripts/android-publication.mjs", "539660a91b7b9150a9d85cafff35c5bbefd97a57541d2343f55f1d1243e3be7b"],
  ["scripts/android-runtime.mjs", "5e80d5dee4a1ac225dfe155dd6d5477e1c52bc18be103f7b6fef181a0d4cb3c9"],
  ["scripts/cargo-dependencies.mjs", "cfb17590efff98e5ae79dcba220732ed924580a56be142b008f3815e2793f4e3"],
  ["scripts/check-before-push.mjs", "cb4249bed6f1837aab0005cd2668cd794b05c36f96cac0c759d69563fc53baee"],
  ["scripts/check_release_readiness.mjs", "f1bb54bc7d831011174b88b3d7a19213618a2451eba64355bc15aa406bb621b3"],
  ["scripts/core-protobuf.mjs", "288100e0b2ba054067ba0ac7f8c0c647e7e4d2e43d99b454979cf3c3cdca8215"],
  ["scripts/core-repository-shape.mjs", "e86a20b72b4b33e49573eb65bec885ed25ad8491edeea5a148d2129ffe8acd92"],
  ["scripts/core-scrub.mjs", "35fd725421f533dc4e24559c5fd23c1acbd07812b9bc6651bb334b25836e8c32"],
  ["scripts/core-source-policies.mjs", "6dd157bfd4897434678ae326f82b94f0de1f2e5eecac5194b4d5017affde5601"],
  ["scripts/core-workflows.mjs", "3f50337cb37c01f45b80491f7dc783cef998793b7cb9adf950017700a861dbbc"],
  ["scripts/dependency-compatibility.mjs", "a0d8a55b23e0ce91f7be96f4496e6bb086417862eb909b1a28ed78d27fdaf6a5"],
  ["scripts/dependency-maintenance.mjs", "ffa90f085f5647da7a7a30dc5b1e4b080390e1af207f7b18c237cc340c2521d6"],
  ["scripts/dependency-metadata.py", "ebfab591c35b184914ec8acab2731d77d276c7a9b37a736e5977ca78d56d7c65"],
  ["scripts/dependency-updates.mjs", "eb5f4dc38aef38112f7b17a2996df1eb2b489916e4f1f03b452bd1f50fa57203"],
  ["scripts/dependency-versions.mjs", "678c561f024269eb001e14ef97468f8183424dfa63c5a49422b22b968d37c23a"],
  ["scripts/documentation-policy.mjs", "4fa4bd08e01bca59e9ef3c80e331c371b56ab769195be84366f5a71a6c548859"],
  ["scripts/protobuf-bindings.mjs", "a85c91c1de0b3fe7affa8deb0bbe29fe9fcde17fde742d07e8460fa9f5e7047c"],
  ["scripts/protobuf-json.mjs", "0483342102d6b32a71fcb4926d36b36e471790796ae7c63dd7fe809affe38d64"],
  ["scripts/protobuf-rust.mjs", "6f6a2891c5fbb89778303c59571658052b6e68fe9bcaa642b3663af037ff03cf"],
  ["scripts/protobuf-source.mjs", "b0ab5d80a5cfdcb63958663b283a44b88ad93c6bb0a6c4a0314efa867de9f215"],
  ["scripts/protobuf-typescript.mjs", "347c51b217c1671cdf0172d95ca559698d5e5be5a4dc2af9b6324a54b3e9e82f"],
  ["scripts/public-ci.mjs", "1d22c142b996f83b5d711504ccc368be1bdfb5f2e10aaefca98005d1f0f6286c"],
  ["scripts/public-release.mjs", "976038933cd1b13abd2a3e439961c0e2ae412f5963a1c21aa881025d34eb3dba"],
  ["scripts/public-repo-policy.mjs", "6ab3e85f5bc49e4af13d14c3648ad60a8137dc76dc6095be1dd261e99c9891e5"],
  ["scripts/publication-paths.py", "34de1a347aae95feb873f978ccf1357e5c9ee0d668965c669f636163c6eabe18"],
  ["scripts/repository-privacy.mjs", "878906732964991aa2f06332446137accc6f697b5211e34abbc60fe8e3b8d843"],
  ["scripts/run-consumer-check.mjs", "5bc7145f191a820aa2b694b7a3f0705ee68924447e931d0d283c7e5412ae5f11"],
  ["scripts/secondary-dependencies.mjs", "9094f3d00c629ce65f120f7f5f46774450a738ebf2e687675bbbf52212e58184"],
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
    if (core.RELEASE_READINESS_VERSION !== "0.9.23") throw new ReadinessCoreError();
    return core;
  } finally {
    hooks.deregister();
  }
}
