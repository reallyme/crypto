// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { inspect } from "node:util";
import { captureReleasePackage, ReadinessCoreError } from "../load_release_readiness_core.mjs";

// This standalone policy imports Node builtins only. Import the verified
// bytes directly so a subsequent path replacement cannot change the check.
async function loadTooling() {
  const url = new URL("../../.release-readiness/scripts/tooling-compatibility.mjs", import.meta.url);
  const source = captureReleasePackage().get(url.href);
  if (!source) throw new ReadinessCoreError();
  return import(`data:text/javascript;base64,${source.toString("base64")}`);
}

const { assertToolingCompatibility, runToolingCompatibility, ToolingCompatibilityError } = await loadTooling();
export { assertToolingCompatibility, ToolingCompatibilityError };

export function describeToolingFailure(error) {
  if (!(error instanceof ToolingCompatibilityError)) return "tooling compatibility failed: TOOLING_CHECK_FAILED";
  // File names may contain line breaks or terminal escapes. Render each as
  // one quoted diagnostic without defining a machine-readable output format.
  const details = error.details.map(value => inspect(value, {
    breakLength: Infinity, colors: false, customInspect: false, maxStringLength: null,
  }));
  return ["tooling compatibility failed:", error.code, ...details].join(" ");
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    if (process.argv[2] === "build") {
      // Fresh analysis runners can hit Maven Central rate limits. Keep the
      // retry budget local to Gradle and retain strict dependency checks.
      process.env.GRADLE_OPTS = [
        process.env.GRADLE_OPTS ?? "",
        "-Dorg.gradle.internal.repository.max.tentatives=5",
        "-Dorg.gradle.internal.repository.initial.backoff=5000",
      ].join(" ").trim();
    }
    runToolingCompatibility(process.argv.slice(2));
  } catch (error) {
    console.error(describeToolingFailure(error));
    process.exitCode = 1;
  }
}
