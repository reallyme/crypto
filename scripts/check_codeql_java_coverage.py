# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Require CodeQL to extract the tracked JVM and Android production sources."""

import json
from pathlib import Path
import subprocess
import sys


PRODUCTION_SOURCE_ROOTS = (
    "crates/conformance/platform/kotlin/src/main",
    "gen/java",
    "gen/kotlin",
    "packages/kotlin/src/main",
    "packages/kotlin-android/src/main",
    "packages/kotlin-android/src/release",
)


def main():
    records = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["#select"]["tuples"]
    extracted = {path for (path,) in records}
    tracked = subprocess.check_output(["git", "ls-files", "-z", "--", *PRODUCTION_SOURCE_ROOTS])
    expected = {
        path for path in tracked.decode("utf-8").split("\0") if path.endswith((".java", ".kt"))
    }
    if not expected:
        raise SystemExit("No tracked production sources found.")
    missing = expected - extracted
    if missing:
        print("CodeQL did not extract these production sources:", file=sys.stderr)
        for path in sorted(missing):
            print(json.dumps(path), file=sys.stderr)
        return 1
    print(f"Verified CodeQL extraction for {len(expected)} tracked Java and Kotlin production files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
