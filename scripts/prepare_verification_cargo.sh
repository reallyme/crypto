#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

# The verifier calls Cargo by absolute path. Homebrew's rustup launcher
# can still dispatch to rustup when invoked through a symlink named cargo.
proxy="${CARGO_HOME:-$HOME/.cargo}/bin/cargo"
if [[ ! -e "$proxy" ]]; then
  rustup toolchain install 1.100.1 --profile minimal --component rustfmt --no-self-update
  mkdir -p "$(dirname "$proxy")"
  # Propagate the pinned compiler to builds inside dependencies that
  # carry their own rust-toolchain file.
  rustup=$(command -v rustup)
  # The shared action can also reach this launcher through PATH.
  (
    set -C
    printf '#!/bin/bash\nif [[ ${1:-} == +1.100.1 ]]; then shift; fi\nexec %q run 1.100.1 cargo "$@"\n' "$rustup" > "$proxy"
  )
  chmod 755 "$proxy"
fi
version=$("$proxy" --version)
[[ "$version" == "cargo 1.100.1 "* ]] || { echo "Expected Cargo 1.100.1 for release verification" >&2; exit 1; }
"$proxy" fetch --help >/dev/null
