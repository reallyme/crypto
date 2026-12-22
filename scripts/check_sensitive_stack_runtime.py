#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check retained field scratch using owned native stacks or exported WASM memory."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

from check_sensitive_stack import (
    CORE, ROOT, PROFILES, check_build_environment, check_inherited_configuration,
    check_probe_lock, probe_string, profile_settings, registry_identities,
)
from sensitive_stack_error import StackCheckError, require

FIELDS = 12


def apple_clang_arch(target: str) -> str:
    architectures = {"aarch64-apple-darwin": "arm64", "x86_64-apple-darwin": "x86_64"}
    require(target in architectures, "STACK_RUNTIME_HOST_UNSUPPORTED")
    return architectures[target]


def run(command: list[str], directory: Path, environment: dict, log: Path) -> str:
    with log.open("wb") as output:
        result = subprocess.run(command, cwd=directory, env=environment, stdout=output,
                                stderr=subprocess.STDOUT, timeout=360, check=False)
    contents = log.read_text(errors="replace")
    if result.returncode != 0:
        sys.stderr.write(contents[-16_384:])
        raise StackCheckError("STACK_RUNTIME_CHECK_FAILED")
    return contents


def execute(kind: str, profile: str, *, check_unwind: bool = False,
            native_target: str | None = None) -> None:
    require(kind != "wasm" or profile == "release", "STACK_RUNTIME_PROFILE_UNSUPPORTED")
    require(not check_unwind or kind == "native", "STACK_RUNTIME_PROFILE_UNSUPPORTED")
    environment = dict(os.environ)
    check_build_environment(environment)
    check_inherited_configuration(ROOT, environment)
    require(not any(name.startswith(("WASM_PACK_", "WASM_BINDGEN_"))
                    for name in environment), "STACK_RUNTIME_FLAGS_UNREVIEWED")
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
    require(not workspace.get("patch") and not workspace.get("replace"),
            "STACK_SOURCE_OVERRIDE_UNREVIEWED")
    production = tomllib.loads((ROOT / "Cargo.lock").read_text())
    identities = registry_identities(production)
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    require(isinstance(channel, str) and re.fullmatch(r"\d+\.\d+\.\d+", channel) is not None,
            "STACK_TOOLCHAIN_INVALID")

    def version(name: str, prefix: str = "") -> str:
        found = [value for package, value, _source in identities
                 if package == name and value.startswith(prefix)]
        require(len(found) == 1, "STACK_RUNTIME_VERSION_AMBIGUOUS")
        return found[0]

    compiler = subprocess.check_output(["rustup", "which", "--toolchain", channel, "rustc"],
                                       text=True).strip()
    host = re.search(r"^host: ([-\w]+)$",
                     subprocess.check_output([compiler, "-vV"], text=True), re.M)
    require(host is not None, "STACK_RUNTIME_HOST_UNAVAILABLE")
    if host is None:
        raise StackCheckError("STACK_RUNTIME_HOST_UNAVAILABLE")
    target = native_target or host[1]
    require(native_target is None or kind == "native", "STACK_RUNTIME_HOST_UNSUPPORTED")
    require(target == host[1] or (host[1] == "aarch64-apple-darwin" and target == "x86_64-apple-darwin"),
            "STACK_RUNTIME_HOST_UNSUPPORTED")
    require(kind != "native" or host[1].endswith(("apple-darwin", "unknown-linux-gnu")),
            "STACK_RUNTIME_HOST_UNSUPPORTED")
    with tempfile.TemporaryDirectory(prefix="stack-runtime-") as folder:
        directory = Path(folder)
        (directory / "src").mkdir()
        check_inherited_configuration(directory, environment)
        environment.update(CARGO_TARGET_DIR=str(directory / "target"),
                           CARGO_BUILD_JOBS="2", RUSTUP_TOOLCHAIN=channel,
                           CARGO_NET_OFFLINE="true")
        environment.pop("RUSTFLAGS", None)
        environment.pop("CARGO_ENCODED_RUSTFLAGS", None)
        library = "cdylib" if kind == "wasm" else "staticlib"
        dependencies = (
            f'crypto-core={{package="reallyme-crypto-core",path={probe_string(str(CORE))},default-features=false}}\n'
            f'primefield={{version="={version("primefield")}",default-features=false}}\n'
            f'zeroize={{version="={version("zeroize")}",default-features=false}}\n'
            f'hybrid-array={{version="={version("hybrid-array", "0.4.")}",features=["zeroize"]}}\n'
        )
        if kind == "wasm":
            dependencies += f'wasm-bindgen="={version("wasm-bindgen")}"\n'
        (directory / "Cargo.toml").write_text(
            '[package]\nname="sensitive-stack-probe"\nversion="0.0.0"\nedition="2024"\npublish=false\n'
            f'[lib]\ncrate-type=["{library}"]\n[workspace]\n[dependencies]\n'
            + dependencies + profile_settings(workspace))
        (directory / "Cargo.lock").write_bytes((ROOT / "Cargo.lock").read_bytes())
        fields = (CORE / "tests/field_stack.rs").read_text()
        fields = fields.replace("mod $module {", "pub mod $module {").replace("type Element =", "pub type Element =")
        fixture = (ROOT / "scripts/fixtures/sensitive_stack_runtime.rs").read_text()
        if kind == "wasm":
            fixture += (
                '\n#[wasm_bindgen::prelude::wasm_bindgen]\n'
                'pub fn runtime_binding_marker(value: u32) -> u32 { value }\n'
            )
        (directory / "src/lib.rs").write_text(fields + fixture)
        if kind == "wasm":
            policy = (ROOT / "packages/ts/scripts/build-wasm.mjs").read_text()
            expected = re.search(r"const REQUIRED_WASM_PACK_VERSION = (\[[\d, ]+\]);", policy)
            require(expected is not None, "STACK_RUNTIME_TOOL_VERSION_UNAVAILABLE")
            if expected is None:
                raise StackCheckError("STACK_RUNTIME_TOOL_VERSION_UNAVAILABLE")
            required_version = ".".join(str(value) for value in json.loads(expected[1]))
            actual_version = subprocess.check_output(["wasm-pack", "--version"], text=True).strip()
            require(actual_version == "wasm-pack " + required_version,
                    "STACK_RUNTIME_TOOL_VERSION_MISMATCH")
            log = run(["wasm-pack", "build", "--release", "--target", "web", "--out-dir", "pkg",
                       "--out-name", "sensitive_stack_probe", "--offline"],
                      directory, environment, directory / "build.log")
            require("wasm-opt" in log, "STACK_RUNTIME_WASM_OPT_MISSING")
            (directory / "pkg/package.json").write_text('{"type":"module"}\n')
            result = run(["node", str(ROOT / "scripts/fixtures/sensitive_stack_runtime.mjs"),
                          str(directory / "pkg")], directory, environment, directory / "runtime.log")
        else:
            run(["cargo", f"+{channel}", "build", "--offline", "--target", target, "--profile", profile],
                directory, environment, directory / "build.log")
            profiles = tomllib.loads(profile_settings(workspace))["profile"]
            settings = dict(profiles["release"])
            if profile != "release":
                settings.update(profiles[profile])
            unwind = settings.get("panic", "unwind") == "unwind"
            check_unwind = check_unwind or unwind
            require(not check_unwind or unwind, "STACK_RUNTIME_PROFILE_UNSUPPORTED")
            archive = directory / "target" / target / profile / "libsensitive_stack_probe.a"
            executable = directory / "runtime-check"
            command = ["cc", "-std=c11", "-D_POSIX_C_SOURCE=200112L", "-O2",
                       "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                       f"-DENABLE_UNWIND={int(check_unwind)}",
                       str(ROOT / "scripts/fixtures/sensitive_stack_runtime.c"), str(archive),
                       "-pthread", "-o", str(executable)]
            command += (["-framework", "Security", "-framework", "CoreFoundation"]
                        if "apple" in host[1] else ["-ldl", "-lm", "-lrt", "-lutil"])
            if "apple" in target:
                command += ["-arch", apple_clang_arch(target)]
            run(command, directory, environment, directory / "link.log")
            environment["RUST_BACKTRACE"] = "1"
            result = run([str(executable)], directory, environment, directory / "runtime.log")
        check_probe_lock(tomllib.loads((directory / "Cargo.lock").read_text()), production)
        require("STACK_RUNTIME_VALID" in result, "STACK_RUNTIME_RESULT_MISSING")
        print("\n".join(line for line in result.splitlines() if line.startswith("STACK_")))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("native", "wasm"), required=True)
    parser.add_argument("--profile", choices=PROFILES, default="release")
    parser.add_argument("--check-unwind", action="store_true",
                        help="also diagnose post-unwind retention outside the returned-backend-frame guarantee")
    parser.add_argument("--target", choices=("aarch64-apple-darwin", "x86_64-apple-darwin"))
    args = parser.parse_args()
    try:
        execute(args.kind, args.profile, check_unwind=args.check_unwind, native_target=args.target)
    except StackCheckError as error:
        print(str(error))
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("STACK_RUNTIME_INSPECTION_UNAVAILABLE")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
