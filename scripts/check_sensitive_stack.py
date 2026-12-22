#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check isolated stack-cleanup compilation and optimized boundary retention."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import shlex
from runpy import run_path
import subprocess
import sys
import tempfile
import tomllib

from sensitive_stack_error import StackCheckError, require
from inspect_sensitive_stack_boundary import inspect_ir
from sensitive_stack_inventory import FIELD_ENCODERS, OPERATION_ROOTS, NATIVE_OPERATION_ROOTS
from collect_sensitive_operation_artifacts import NON_LTO_PROFILES, compiled_modules, operation_artifacts

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "crates/crypto/core"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
PROFILES = ("release", "release-ffi", "consumer", "consumer-overflow", "consumer-lto")


def dependency_minimum(requirement: object, reason: str) -> str:
    # Cargo treats an implicit or explicit caret as the same compatibility range.
    # The minimum-version probe pins the lower bound to test that exact release.
    if isinstance(requirement, str):
        version = requirement.removeprefix("^")
        if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
            return version
    raise StackCheckError(reason)


def probe_string(value: str) -> str:
    # The same checkout path is embedded in Cargo basic strings and Rust
    # path attributes. Use only escapes accepted with the same meaning by both.
    require(re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]", value) is None,
            "STACK_PROBE_STRING_INVALID")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + escaped.replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r") + '"'


def profile_settings(workspace: dict) -> str:
    profiles = workspace.get("profile", {})
    allowed = {"opt-level", "lto", "codegen-units", "panic", "overflow-checks",
               "debug", "debug-assertions", "strip", "rpath", "incremental", "inherits"}
    sections = []
    for name in ("release", "release-ffi"):
        values = profiles.get(name)
        require(isinstance(values, dict) and not set(values) - allowed,
                "STACK_PROFILE_UNREVIEWED")
        require(all(isinstance(value, (str, bool, int)) for value in values.values()),
                "STACK_PROFILE_UNREVIEWED")
        require(values.get("incremental", False) is False, "STACK_PROFILE_UNREVIEWED")
        sections.append(f"[profile.{name}]")
        for key, value in sorted(values.items()):
            literal = probe_string(value) if isinstance(value, str) else str(value).lower()
            sections.append(f"{key}={literal}")
    # Downstream workspaces do not inherit this workspace's LTO profile.
    # Exercise Cargo's release defaults with both reader overflow policies.
    for name, overflow in (("consumer", False), ("consumer-overflow", True)):
        sections.extend((f"[profile.{name}]", 'inherits="release"', 'opt-level=3',
                         'lto=false', 'codegen-units=16', 'panic="unwind"',
                         'debug=false', 'debug-assertions=false', 'incremental=false',
                         f"overflow-checks={str(overflow).lower()}"))
    # SSI ships this profile: full LTO, one codegen unit, abort, and Cargo's
    # default release overflow policy. It differs from our checked release.
    sections.extend(('[profile.consumer-lto]', 'inherits="release"', 'opt-level=3',
                     'lto=true', 'codegen-units=1', 'panic="abort"',
                     'debug=false', 'debug-assertions=false', 'incremental=false',
                     'overflow-checks=false'))
    return "\n".join(sections) + "\n"


def merge_ir_modules(modules: list[str]) -> str:
    result = []
    offset = 0
    for module in modules:
        groups = [int(value) for value in re.findall(r"^attributes #(\d+) =", module, re.M)]
        result.append(re.sub(r"#(\d+)", lambda match: f"#{int(match[1]) + offset}", module))
        offset += max(groups, default=-1) + 1
    return "\n".join(result)


def check_build_environment(environment: dict[str, str]) -> None:
    for name, value in environment.items():
        require(not name.startswith("CARGO_PROFILE_"), "STACK_PROFILE_OVERRIDE_UNREVIEWED")
        if name in {"CARGO_INCREMENTAL", "CARGO_BUILD_INCREMENTAL"}:
            require(value == ("0" if name == "CARGO_INCREMENTAL" else "false"),
                    "STACK_PROFILE_OVERRIDE_UNREVIEWED")
        require(name not in {"RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTC_BOOTSTRAP",
                             "CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTC_WRAPPER",
                             "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "CARGO_RESOLVER_LOCKFILE_PATH"}
                or not value, "STACK_CODEGEN_FLAGS_UNREVIEWED")
        if name in {"RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"} or name.endswith("_RUSTFLAGS"):
            tokens = value.split("\x1f") if name == "CARGO_ENCODED_RUSTFLAGS" else shlex.split(value)
            require(tokens in ([], [""], ["-Dwarnings"], ["-D", "warnings"]),
                    "STACK_CODEGEN_FLAGS_UNREVIEWED")


def check_cargo_config(config: dict) -> None:
    require(isinstance(config, dict), "STACK_CARGO_CONFIGURATION_INVALID")
    require(not any(key in config for key in ("profile", "unstable", "paths", "patch", "replace")),
            "STACK_CARGO_OVERRIDE_UNREVIEWED")
    build = config.get("build", {})
    require(isinstance(build, dict) and not any(key in build for key in (
        "rustflags", "rustc", "rustc-wrapper", "rustc-workspace-wrapper", "target", "incremental")),
        "STACK_CARGO_OVERRIDE_UNREVIEWED")
    sources, targets, environment = (config.get(key, {}) for key in ("source", "target", "env"))
    require(all(isinstance(value, dict) for value in (sources, targets, environment)),
            "STACK_CARGO_CONFIGURATION_INVALID")
    for settings in sources.values():
        require(isinstance(settings, dict) and not any(key in settings for key in ("directory", "local-registry")),
                "STACK_SOURCE_OVERRIDE_UNREVIEWED")
    for settings in targets.values():
        require(isinstance(settings, dict) and "rustflags" not in settings,
                "STACK_CARGO_OVERRIDE_UNREVIEWED")
    for name in environment:
        require(not name.startswith(("RUST", "CARGO_PROFILE_", "CARGO_BUILD_", "CARGO_ENCODED_"))
                and not name.endswith("_RUSTFLAGS"), "STACK_CARGO_OVERRIDE_UNREVIEWED")


def check_inherited_configuration(directory: Path, environment: dict[str, str]) -> None:
    home = Path(environment.get("CARGO_HOME", str(Path.home() / ".cargo")))
    roots = [parent / ".cargo" for parent in (directory.resolve(), *directory.resolve().parents)] + [home]
    for root in roots:
        for name in ("config", "config.toml"):
            path = root / name
            if path.is_file():
                check_cargo_config(tomllib.loads(path.read_text()))


def registry_identities(lock: dict) -> dict[tuple[str, str, str], str]:
    identities = {}
    for package in lock.get("package", []):
        if package.get("source") is None:
            continue
        name, version = package.get("name"), package.get("version")
        checksum, source = package.get("checksum"), package.get("source")
        require(isinstance(name, str) and isinstance(version, str) and source == REGISTRY
                and isinstance(checksum, str) and re.fullmatch(r"[0-9a-f]{64}", checksum) is not None,
                "STACK_REGISTRY_IDENTITY_INVALID")
        key = (name, version, source)
        require(key not in identities, "STACK_REGISTRY_IDENTITY_INVALID")
        identities[key] = checksum
    return identities


def check_probe_lock(probe: dict, production: dict, *, full_paths: bool = False) -> None:
    expected = registry_identities(production)
    actual = registry_identities(probe)
    require(bool(actual) and all(expected.get(key) == checksum for key, checksum in actual.items()),
            "STACK_PROBE_GRAPH_CHANGED")
    local = {package["name"] for package in probe["package"] if package.get("source") is None}
    permitted = {package["name"] for package in production["package"]
                 if package.get("source") is None} if full_paths else {
                     "reallyme-crypto-core", "reallyme-crypto-proto"}
    require("sensitive-stack-probe" in local and local <= permitted | {"sensitive-stack-probe"},
            "STACK_PROBE_PRIVATE_OVERRIDE")




def build(directory: Path, target: str, profile: str, log: Path, *, emit: bool, depth: bool = False) -> None:
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    require(isinstance(channel, str) and re.fullmatch(r"\d+\.\d+\.\d+", channel) is not None,
            "STACK_TOOLCHAIN_INVALID")
    command = ["cargo", f"+{channel}", "rustc" if emit else "check", "--offline", "--manifest-path",
               str(directory / "Cargo.toml"), "--target", target, "--profile", profile]
    if emit:
        command += ["--", "--emit=llvm-ir,asm" if depth or profile in NON_LTO_PROFILES else "--emit=llvm-ir"]
        if depth and target.startswith("wasm32-"):
            # Diagnostic output after final frame layout; no optimization or
            # allocation policy is changed by printing this machine report.
            command += ["-C", "llvm-args=-print-after=prolog-epilog"]
        if depth and "apple" not in target and "windows" not in target and not target.startswith("wasm32-"):
            # LLVM's metadata records fixed machine-frame sizes after LTO.
            # This changes inspection metadata only, not codegen policy.
            command += ["-Z", "emit-stack-sizes"]
    environment = dict(os.environ)
    check_build_environment(environment)
    check_inherited_configuration(directory, environment)
    environment["CARGO_BUILD_JOBS"] = "2"
    environment["CARGO_TARGET_DIR"] = str(directory / "target")
    # Validate the committed profile, without inherited codegen or patch flags.
    environment.pop("RUSTFLAGS", None)
    environment.pop("CARGO_ENCODED_RUSTFLAGS", None)
    if emit and profile in NON_LTO_PROFILES:
        # Emit inspection data for dependencies too; cargo rustc's trailing
        # flags otherwise apply only to the probe's own compilation units.
        environment['CARGO_ENCODED_RUSTFLAGS'] = '--emit=llvm-ir,asm'
    for name in ("RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTC_BOOTSTRAP"):
        environment.pop(name, None)
    if depth and "apple" not in target and not target.startswith("wasm32-"):
        # Permit this metadata-only unstable switch for the isolated probe
        # crate alone. Product crates still compile on the pinned stable MSRV.
        environment["RUSTC_BOOTSTRAP"] = "sensitive_stack_probe"
    with log.open("wb") as output:
        result = subprocess.run(command, cwd=directory, env=environment,
                                stdout=output, stderr=subprocess.STDOUT,
                                timeout=900, check=False)
    if result.returncode != 0:
        # Compiler diagnostics are useful here; no operation handles runtime
        # secrets, and application error payloads never reach this build probe.
        sys.stderr.write(log.read_text(errors="replace")[-16_384:])
        raise StackCheckError("STACK_ISOLATED_BUILD_FAILED")


def execute(target: str, profile: str, *, boundary_only: bool = False) -> None:
    require(boundary_only or profile not in NON_LTO_PROFILES
            or target.startswith(('aarch64-', 'x86_64-')),
            "STACK_DEPTH_PROFILE_UNSUPPORTED")
    check_inherited_configuration(ROOT, dict(os.environ))
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
    require(not workspace.get("patch") and not workspace.get("replace"),
            "STACK_SOURCE_OVERRIDE_UNREVIEWED")
    production = tomllib.loads((ROOT / "Cargo.lock").read_text())
    identities = registry_identities(production)
    fields_in_lock = [version for name, version, _source in identities if name == "primefield"]
    require(len(fields_in_lock) == 1, "STACK_FIELD_VERSION_AMBIGUOUS")
    dependencies = workspace["workspace"]["dependencies"]
    zeroize = dependency_minimum(dependencies.get("zeroize"), "STACK_ZEROIZE_MINIMUM_INVALID")
    cpufeatures = dependency_minimum(dependencies.get("cpufeatures"), "STACK_CPU_FEATURES_MINIMUM_INVALID")
    settings = profile_settings(workspace)
    with tempfile.TemporaryDirectory(prefix="sensitive-stack-") as temporary:
        root = Path(temporary)
        minimal = root / "minimum"
        (minimal / "src").mkdir(parents=True)
        (minimal / "Cargo.toml").write_text(f"""[package]
name="sensitive-stack-minimum"
version="0.0.0"
edition="2024"
publish=false
[workspace]
[dependencies]
zeroize={{version="={zeroize}",default-features=false}}
[target.'cfg(any(target_arch="x86",target_arch="x86_64"))'.dependencies]
cpufeatures="={cpufeatures}"
{settings}""")
        source = probe_string(str(CORE / "src/clear_retired_stack.rs"))
        (minimal / "src/lib.rs").write_text(
            f"#![no_std]\n#[path={source}]\npub mod sensitive_stack;\n")
        build(minimal, target, profile, root / "minimum.log", emit=False)

        probe = root / "probe"
        (probe / "src").mkdir(parents=True)
        (probe / "Cargo.toml").write_text(f"""[package]
name="sensitive-stack-probe"
version="0.0.0"
edition="2024"
publish=false
[workspace]
[lib]
crate-type=["staticlib"]
[dependencies]
crypto-core={{package="reallyme-crypto-core",path={probe_string(str(CORE))},default-features=false}}
primefield={{version="={fields_in_lock[0]}",default-features=false}}
{settings}""")
        # Start from the production pins, then verify Cargo retained every
        # external identity after adding the isolated probe workspace itself.
        (probe / "Cargo.lock").write_bytes((ROOT / "Cargo.lock").read_bytes())
        fields = (CORE / "tests/field_stack.rs").read_text()
        # Export only test-probe symbols so LTO must accept unknown field inputs.
        # Ordinary tests with constant fixtures can otherwise be specialized away.
        fields = fields.replace("mod $module {", "pub mod $module {")
        fields = fields.replace("type Element =", "pub type Element =")
        fields = fields.replace("fn encode(value:",
                                "#[unsafe(export_name = stringify!($module))]\n"
                                "            pub fn encode(value:")
        fields += """
#[unsafe(no_mangle)]
pub fn kem_stack_probe(value: &[u8; 72]) -> [u8; 72] {
    crypto_core::with_sensitive_large_stack(|| core::hint::black_box(*value))
}
"""
        (probe / "src/lib.rs").write_text(fields)
        build(probe, target, profile, root / "probe.log", emit=True)
        check_probe_lock(tomllib.loads((probe / "Cargo.lock").read_text()), production)
        files = list((probe / "target" / target / profile).rglob("*.ll"))
        if profile in NON_LTO_PROFILES:
            from collect_sensitive_stack_modules import collect_modules
            field_ir = collect_modules(compiled_modules(probe / 'target' / target / profile), target).ir
        else:
            require(1 <= len(files) <= 32, 'STACK_IR_ARTIFACT_INVALID')
            field_ir = merge_ir_modules([file.read_text() for file in sorted(files)])
        inspect_ir(field_ir,
                   curve_bytes=196_608 if target.startswith("wasm32-") else 65_536, target=target)
        if not boundary_only:
            inspect_operations(probe, fields, production, target, profile, root)


def inspect_operations(probe: Path, fields: str, production: dict, target: str,
                       profile: str, root: Path) -> None:
    from inspect_sensitive_stack_depth import elf_stack_sizes, inspect_depth, wasm_compiler_helpers

    dependencies = ""
    lane = "wasm" if target.startswith("wasm32-") else "native"
    for alias, name, relative, features in (
        ("crypto-p256", "reallyme-crypto-p256", "crates/p256", [lane]),
        ("crypto-p384", "reallyme-crypto-p384", "crates/p384", [lane]),
        ("crypto-p521", "reallyme-crypto-p521", "crates/p521", [lane]),
        ("crypto-hpke", "reallyme-crypto-hpke", "crates/hpke", [lane, "base-p256-aes128gcm"]),
        ("reallyme-crypto", "reallyme-crypto", "crates/crypto", [lane, "hkdf", "prime-groups"]),
    ):
        feature_list = ", ".join(probe_string(feature) for feature in features)
        dependencies += (f"{alias}={{package={probe_string(name)},path={probe_string(str(ROOT / relative))},"
                         f"default-features=false,features=[{feature_list}]" + "}\n")
    manifest = probe / "Cargo.toml"
    manifest.write_text(manifest.read_text().replace("[dependencies]\n", "[dependencies]\n" + dependencies))
    (probe / "Cargo.lock").write_bytes((ROOT / "Cargo.lock").read_bytes())
    fixture = (ROOT / "scripts/fixtures/sensitive_stack_paths.rs").read_text()
    (probe / "src/lib.rs").write_text(fields + fixture)
    output = probe / "target" / target / profile
    if profile in NON_LTO_PROFILES:
        # Auxiliary --emit files are not all mandatory Cargo outputs. Remove
        # this isolated profile, including fingerprints, before the full
        # build so every linked dependency CGU is emitted exactly once.
        require(output.resolve().is_relative_to(root.resolve()) and not output.is_symlink(),
                'STACK_OPERATION_DIRECTORY_INVALID')
        if output.exists():
            shutil.rmtree(output)
    else:
        for suffix in ('*.ll', '*.s'):
            for file in output.rglob(suffix):
                file.unlink()
    build(probe, target, profile, root / "operations.log", emit=True, depth=True)
    check_probe_lock(tomllib.loads((probe / "Cargo.lock").read_text()), production, full_paths=True)
    sizes, helpers, wasm_report = None, None, None
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    compiler = subprocess.check_output(["rustup", "which", "--toolchain", channel, "rustc"],
                                       text=True).strip()
    artifacts = operation_artifacts(output, target, profile, compiler, root)
    ir, assembly = artifacts.ir, artifacts.assembly
    require(bool(assembly.strip()), 'STACK_OPERATION_ARTIFACT_INVALID')
    budgets = inspect_ir(ir, curve_bytes=196_608 if target.startswith('wasm32-') else 65_536,
                         field_probe=False, target=target)
    from verify_sensitive_backend_sources import reviewed_backend_sources, bind_table_symbols
    from verify_sensitive_toolchain import reviewed_toolchain
    toolchain = reviewed_toolchain(compiler, target)
    decode = run_path(str(ROOT / "scripts/gen/cargo_metadata.py"))["decode_cargo_metadata"]
    metadata = decode(subprocess.check_output([
        'cargo', f'+{channel}', 'metadata', '--locked', '--offline', '--format-version', '1',
        # Only this target's selected graph belongs to the inspected build.
        '--filter-platform', target,
        '--manifest-path', str(probe / 'Cargo.toml')], text=True))
    sources = reviewed_backend_sources(production, metadata)
    sources = bind_table_symbols(sources, output, compiler, target)
    archive = output / "libsensitive_stack_probe.a"
    if target.startswith("wasm32-"):
        from inspect_wasm_machine_frames import read_machine_report
        wasm_report = read_machine_report((root / "operations.log").read_text())
        helpers = wasm_compiler_helpers(archive, compiler)
    elif profile not in NON_LTO_PROFILES and "apple" not in target and "windows" not in target:
        sizes = elf_stack_sizes(archive, compiler)
    if target == "aarch64-unknown-linux-gnu":
        from inspect_sensitive_atomic_helpers import compiler_atomic_helpers
        sysroot = Path(subprocess.check_output([compiler, "--print", "sysroot"], text=True).strip())
        host = re.search(r"^host: ([-\w]+)$", subprocess.check_output([compiler, "-vV"], text=True), re.M)
        require(host is not None, "STACK_LLVM_HOST_UNAVAILABLE")
        if host is not None:
            helpers = compiler_atomic_helpers(assembly, target,
                sysroot / "lib/rustlib" / host[1] / "bin", root)
    count, maximum = inspect_depth(ir, assembly, target, budgets,
                                   elf_sizes=sizes, helpers=helpers,
                                   wasm_frames=wasm_report.frames if wasm_report else None,
                                   wasm_calls=wasm_report.calls if wasm_report else None,
                                   wasm_indirect=wasm_report.indirect if wasm_report else frozenset(),
                                   reviewed_sources=sources, synthetic_frames=artifacts.synthetic_frames,
                                   reviewed_toolchain=toolchain)
    print("STACK_BACKEND_DEPTH_VALID", target, profile, "paths", count, "maximum_bytes", maximum)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--profile", choices=PROFILES, default="release")
    parser.add_argument("--boundary-only", action="store_true",
                        help="check frame separation only, without a backend-depth claim")
    args = parser.parse_args()
    try:
        execute(args.target, args.profile, boundary_only=args.boundary_only)
    except StackCheckError as error:
        print(str(error))
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("STACK_INSPECTION_UNAVAILABLE")
        return 1
    print("STACK_BOUNDARY_CODEGEN_VALID", args.target, args.profile)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
