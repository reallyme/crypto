#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check isolated stack-cleanup compilation and optimized boundary retention."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import tomllib

from sensitive_stack_error import StackCheckError, require

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "crates/crypto/core"
FIELD_ENCODERS = frozenset(
    f"p{bits}{order}"
    for bits in (192, 224, 256, 320, 384, 521)
    for order in ("be", "le")
)
CLEARING_BYTES = frozenset((65_536, 196_608))
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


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
        sections.extend(f"{key}={json.dumps(value)}" for key, value in sorted(values.items()))
    # Downstream workspaces do not inherit this workspace's LTO profile.
    # Exercise Cargo's release defaults with both reader overflow policies.
    for name, overflow in (("consumer", False), ("consumer-overflow", True)):
        sections.extend((f"[profile.{name}]", 'inherits="release"', 'opt-level=3',
                         'lto=false', 'codegen-units=16', 'panic="unwind"',
                         'debug=false', 'debug-assertions=false', 'incremental=false',
                         f"overflow-checks={json.dumps(overflow)}"))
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


def inspect_ir(text: str, *, curve_bytes: int = 65_536, field_probe: bool = True) -> dict[str, int]:
    """Check the frame boundary and clearing sequence, not application depth."""
    attributes = dict(re.findall(r"^attributes #(\d+) = \{([^\n]*)\}", text, re.M))
    functions: dict[str, tuple[str, str]] = {}
    header: str | None = None
    body: list[str] = []
    for line in text.splitlines():
        if line.startswith("define "):
            require(header is None, "STACK_IR_FUNCTION_INVALID")
            header = line
            body = []
        elif header is not None:
            if line == "}":
                symbol = re.search(r"@([^\s(]+)", header)
                require(symbol is not None, "STACK_IR_SYMBOL_INVALID")
                if symbol is not None:
                    require(symbol[1] not in functions, "STACK_IR_DUPLICATE_FUNCTION")
                    functions[symbol[1]] = (header, "\n".join(body))
                header = None
            else:
                body.append(line)
    require(header is None, "STACK_IR_FUNCTION_INVALID")

    def noinline(header: str) -> bool:
        return any("noinline" in attributes.get(group, "").split()
                   for group in re.findall(r"#(\d+)", header))

    def calls(body: str) -> list[str]:
        return re.findall(r"\b(?:call|invoke)\b[^\n@]*@([^\s(]+)", body)

    def straight_line(body: str) -> list[str]:
        # These probe wrappers have one basic block. Reject unfamiliar control
        # flow instead of mistaking textual call order for path coverage.
        lines = [line.strip() for line in body.splitlines()
                 if line.strip() and not line.lstrip().startswith(";")]
        labels = [line for line in lines if re.match(r"[-\w.$]+:", line)]
        require(len(labels) <= 1, "STACK_CLEANUP_CONTROL_FLOW_INVALID")
        instructions = [line for line in lines if line not in labels]
        require(not any(re.match(
            r"(?:[%\w.$-]+ = )?(?:br|switch|indirectbr|invoke|callbr|resume|catchswitch|catchret|cleanupret|unreachable)\b",
            line) for line in instructions), "STACK_CLEANUP_CONTROL_FLOW_INVALID")
        require(sum(line.startswith("ret ") for line in instructions) == 1
                and instructions[-1].startswith("ret "), "STACK_CLEANUP_CONTROL_FLOW_INVALID")
        return instructions

    def inspect_scrub(body: str) -> int:
        instructions = straight_line(body)
        allocations = re.findall(r"(%[-\w.$]+) = alloca \[(\d+) x i8\]", body)
        buffers = [(name, int(size)) for name, size in allocations if int(size) in CLEARING_BYTES]
        require(len(buffers) == 1, "STACK_SCRUB_SIZE_INVALID")
        buffer, size = buffers[0]
        writes = [line for line in instructions if "@llvm.memset" in line]
        barriers = [line for line in instructions if "asm sideeffect" in line]
        require(len(writes) == 1 and len(barriers) == 1, "STACK_SCRUB_REMOVED")
        memset, barrier = writes[0], barriers[0]
        require("~{memory}" in barrier, "STACK_BARRIER_MEMORY_EFFECT_MISSING")
        require(re.search(rf"ptr [^,]*{re.escape(buffer)}, i8 0, i(?:32|64) {size},", memset)
                is not None, "STACK_SCRUB_DESTINATION_INVALID")
        require(instructions.index(memset) < instructions.index(barrier), "STACK_SCRUB_REMOVED")
        stores = [line for line in instructions if line.startswith("store ")]
        arguments = re.findall(r"ptr [^%\n]*?(%[-\w.$]+)", barrier)
        require(len(arguments) == 1, "STACK_BARRIER_DESTINATION_INVALID")
        if arguments[0] == buffer:
            require(not stores, "STACK_SCRUB_OVERWRITTEN")
        else:
            # On WASM, black_box observes a pointer-sized stack slot containing
            # the buffer address. A different pointee or a later write is unsafe.
            require(len(stores) == 1 and re.fullmatch(
                rf"store ptr {re.escape(buffer)}, ptr [^%]*{re.escape(arguments[0])}(?:,.*)?",
                stores[0]) is not None, "STACK_BARRIER_DESTINATION_INVALID")
            require(instructions.index(memset) < instructions.index(stores[0])
                    < instructions.index(barrier), "STACK_BARRIER_DESTINATION_INVALID")
        for line in instructions:
            require(re.match(r"%[-\w.$]+ = alloca \[\d+ x i8\]", line) is not None
                    or line in writes + barriers + stores
                    or re.match(r"(?:tail )?call void @llvm\.lifetime\.", line) is not None
                    or line == "ret void", "STACK_SCRUB_INSTRUCTIONS_UNREVIEWED")
        return size

    def inspect_boundary(body: str, computations: set[str]) -> list[str]:
        # Non-LTO builds can retain unwind edges even for field operations.
        # Follow every edge rather than inferring coverage from textual order.
        blocks: dict[str, list[str]] = {}
        current = "entry"
        for line in body.splitlines():
            line = line.split(";", 1)[0].strip()
            if not line:
                continue
            label = re.fullmatch(r"([-\w.$]+):", line)
            if label:
                current = label[1]
                require(current not in blocks, "STACK_CLEANUP_CONTROL_FLOW_INVALID")
                blocks[current] = []
            else:
                blocks.setdefault(current, []).append(line)
        require(bool(blocks), "STACK_CLEANUP_CONTROL_FLOW_INVALID")
        cleanup = set()
        completed = set()

        def visit(label: str, computed: bool, cleared: bool, ancestors: frozenset[str]) -> None:
            require(label in blocks and label not in ancestors, "STACK_CLEANUP_CONTROL_FLOW_INVALID")
            key = (label, computed, cleared)
            if key in completed:
                return
            ancestors = ancestors | {label}
            lines = blocks[label]
            index = 0
            while index < len(lines):
                line = lines[index]
                invoked = re.match(r"(?:%[-\w.$]+ = )?invoke\b", line) is not None
                called = calls(line)
                require(len(called) <= 1, "STACK_CLEANUP_CONTROL_FLOW_INVALID")
                require(re.match(r"(?:%[-\w.$]+ = )?(?:(?:tail|musttail|notail) )?(?:call|invoke)\b",
                                 line) is None or bool(called), "STACK_BOUNDARY_CALL_UNREVIEWED")
                if re.match(r"(?:%[-\w.$]+ = )?(?:(?:tail|musttail|notail) )?(?:call|invoke)\b", line):
                    require(bool(called), "STACK_BOUNDARY_CALL_UNREVIEWED")
                if called:
                    name = called[0]
                    if name in computations:
                        require(not computed and not cleared, "STACK_CLEANUP_PRECEDES_COMPUTATION")
                        computed = True
                    elif "RetiredStack" in name:
                        require(computed and not cleared, "STACK_CLEANUP_PRECEDES_COMPUTATION")
                        cleared = True
                        cleanup.add(name)
                    else:
                        require(name.startswith("llvm.lifetime.")
                                or (cleared and (name.startswith("llvm.memcpy.")
                                                 or "panic_in_cleanup" in name)),
                                "STACK_BOUNDARY_CALL_UNREVIEWED")
                if invoked:
                    require(index + 2 == len(lines), "STACK_CLEANUP_CONTROL_FLOW_INVALID")
                    edges = re.fullmatch(r"to label %([-\w.$]+) unwind label %([-\w.$]+)",
                                         lines[index + 1])
                    require(edges is not None, "STACK_CLEANUP_CONTROL_FLOW_INVALID")
                    if edges is not None:
                        for target in edges.groups():
                            visit(target, computed, cleared, ancestors)
                    break
                if line.startswith("br "):
                    require(index + 1 == len(lines), "STACK_CLEANUP_CONTROL_FLOW_INVALID")
                    edges = re.findall(r"label %([-\w.$]+)", line)
                    require(len(edges) in (1, 2), "STACK_CLEANUP_CONTROL_FLOW_INVALID")
                    for target in edges:
                        visit(target, computed, cleared, ancestors)
                    break
                if re.match(r"(?:ret|resume|unreachable)\b", line):
                    require(index + 1 == len(lines) and computed and cleared,
                            "STACK_CLEANUP_CONTROL_FLOW_INVALID")
                    break
                require(re.match(r"(?:%[-\w.$]+ = )?(?:switch|indirectbr|callbr|catchswitch|catchret|cleanupret)\b",
                                 line) is None, "STACK_CLEANUP_CONTROL_FLOW_INVALID")
                index += 1
            else:
                raise StackCheckError("STACK_CLEANUP_CONTROL_FLOW_INVALID")
            completed.add(key)

        visit(next(iter(blocks)), False, False, frozenset())
        return sorted(cleanup)

    invokes = {name for name in functions if "sensitive_stack6invoke" in name}
    require(len(invokes) == len(FIELD_ENCODERS) + 1 if field_probe else bool(invokes),
            "STACK_COMPUTATION_COUNT_INVALID")
    for name in invokes:
        require(noinline(functions[name][0]), "STACK_COMPUTATION_INLINED")

    frames = {name: value for name, value in functions.items()
              if "sensitive_stack10with_stack" in name}
    require(len(frames) == len(invokes), "STACK_BOUNDARY_COUNT_INVALID")
    cleared = set()
    budgets: dict[str, int] = {}
    computations: dict[str, int] = {}
    for frame, (header, body) in frames.items():
        require(noinline(header), "STACK_BOUNDARY_INLINED")
        sequence = calls(body)
        computation = [name for name in sequence if name in invokes]
        require(len(computation) == 1, "STACK_CLEANUP_SEQUENCE_INVALID")
        cleanup = inspect_boundary(body, invokes)
        require(bool(cleanup), "STACK_CLEANUP_SEQUENCE_INVALID")
        for destructor in cleanup:
            require(destructor in functions, "STACK_DESTRUCTOR_MISSING")
            instructions = straight_line(functions[destructor][1])
            scrubs = [name for name in calls(functions[destructor][1]) if "zeroize_stack" in name]
            require(len(scrubs) == 1 and scrubs[0] in functions, "STACK_SCRUB_MISSING")
            require(len(instructions) == 2 and calls(instructions[0]) == scrubs
                    and instructions[1] == "ret void",
                    "STACK_DESTRUCTOR_INSTRUCTIONS_UNREVIEWED")
            scrub_header, scrub = functions[scrubs[0]]
            require(noinline(scrub_header), "STACK_SCRUB_INLINED")
            size = inspect_scrub(scrub)
            cleared.add(size)
            require(frame not in budgets or budgets[frame] == size, "STACK_UNWIND_BUDGET_INVALID")
            budgets[frame] = size
            computation_name = computation[0]
            computations[computation_name] = min(computations.get(computation_name, size), size)
    require(cleared == {curve_bytes, 196_608}, "STACK_SCRUB_COVERAGE_INVALID")
    if not field_probe:
        return computations
    require((FIELD_ENCODERS | {"kem_stack_probe"}).issubset(functions),
            "STACK_FIELD_ENCODER_MISSING")
    for encoder in FIELD_ENCODERS | {"kem_stack_probe"}:
        pending = [encoder]
        visited = set()
        reached = set()
        while pending:
            name = pending.pop()
            if name in visited:
                continue
            visited.add(name)
            if name in budgets:
                reached.add(budgets[name])
            elif name in functions:
                pending.extend(calls(functions[name][1]))
        expected = 196_608 if encoder == "kem_stack_probe" else curve_bytes
        require(reached == {expected}, "STACK_ENCODER_BYPASSES_BOUNDARY")
    return computations


def build(directory: Path, target: str, profile: str, log: Path, *, emit: bool, depth: bool = False) -> None:
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    require(isinstance(channel, str) and re.fullmatch(r"\d+\.\d+\.\d+", channel) is not None,
            "STACK_TOOLCHAIN_INVALID")
    command = ["cargo", f"+{channel}", "rustc" if emit else "check", "--offline", "--manifest-path",
               str(directory / "Cargo.toml"), "--target", target, "--profile", profile]
    if emit:
        command += ["--", "--emit=llvm-ir,asm" if depth else "--emit=llvm-ir"]
        if depth and "apple" not in target and not target.startswith("wasm32-"):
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
    for name in ("RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTC_BOOTSTRAP"):
        environment.pop(name, None)
    if depth and "apple" not in target and not target.startswith("wasm32-"):
        # Permit this metadata-only unstable switch for the isolated probe
        # crate alone. Product crates still compile on the pinned stable MSRV.
        environment["RUSTC_BOOTSTRAP"] = "sensitive_stack_probe"
    with log.open("wb") as output:
        result = subprocess.run(command, cwd=directory, env=environment,
                                stdout=output, stderr=subprocess.STDOUT,
                                timeout=360, check=False)
    if result.returncode != 0:
        # Compiler diagnostics are useful here; no operation handles runtime
        # secrets, and application error payloads never reach this build probe.
        sys.stderr.write(log.read_text(errors="replace")[-16_384:])
        raise StackCheckError("STACK_ISOLATED_BUILD_FAILED")


def execute(target: str, profile: str, *, boundary_only: bool = False) -> None:
    require(boundary_only or profile in {"release", "release-ffi"}, "STACK_DEPTH_PROFILE_UNSUPPORTED")
    check_inherited_configuration(ROOT, dict(os.environ))
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
    require(not workspace.get("patch") and not workspace.get("replace"),
            "STACK_SOURCE_OVERRIDE_UNREVIEWED")
    production = tomllib.loads((ROOT / "Cargo.lock").read_text())
    identities = registry_identities(production)
    fields_in_lock = [version for name, version, _source in identities if name == "primefield"]
    require(len(fields_in_lock) == 1, "STACK_FIELD_VERSION_AMBIGUOUS")
    zeroize = workspace["workspace"]["dependencies"]["zeroize"]
    require(isinstance(zeroize, str) and re.fullmatch(r"\d+\.\d+\.\d+", zeroize) is not None,
            "STACK_ZEROIZE_MINIMUM_INVALID")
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
{settings}""")
        source = json.dumps(str(CORE / "src/clear_retired_stack.rs"))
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
crypto-core={{package="reallyme-crypto-core",path={json.dumps(str(CORE))},default-features=false}}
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
        require(1 <= len(files) <= 32, "STACK_IR_ARTIFACT_INVALID")
        inspect_ir(merge_ir_modules([file.read_text() for file in sorted(files)]),
                   curve_bytes=196_608 if target.startswith("wasm32-") else 65_536)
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
        ("reallyme-crypto", "reallyme-crypto", "crates/crypto", [lane, "prime-groups"]),
    ):
        dependencies += (f"{alias}={{package={json.dumps(name)},path={json.dumps(str(ROOT / relative))},"
                         f"default-features=false,features={json.dumps(features)}" + "}\n")
    manifest = probe / "Cargo.toml"
    manifest.write_text(manifest.read_text().replace("[dependencies]\n", "[dependencies]\n" + dependencies))
    (probe / "Cargo.lock").write_bytes((ROOT / "Cargo.lock").read_bytes())
    fixture = (ROOT / "scripts/fixtures/sensitive_stack_paths.rs").read_text()
    (probe / "src/lib.rs").write_text(fields + fixture)
    output = probe / "target" / target / profile
    for suffix in ("*.ll", "*.s"):
        for file in output.rglob(suffix):
            file.unlink()
    build(probe, target, profile, root / "operations.log", emit=True, depth=True)
    check_probe_lock(tomllib.loads((probe / "Cargo.lock").read_text()), production, full_paths=True)
    files, assembly = list(output.rglob("*.ll")), list(output.rglob("*.s"))
    require(len(files) == 1 and len(assembly) == 1, "STACK_OPERATION_ARTIFACT_INVALID")
    ir = files[0].read_text()
    require(bool(assembly[0].read_text().strip()), "STACK_OPERATION_ARTIFACT_INVALID")
    budgets = inspect_ir(ir, curve_bytes=196_608 if target.startswith("wasm32-") else 65_536,
                         field_probe=False)
    sizes, helpers = None, None
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    compiler = subprocess.check_output(["rustup", "which", "--toolchain", channel, "rustc"],
                                       text=True).strip()
    archive = output / "libsensitive_stack_probe.a"
    if target.startswith("wasm32-"):
        helpers = wasm_compiler_helpers(archive, compiler)
    elif "apple" not in target:
        sizes = elf_stack_sizes(archive, compiler)
    count, maximum = inspect_depth(ir, assembly[0].read_text(), target, budgets,
                                   elf_sizes=sizes, helpers=helpers)
    print("STACK_BACKEND_DEPTH_VALID", target, profile, "paths", count, "maximum_bytes", maximum)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--profile", choices=("release", "release-ffi", "consumer", "consumer-overflow"), default="release")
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
