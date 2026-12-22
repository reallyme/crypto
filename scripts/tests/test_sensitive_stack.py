# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reject optimizer regressions in the stack-boundary inspection gate."""

import importlib.util
import copy
import re
from pathlib import Path
import unittest
from unittest.mock import patch
import sys
import tomllib

SCRIPT = Path(__file__).resolve().parents[1] / "check_sensitive_stack.py"
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("check_sensitive_stack", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("STACK_TEST_MODULE_UNAVAILABLE")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def fixture() -> str:
    functions = ["attributes #0 = { noinline nounwind }"]

    def function(name: str, body: str) -> None:
        functions.append(f"define void @{name}() #0 {{\n{body}\n}}")

    for index, encoder in enumerate(sorted(MODULE.FIELD_ENCODERS) + ["kem_stack_probe"]):
        computation = f"sensitive_stack6invoke_{index}"
        boundary = f"sensitive_stack10with_stack_{index}"
        destructor = "RetiredStack_kem" if encoder == "kem_stack_probe" else "RetiredStack_curve"
        function(computation, "  ret void")
        function(boundary, f"  call void @{computation}()\n  call void @{destructor}()\n  ret void")
        function(encoder, f"  call void @{boundary}()\n  ret void")
    for kind, size in (("curve", 65_536), ("kem", 196_608)):
        function(f"RetiredStack_{kind}", f"  call void @zeroize_stack_{kind}()\n  ret void")
        function(f"zeroize_stack_{kind}",
                 f"  %buffer = alloca [{size} x i8]\n"
                 f"  call void @llvm.memset.p0.i64(ptr %buffer, i8 0, i64 {size}, i1 false)\n"
                 '  call void asm sideeffect "", "r,~{memory}"(ptr %buffer)\n  ret void')
    return "\n".join(functions)


class StackInspectionTests(unittest.TestCase):
    def test_dependency_minimum_uses_the_caret_floor_as_an_exact_version(self) -> None:
        for requirement, version in (("1.9.2", "1.9.2"), ("^1.9.2", "1.9.2"), ("^0.3.1", "0.3.1")):
            with self.subTest(requirement=requirement):
                self.assertEqual(MODULE.dependency_minimum(requirement, "STACK_ZEROIZE_MINIMUM_INVALID"), version)

    def test_dependency_minimum_rejects_other_requirements(self) -> None:
        for requirement in (None, {"version": "^1.9.2"}, "=1.9.2", "~1.9.2", "^^1.9.2", "^1.9.2, <2", "^1.9.2-rc.1"):
            with self.subTest(requirement=requirement):
                with self.assertRaisesRegex(MODULE.StackCheckError, "^STACK_CPU_FEATURES_MINIMUM_INVALID$"):
                    MODULE.dependency_minimum(requirement, "STACK_CPU_FEATURES_MINIMUM_INVALID")

    def test_saved_cpu_mode_is_the_only_post_scrub_load(self) -> None:
        source = fixture()
        leaf = 'registers14clear_selected'
        for kind in ('curve', 'kem'):
            source = source.replace(f'@RetiredStack_{kind}() #0', f'@RetiredStack_{kind}(ptr %state) #0')
            source = source.replace(f'call void @RetiredStack_{kind}()',
                                    f'call void @RetiredStack_{kind}(ptr @mode)')
            source = source.replace(f'call void @zeroize_stack_{kind}()\n  ret void',
                f'call void @zeroize_stack_{kind}()\n  %mode = load i8, ptr %state, align 1\n'
                f'  call void @{leaf}(i8 %mode)\n  ret void')
        source += '\n@mode = internal global i8 0\n'
        with patch('inspect_sensitive_stack_boundary.inspect_register_leaves', return_value={leaf}):
            MODULE.inspect_ir(source, target='x86_64-unknown-linux-gnu')
            for changed in (
                source.replace('load i8, ptr %state', 'load i8, ptr @mode'),
                source.replace('load i8, ptr %state', 'load i64, ptr %state'),
                source.replace(f'@{leaf}(i8 %mode)', f'@{leaf}(i8 2)'),
                source.replace('%mode = load i8, ptr %state, align 1',
                               '%mode = load i8, ptr %state, align 1\n  store i8 0, ptr %state'),
            ):
                with self.subTest(changed=changed != source):
                    with self.assertRaises(MODULE.StackCheckError):
                        MODULE.inspect_ir(changed, target='x86_64-unknown-linux-gnu')

    def test_full_operation_mode_cannot_lose_an_entire_boundary(self) -> None:
        source = fixture()
        for root in MODULE.OPERATION_ROOTS | MODULE.NATIVE_OPERATION_ROOTS:
            source += (f"\ndefine void @{root}() #0 {{\n"
                       "  call void @sensitive_stack10with_stack_0()\n  ret void\n}\n")
        MODULE.inspect_ir(source, field_probe=False)
        for symbol in ("sensitive_stack6invoke_0", "sensitive_stack10with_stack_0"):
            source = re.sub(rf"define void @{symbol}\(\) #0 \{{\n.*?\n\}}", "", source, flags=re.S)
        source = source.replace("  call void @sensitive_stack10with_stack_0()\n", "")
        with self.assertRaises(MODULE.StackCheckError):
            MODULE.inspect_ir(source, field_probe=False)

    def test_each_public_operation_requires_its_own_reachable_boundary(self) -> None:
        source = fixture()
        for root in MODULE.OPERATION_ROOTS | MODULE.NATIVE_OPERATION_ROOTS:
            source += (f"\ndefine void @{root}() #0 {{\n"
                       "  call void @sensitive_stack10with_stack_0()\n  ret void\n}\n")
        MODULE.inspect_ir(source, field_probe=False)
        broken = source.replace("define void @probe_import_p256() #0 {\n  call void @sensitive_stack10with_stack_0()",
                                "define void @probe_import_p256() #0 {")
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_OPERATION_BYPASSES_BOUNDARY"):
            MODULE.inspect_ir(broken, field_probe=False)

    def test_merged_computations_stay_inside_boundary_frames(self) -> None:
        source = fixture()
        for root in MODULE.OPERATION_ROOTS | MODULE.NATIVE_OPERATION_ROOTS:
            source += (f"\ndefine void @{root}() #0 {{\n"
                       "  call void @sensitive_stack10with_stack_0()\n  ret void\n}\n")
        shared = source + ("\ndefine void @sensitive_stack10with_stack_merged() #0 {\n"
                           "  call void @sensitive_stack6invoke_0()\n"
                           "  call void @RetiredStack_curve()\n  ret void\n}\n")
        MODULE.inspect_ir(shared, field_probe=False)
        escapes = (
            shared + "\ndefine void @bypass() #0 {\n  call void @sensitive_stack6invoke_0()\n  ret void\n}\n",
            shared + "\n@table = constant ptr @sensitive_stack6invoke_0\n",
        )
        for broken in escapes:
            with self.subTest(global_reference=broken.endswith("_0\n")):
                with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_COMPUTATION_ESCAPES_BOUNDARY"):
                    MODULE.inspect_ir(broken, field_probe=False)
        orphan = source + "\ndefine void @sensitive_stack6invoke_orphan() #0 {\n  ret void\n}\n"
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_BOUNDARY_COUNT_INVALID"):
            MODULE.inspect_ir(orphan, field_probe=False)

    def test_apple_clang_uses_platform_architecture_spelling(self) -> None:
        from check_sensitive_stack_runtime import apple_clang_arch
        self.assertEqual(apple_clang_arch("aarch64-apple-darwin"), "arm64")
        self.assertEqual(apple_clang_arch("x86_64-apple-darwin"), "x86_64")
        with self.assertRaises(MODULE.StackCheckError):
            apple_clang_arch("aarch64-linux-android")

    def test_probe_strings_preserve_paths_without_injecting_manifest_keys(self) -> None:
        for value in ("", "C:\\space here\\crate", "source/📦", 'a"\nadded=true\n#', "\t\r\n"):
            literal = MODULE.probe_string(value)
            self.assertEqual(tomllib.loads("path=" + literal), {"path": value})
            self.assertTrue(literal.isprintable())
        for value in ("\x00", "\x07", "\x7f", "\udfff"):
            with self.assertRaisesRegex(MODULE.StackCheckError, "^STACK_PROBE_STRING_INVALID$"):
                MODULE.probe_string(value)

    def test_exact_reader_lto_profile(self) -> None:
        workspace = {"profile": {"release": {"opt-level": 3, "lto": True, "overflow-checks": True},
                                 "release-ffi": {"inherits": "release", "panic": "unwind"}}}
        profile = tomllib.loads(MODULE.profile_settings(workspace))["profile"]["consumer-lto"]
        self.assertEqual(profile["codegen-units"], 1)
        self.assertIs(profile["lto"], True)
        self.assertIs(profile["overflow-checks"], False)
        self.assertEqual(profile["panic"], "abort")

    def test_windows_cleanupret_requires_completed_cleanup(self) -> None:
        source = fixture().replace(
            '  call void @sensitive_stack6invoke_0()\n  call void @RetiredStack_curve()\n  ret void',
            '  invoke void @sensitive_stack6invoke_0()\n    to label %normal unwind label %failed\n'
            'normal:\n  call void @RetiredStack_curve()\n  ret void\n'
            'failed:\n  %token = cleanuppad within none []\n'
            '  call void @RetiredStack_curve()\n  cleanupret from %token unwind to caller')
        MODULE.inspect_ir(source)
        with self.assertRaises(MODULE.StackCheckError):
            MODULE.inspect_ir(source.replace('failed:\n  %token = cleanuppad within none []\n'
                                            '  call void @RetiredStack_curve()',
                                            'failed:\n  %token = cleanuppad within none []'))

    def test_probe_uses_actual_workspace_profiles(self) -> None:
        workspace = {"profile": {"release": {"opt-level": "s", "lto": True},
                                 "release-ffi": {"inherits": "release", "panic": "unwind"}}}
        settings = MODULE.profile_settings(workspace)
        self.assertIn('opt-level="s"', settings)
        self.assertIn('panic="unwind"', settings)
        workspace["profile"]["release"]["package"] = {"example": {"opt-level": 1}}
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_PROFILE_UNREVIEWED"):
            MODULE.profile_settings(workspace)

    def test_codegen_environment_overrides_are_rejected(self) -> None:
        for name, value, reason in (("RUSTFLAGS", "-C opt-level=0", "STACK_CODEGEN_FLAGS_UNREVIEWED"),
                                    ("CARGO_ENCODED_RUSTFLAGS", "-C\x1fopt-level=0", "STACK_CODEGEN_FLAGS_UNREVIEWED"),
                                    ("CARGO_PROFILE_RELEASE_LTO", "false", "STACK_PROFILE_OVERRIDE_UNREVIEWED")):
            with self.assertRaisesRegex(MODULE.StackCheckError, reason):
                MODULE.check_build_environment({name: value})
        MODULE.check_build_environment({"RUSTFLAGS": "-D warnings"})
        MODULE.check_build_environment({"CARGO_INCREMENTAL": "0"})
        for name, value in (("CARGO_INCREMENTAL", "1"), ("CARGO_BUILD_RUSTC", "/custom/compiler")):
            with self.assertRaises(MODULE.StackCheckError):
                MODULE.check_build_environment({name: value})
        for name in ("RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTC_BOOTSTRAP",
                     "CARGO_INCREMENTAL", "CARGO_BUILD_INCREMENTAL", "CARGO_RESOLVER_LOCKFILE_PATH",
                     "CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"):
            with self.assertRaises(MODULE.StackCheckError):
                MODULE.check_build_environment({name: "unreviewed"})

    def test_hidden_cargo_configuration_cannot_change_the_build(self) -> None:
        MODULE.check_cargo_config({"net": {"offline": True}, "build": {"jobs": 2}})
        for config in ({"source": {"mirror": {"directory": "/private/source"}}},
                       {"patch": {"crates-io": {}}}, {"paths": ["/private/source"]},
                       {"env": {"RUSTFLAGS": "-C opt-level=0"}},
                       {"target": {"cfg(unix)": {"rustflags": ["-C", "lto=false"]}}},
                       {"build": {"rustc-wrapper": "/private/compiler"}},
                       {"unstable": {"build-std": ["core"]}}):
            with self.assertRaises(MODULE.StackCheckError):
                MODULE.check_cargo_config(config)

    def test_malformed_cargo_configuration_has_a_fixed_reason(self) -> None:
        for key in ("source", "target", "env"):
            with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_CARGO_CONFIGURATION_INVALID"):
                MODULE.check_cargo_config({key: []})

    def test_probe_cannot_change_registry_versions_or_checksums(self) -> None:
        registry = {"name": "zeroize", "version": "1.9.2", "source": MODULE.REGISTRY,
                    "checksum": "ab" * 32}
        production = {"package": [registry]}
        probe = {"package": [copy.deepcopy(registry)] + [
            {"name": name, "version": "0.0.0"} for name in (
                "sensitive-stack-probe", "reallyme-crypto-core", "reallyme-crypto-proto")]}
        MODULE.check_probe_lock(probe, production)
        for field, value in (("version", "1.9.3"), ("checksum", "cd" * 32)):
            changed = copy.deepcopy(probe)
            changed["package"][0][field] = value
            with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_PROBE_GRAPH_CHANGED"):
                MODULE.check_probe_lock(changed, production)
        changed = copy.deepcopy(probe)
        changed["package"][0].pop("source")
        with self.assertRaises(MODULE.StackCheckError):
            MODULE.check_probe_lock(changed, production)

    def test_retained_boundaries_are_accepted(self) -> None:
        MODULE.inspect_ir(fixture())

    def test_unwind_cleanup_is_checked_on_both_edges(self) -> None:
        original = ("  call void @sensitive_stack6invoke_0()\n"
                    "  call void @RetiredStack_curve()\n  ret void")
        unwind = ("entry:\n  invoke void @sensitive_stack6invoke_0()\n"
                  "    to label %normal unwind label %failed\n"
                  "normal:\n  call void @RetiredStack_curve()\n  ret void\n"
                  "failed:\n  call void @RetiredStack_curve()\n  resume { ptr, i32 } undef")
        MODULE.inspect_ir(fixture().replace(original, unwind))
        for broken in (unwind.replace("failed:\n  call void @RetiredStack_curve()", "failed:"),
                       unwind.replace("normal:\n  call void @RetiredStack_curve()", "normal:")):
            with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_CLEANUP_CONTROL_FLOW_INVALID"):
                MODULE.inspect_ir(fixture().replace(original, broken))

    def test_multiple_codegen_units_keep_distinct_attributes(self) -> None:
        modules = ["attributes #0 = { noinline }\ndefine void @a() #0 {\nret void\n}",
                   "attributes #0 = { nounwind }\ndefine void @b() #0 {\nret void\n}"]
        merged = MODULE.merge_ir_modules(modules)
        self.assertIn("@a() #0", merged)
        self.assertIn("@b() #1", merged)
        self.assertIn("attributes #1 = { nounwind }", merged)

    def test_wasm_uses_the_larger_curve_budget(self) -> None:
        MODULE.inspect_ir(fixture().replace("65536", "196608"), curve_bytes=196_608)
        with self.assertRaises(MODULE.StackCheckError):
            MODULE.inspect_ir(fixture(), curve_bytes=196_608)

    def test_inlined_computation_is_rejected(self) -> None:
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_COMPUTATION_INLINED"):
            MODULE.inspect_ir(fixture().replace("noinline nounwind", "nounwind"))

    def test_clearing_before_computation_is_rejected(self) -> None:
        source = fixture().replace(
            "  call void @sensitive_stack6invoke_0()\n  call void @RetiredStack_curve()",
            "  call void @RetiredStack_curve()\n  call void @sensitive_stack6invoke_0()",
        )
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_CLEANUP_PRECEDES_COMPUTATION"):
            MODULE.inspect_ir(source)

    def test_missing_clearing_write_is_rejected(self) -> None:
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_SCRUB_DESTINATION_INVALID"):
            MODULE.inspect_ir(fixture().replace("i8 0, i64 65536", "i8 1, i64 65536"))

    def test_destructor_cannot_restore_bytes_after_clearing(self) -> None:
        source = fixture().replace(
            "call void @zeroize_stack_curve()\n  ret void",
            "call void @zeroize_stack_curve()\n  store i8 1, ptr %retired\n  ret void",
        )
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_DESTRUCTOR_INSTRUCTIONS_UNREVIEWED"):
            MODULE.inspect_ir(source)

    def test_conditional_cleanup_bypass_is_rejected(self) -> None:
        source = fixture().replace(
            "  call void @sensitive_stack6invoke_0()\n  call void @RetiredStack_curve()\n  ret void",
            "  call void @sensitive_stack6invoke_0()\n"
            "  br i1 %condition, label %cleanup, label %bypass\n"
            "cleanup:\n  call void @RetiredStack_curve()\n  ret void\n"
            "bypass:\n  ret void",
        )
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_CLEANUP_CONTROL_FLOW_INVALID"):
            MODULE.inspect_ir(source)

    def test_indirect_boundary_calls_are_rejected(self) -> None:
        source = fixture().replace(
            "  call void @sensitive_stack6invoke_0()",
            "  call void %unreviewed()\n  call void @sensitive_stack6invoke_0()",
        )
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_BOUNDARY_CALL_UNREVIEWED"):
            MODULE.inspect_ir(source)

    def test_indirect_boundary_call_is_rejected(self) -> None:
        source = fixture().replace(
            "  call void @sensitive_stack6invoke_0()",
            "  call void %callback()\n  call void @sensitive_stack6invoke_0()")
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_BOUNDARY_CALL_UNREVIEWED"):
            MODULE.inspect_ir(source)

    def test_clearing_a_different_buffer_is_rejected(self) -> None:
        source = fixture().replace(
            "ptr %buffer, i8 0, i64 65536", "ptr %unrelated, i8 0, i64 65536",
        )
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_SCRUB_DESTINATION_INVALID"):
            MODULE.inspect_ir(source)

    def test_register_only_barrier_is_rejected(self) -> None:
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_BARRIER_MEMORY_EFFECT_MISSING"):
            MODULE.inspect_ir(fixture().replace('r,~{memory}', 'r'))

    def test_overwriting_cleared_bytes_is_rejected(self) -> None:
        source = fixture().replace("  call void asm sideeffect", "  store i8 1, ptr %buffer\n  call void asm sideeffect")
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_SCRUB_OVERWRITTEN"):
            MODULE.inspect_ir(source)

    def test_missing_optimization_barrier_is_rejected(self) -> None:
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_SCRUB_REMOVED"):
            MODULE.inspect_ir(fixture().replace("asm sideeffect", "asm"))

    def test_serializer_bypassing_boundary_is_rejected(self) -> None:
        source = fixture().replace(
            "define void @p192be() #0 {\n  call void @sensitive_stack10with_stack_0()",
            "define void @p192be() #0 {\n  call void @unprotected_serializer()",
        )
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_ENCODER_BYPASSES_BOUNDARY"):
            MODULE.inspect_ir(source)

    def test_kem_cannot_use_smaller_clearing_budget(self) -> None:
        source = fixture().replace(
            "call void @RetiredStack_kem()", "call void @RetiredStack_curve()",
        )
        with self.assertRaisesRegex(MODULE.StackCheckError, "STACK_SCRUB_COVERAGE_INVALID"):
            MODULE.inspect_ir(source)


if __name__ == "__main__":
    unittest.main()
