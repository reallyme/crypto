# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Collect every compiled dependency when a consumer builds without LTO."""

from pathlib import Path
import re

from collect_sensitive_stack_modules import CollectedModules, MachineModule, collect_modules
from inspect_sensitive_archive_modules import toolchain_modules
from sensitive_stack_error import require

NON_LTO_PROFILES = frozenset(('consumer', 'consumer-overflow'))


def compiled_modules(output: Path) -> list[MachineModule]:
    files, assembly = sorted(output.rglob('*.ll')), sorted(output.rglob('*.s'))
    require(bool(files) and len(files) <= 4096,
            'STACK_OPERATION_ARTIFACT_INVALID')
    expected = {file.with_suffix('.s') for file in files}
    # autocfg removes its temporary IR after probing rustc. Those assembly
    # outputs are compiler capability checks, rather than linked library CGUs.
    require(all(machine in expected or machine.parent.name == 'out'
                and re.fullmatch(r'autocfg_[0-9a-f]+_\d+\.s', machine.name)
                for machine in assembly), 'STACK_OPERATION_ARTIFACT_INVALID')
    modules = []
    for file in files:
        machine = file.with_suffix('.s')
        require(machine.is_file(), 'STACK_OPERATION_ARTIFACT_INVALID')
        modules.append(MachineModule(file.read_text(), machine.read_text()))
    return modules


def operation_artifacts(output: Path, target: str, profile: str,
                        compiler: str, scratch: Path) -> CollectedModules:
    files = sorted(output.rglob('*.ll'))
    assembly = sorted(output.rglob('*.s'))
    require(bool(files), 'STACK_OPERATION_ARTIFACT_INVALID')
    if profile not in NON_LTO_PROFILES:
        require(len(files) == 1 and len(assembly) == 1, 'STACK_OPERATION_ARTIFACT_INVALID')
        require(files[0].with_suffix('.s') == assembly[0], 'STACK_OPERATION_ARTIFACT_INVALID')
        return CollectedModules(files[0].read_text(), assembly[0].read_text(), frozenset())
    require(target.startswith(('aarch64-', 'x86_64-')) and not target.startswith('wasm'),
            'STACK_DEPTH_PROFILE_UNSUPPORTED')
    modules = compiled_modules(output)
    from verify_sensitive_linked_symbols import verify_linked_symbols
    verify_linked_symbols(modules, output, target, compiler)
    # Use the original distributed objects and embedded IR. Recompiling std
    # with consumer flags would change the very machine frames being measured.
    modules.extend(toolchain_modules(compiler, target, scratch / 'toolchain'))
    return collect_modules(modules, target)
