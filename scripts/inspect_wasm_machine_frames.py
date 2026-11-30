# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Read fixed linear-stack frames from the pinned compiler after frame layout."""

from __future__ import annotations

import re
from dataclasses import dataclass

from sensitive_stack_error import StackCheckError, require

REGISTER = r"(?:%[\w.]+|\$[\w.]+)"


def frame_size(body: str) -> int:
    require(re.search(r"^bb\.0\b", body, re.M) is not None, "STACK_WASM_MACHINE_FORMAT_INVALID")
    require("variable sized" not in body.lower(), "STACK_DYNAMIC_ALLOCATION_UNBOUNDED")
    constants: dict[str, int] = {}
    offsets: dict[str, tuple[int, int]] = {}
    frozen_constants: dict[str, int] = {}
    frozen_offsets: dict[str, tuple[int, int]] = {}
    dependencies: dict[str, frozenset[str]] = {}
    prologue_registers: set[str] = set()
    entry_block = True
    prologue = False
    finished = False
    stack_reads = 0
    maximum = 0
    object_extent = 0

    def finish() -> None:
        nonlocal finished, frozen_constants, frozen_offsets
        finished = True
        frozen_constants = {name: value for name, value in constants.items() if name in prologue_registers}
        frozen_offsets = {name: value for name, value in offsets.items() if name in prologue_registers}

    for line in body.splitlines():
        if line.lstrip().startswith("fi#"):
            # LLVM retains bookkeeping for eliminated slots. They have no
            # location or storage; live slots still need their complete range
            # inside the independently decoded physical SP reservation.
            if re.fullmatch(r"\s*fi#\d+: dead\s*", line):
                continue
            # MachineFrameInfo::print suppresses a non-fixed object's location
            # when SPOffset == -1. A live one-byte slot at incoming SP-1 thus
            # has no printed location. Count it; do not call it eliminated.
            if re.fullmatch(r"\s*fi#\d+: size=1, align=1\s*", line):
                object_extent = max(object_extent, 1)
                continue
            size = re.search(r"size=(\d+), align=(\d+)", line)
            location = re.search(r"at location \[SP(?:([+-])(\d+))?\]", line)
            require(size is not None and location is not None, "STACK_WASM_FRAME_OBJECT_UNREVIEWED")
            if location is not None and location[1] == "-":
                object_extent = max(object_extent, int(location[2]))
        block = re.match(r"bb\.(\d+)\b", line)
        if block and block[1] != "0":
            entry_block = False
            if prologue and not finished:
                finish()
            constants, offsets = dict(frozen_constants), dict(frozen_offsets)
        definition = re.match(rf"\s*({REGISTER})(?::\w+)? = (.*)", line)
        write = re.match(rf"\s*GLOBAL_SET_I32 &__stack_pointer, ({REGISTER})(?::\w+)?(?:,|$)", line)
        if write:
            value = offsets.get(write[1])
            require(value is not None and value[1] <= 0, "STACK_WASM_ALLOCATION_UNREVIEWED")
            if finished:
                require(value == (0, 0), "STACK_WASM_ALLOCATION_UNREVIEWED")
            else:
                require(prologue, "STACK_WASM_ALLOCATION_UNREVIEWED")
                finish()
            continue
        if definition is None:
            require(re.search(r"implicit-def(?: dead)? \$sp32\b", line) is None,
                    "STACK_WASM_ALLOCATION_UNREVIEWED")
            continue
        register, expression = definition.groups()
        immediate = re.match(r"CONST_I32 (-?\d+)(?:,|$)", expression)
        copied = re.match(rf"COPY(?:_I32)? (?:killed |renamable )?({REGISTER})(?::\w+)?(?:,|$)", expression)
        operation = re.match(rf"(?:(?:nuw|nsw|exact) )*(ADD_I32|SUB_I32|AND_I32) "
                             rf"(?:killed )?({REGISTER})(?::\w+)?, (?:killed )?({REGISTER})(?::\w+)?(?:,|$)",
                             expression)
        read = expression.startswith("GLOBAL_GET_I32 &__stack_pointer")
        physical = register in {"$sp32", "$fp32"}
        # The pinned backend inserts a fixed prologue before the original body.
        # After that prologue, only its frozen base/size facts cross blocks.
        # Arbitrary loop-carried or branch-local definitions never inherit a
        # fact merely because another basic block used the same register name.
        candidate = read or (prologue and not finished and (
            immediate is not None or copied is not None or physical))
        if prologue and not finished and not candidate:
            finish()
        if finished:
            require(not physical, "STACK_WASM_ALLOCATION_UNREVIEWED")
            require(register not in frozen_constants and register not in frozen_offsets,
                    "STACK_WASM_PROLOGUE_FACT_REDEFINED")
        new_constant = None
        new_offset = None
        sources: tuple[str, ...] = ()
        if immediate:
            new_constant = int(immediate[1])
        elif read:
            stack_reads += 1
            require(stack_reads == 1 and entry_block and not finished,
                    "STACK_WASM_ALLOCATION_UNREVIEWED")
            prologue = True
            new_offset = (0, 0)
        elif copied and copied[1] in offsets:
            new_offset = offsets[copied[1]]
            sources = (copied[1],)
        elif operation:
            opcode, left, right = operation.groups()
            if opcode in {"ADD_I32", "AND_I32"} and left not in offsets and right in offsets:
                left, right = right, left
            if left in offsets and right in constants:
                sources = (left, right)
                low, high = offsets[left]
                amount = constants[right]
                if opcode == "AND_I32":
                    alignment = -amount
                    require(alignment > 0 and alignment & (alignment - 1) == 0,
                            "STACK_WASM_ALIGNMENT_UNREVIEWED")
                    if alignment <= 16 and low == high:
                        low = high = low & amount
                    else:
                        low -= alignment - 1
                else:
                    amount = amount if opcode == "ADD_I32" else -amount
                    low, high = low + amount, high + amount
                new_offset = low, high
        # Evaluate using the pre-assignment environment, then kill BOTH old
        # facts. Machine virtual registers are not necessarily in SSA form.
        constants.pop(register, None)
        offsets.pop(register, None)
        if new_constant is not None:
            constants[register] = new_constant
        if new_offset is not None:
            offsets[register] = new_offset
        dependencies[register] = frozenset({register}).union(
            *(dependencies.get(source, frozenset({source})) for source in sources))
        if physical:
            require(entry_block and new_offset is not None and new_offset[1] <= 0,
                    "STACK_WASM_ALLOCATION_UNREVIEWED")
            prologue_registers.update(dependencies[register])
            if new_offset is not None and register == "$sp32":
                maximum = max(maximum, -new_offset[0])
    require(object_extent <= maximum, "STACK_WASM_FRAME_OBJECT_OUTSIDE_BOUND")
    return maximum


@dataclass(frozen=True)
class MachineReport:
    frames: dict[str, int | str]
    calls: dict[str, frozenset[str]]
    indirect: frozenset[str]


def read_machine_report(report: str) -> MachineReport:
    frames: dict[str, int | str] = {}
    calls: dict[str, frozenset[str]] = {}
    indirect: set[str] = set()
    pattern = re.compile(r"^# Machine code for function ([-\w.$]+):[^\n]*\n(.*?)"
                         r"^# End machine code for function \1\.\s*$", re.M | re.S)
    for name, body in pattern.findall(report):
        # Assembly and archive emission can assign different virtual registers.
        # Validate EVERY finalized body, keep the largest bound and union its
        # machine callees. An invalid alternative can never be hidden by an
        # earlier smaller/valid report for the same function.
        try:
            size: int | str = frame_size(body)
        except StackCheckError as error:
            size = str(error)
        previous = frames.get(name, 0)
        frames[name] = max(previous, size) if isinstance(previous, int) and isinstance(size, int) else (
            previous if isinstance(previous, str) else size)
        targets = set(calls.get(name, frozenset()))
        for line in body.splitlines():
            call = re.match(r"\s*(?:%[\w.]+(?::\w+)? = )?(CALL\w*|RETURN_CALL\w*) (.*)", line)
            if call is None:
                continue
            if 'INDIRECT' in call[1]:
                indirect.add(name)
            else:
                target = re.match(r"[@&]([-\w.$]+)(?:,|$)", call[2])
                require(target is not None, "STACK_WASM_MACHINE_CALL_UNREVIEWED")
                if target is not None:
                    targets.add(target[1])
        calls[name] = frozenset(targets)
    require(bool(frames), "STACK_WASM_MACHINE_FRAMES_MISSING")
    return MachineReport(frames, calls, frozenset(indirect))


def read_machine_frames(report: str) -> dict[str, int | str]:
    return read_machine_report(report).frames
