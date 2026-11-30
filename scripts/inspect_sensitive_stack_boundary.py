# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Prove computation boundaries and the exact stack/register cleanup sequence."""

from __future__ import annotations

import re

from sensitive_stack_error import StackCheckError, require
from inspect_sensitive_registers import inspect_register_leaves
from parse_sensitive_calls import SYMBOL, arguments, operand
from sensitive_stack_inventory import FIELD_ENCODERS, CLEARING_BYTES, OPERATION_ROOTS, NATIVE_OPERATION_ROOTS

def inspect_ir(text: str, *, curve_bytes: int = 65_536, field_probe: bool = True,
               target: str | None = None) -> dict[str, int]:
    """Check the frame boundary and clearing sequence, not application depth."""
    register_leaves = inspect_register_leaves(text, target) if target is not None else set()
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
                                or ("RetiredRegisters6detect" in name and not computed and not cleared)
                                or (cleared and (name.startswith("llvm.memcpy.")
                                                 or "panic_in_cleanup" in name)),
                                "STACK_BOUNDARY_CALL_UNREVIEWED")
                if invoked:
                    require(index + 2 == len(lines), "STACK_CLEANUP_CONTROL_FLOW_INVALID")
                    edges = re.fullmatch(r"to label %([-\w.$]+) unwind label %([-\w.$]+)",
                                         lines[index + 1])
                    require(edges is not None, "STACK_CLEANUP_CONTROL_FLOW_INVALID")
                    if edges is not None:
                        # Without LTO, callers conservatively retain an unwind
                        # edge for Drop. Below we prove that exact destructor
                        # contains only memset/barrier and a stackless C leaf;
                        # none can raise a Rust exception. Do not treat its
                        # unreachable result-owner cleanup as another backend.
                        targets = edges.groups()[:1] if called and "RetiredStack" in called[0] else edges.groups()
                        for target in targets:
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
                if re.fullmatch(r"cleanupret from %[-\w.$]+ unwind to caller", line):
                    # Windows EH funclets leave through cleanupret rather than
                    # Itanium resume. The same completed-computation/cleanup
                    # state is required before unwinding into the caller.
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
    # LLVM may merge identical computations, for example generic HPKE contexts
    # whose AEAD code does not depend on the KDF, so several boundary frames can
    # share one computation. Each frame must still call exactly one computation
    # (checked below); here, every computation must be called by a frame, and
    # no other function or global may name it, so none can run unbounded.
    require(len(frames) >= len(invokes), "STACK_BOUNDARY_COUNT_INVALID")
    require(invokes <= {name for _header, body in frames.values() for name in calls(body)},
            "STACK_BOUNDARY_COUNT_INVALID")
    # Function bodies are indented; unindented lines are globals, aliases,
    # declarations and labels, and their references are checked as well.
    outside = "\n".join(
        [line for line in text.splitlines()
         if not line.startswith("define ") and not line.startswith((" ", "\t"))]
        + [body for name, (_header, body) in functions.items() if name not in frames])
    require(invokes.isdisjoint(re.findall(r"@([-\w.$]+)", outside)),
            "STACK_COMPUTATION_ESCAPES_BOUNDARY")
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
            register_calls = [name for name in calls(functions[destructor][1]) if name in register_leaves]
            if len(instructions) == 4 and len(register_calls) == 1:
                # Stateful selectors read only the CPU mode saved before the
                # backend ran. No secret-bearing memory is read after clearing.
                loaded = re.fullmatch(rf'(%{SYMBOL}) = load i8, ptr (%{SYMBOL}), align 1(?:, ![\w.-]+ !\d+)*',
                                      instructions[1])
                parameters = arguments(functions[destructor][0])
                selected = arguments(instructions[2])
                require(loaded is not None and len(parameters) == 1
                        and operand(parameters[0]) == loaded[2]
                        and len(selected) == 1 and operand(selected[0]) == loaded[1]
                        and '14clear_selected' in register_calls[0],
                        'STACK_DESTRUCTOR_MODE_LOAD_UNREVIEWED')
                instructions = instructions[:1] + instructions[2:]
            require(len(instructions) == (3 if register_calls else 2)
                    and calls(instructions[0]) == scrubs
                    and (not register_calls or calls(instructions[1]) == register_calls)
                    and instructions[-1] == "ret void"
                    and (target is None or target.startswith("wasm32-") or len(register_calls) == 1),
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
    if not field_probe:
        roots = OPERATION_ROOTS | (NATIVE_OPERATION_ROOTS if target is None or not target.startswith("wasm32-") else set())
        for root in roots:
            require(root in functions, "STACK_OPERATION_MISSING")
            pending, visited, protected = [root], set(), False
            while pending:
                name = pending.pop()
                if name in visited:
                    continue
                visited.add(name)
                if name in budgets:
                    protected = True
                elif name in functions:
                    pending.extend(calls(functions[name][1]))
            require(protected, "STACK_OPERATION_BYPASSES_BOUNDARY")
    return computations
