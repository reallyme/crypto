# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bound optimized Rust arithmetic paths, including lazy table callbacks.

The bound covers frames that can contain backend arithmetic/serialization
scratch, including generic standard-library code. Entropy and narrowly
identified thread-management services are runtime leaves, not claimed to be
erased. This is supplementary stack cleanup, not register or heap cleanup.
"""

from __future__ import annotations

import re
from pathlib import Path
import subprocess

from sensitive_stack_error import StackCheckError, require
from resolve_sensitive_stack_calls import ClosedCallbacks
from prove_sensitive_stack_cleanup import blocks, null_error_cleanup

PLATFORM_LEAVES = frozenset(("malloc", "calloc", "realloc", "free", "memcpy", "memmove",
                            "memset", "memcmp", "bcmp", "bzero", "__bzero", "posix_memalign", "__errno_location", "__error",
                            "syscall", "getauxval", "getrandom", "getentropy", "__errno", "dlsym", "dlopen",
                            "CCRandomGenerateBytes", "_tlv_atexit", "pthread_threadid_np",
                            "sysctlbyname", "dispatch_semaphore_wait", "dispatch_semaphore_signal"))
SYMBOL = r"[-\w.$]+"
NATIVE_CALL_HEADROOM_BYTES = 32
SYSV_RED_ZONE_BYTES = 128


def origin(symbol: str) -> str:
    match = re.search(r"C(?:s[0-9A-Za-z]+_)?(\d+)", symbol)
    if match is None:
        return "external"
    start = match.end() + (1 if symbol[match.end():].startswith("_") else 0)
    return symbol[start:start + int(match[1])]


def definitions(text: str) -> tuple[dict[str, tuple[str, str]], dict[str, str]]:
    functions = {}
    for header, body in re.findall(r"^(define [^\n]*)\n(.*?)^}", text, re.M | re.S):
        symbol = re.search(rf"@({SYMBOL})\(", header)
        require(symbol is not None, "STACK_DEPTH_SYMBOL_INVALID")
        if symbol is not None:
            require(symbol[1] not in functions, "STACK_DEPTH_DUPLICATE_FUNCTION")
            functions[symbol[1]] = (header, body)
    attributes = dict(re.findall(r"^attributes #(\d+) = \{([^\n]*)\}", text, re.M))
    return functions, attributes


def signature(line: str) -> tuple:
    callee = re.search(rf"[@%]({SYMBOL})\(", line)
    require(callee is not None, "STACK_INDIRECT_SIGNATURE_INVALID")
    if callee is None:
        raise StackCheckError("STACK_INDIRECT_SIGNATURE_INVALID")
    prefix, rest = line[:callee.start()], line[callee.end():]
    depth, start, pieces = 0, 0, []
    for index, character in enumerate(rest):
        if character == ")" and depth == 0:
            pieces.append(rest[start:index])
            break
        if character in "([{":
            depth += 1
        elif character in ")]}":
            depth -= 1
        elif character == "," and depth == 0:
            pieces.append(rest[start:index])
            start = index + 1
    else:
        raise StackCheckError("STACK_INDIRECT_SIGNATURE_INVALID")
    result = re.findall(r"\b(void|i\d+|ptr)\b", prefix)
    require(bool(result), "STACK_INDIRECT_SIGNATURE_INVALID")
    parameters = []
    for piece in pieces:
        if not piece.strip():
            continue
        sret = re.search(r"sret\(([^)]+)\)", piece)
        parameters.append((piece.strip().split()[0], sret[1] if sret else ""))
    return result[-1], tuple(parameters), "fastcc" in prefix


def direct_calls(body: str) -> set[str]:
    calls = set()
    for line in body.splitlines():
        if line.lstrip().startswith(";") or "asm " in line:
            continue
        match = re.search(rf"\b(?:call|invoke)\b[^\n@]*@({SYMBOL})\(", line)
        if match:
            calls.add(match[1])
    return calls


def packed_values(text: str) -> list[str]:
    values = []
    start, depth = 0, 0
    quoted = False
    for index, character in enumerate(text):
        if character == '"':
            quoted = not quoted
        elif not quoted:
            if character in "([{":
                depth += 1
            elif character in ")]}":
                depth -= 1
            elif character == "," and depth == 0:
                values.append(text[start:index])
                start = index + 1
    require(not quoted and depth == 0, "STACK_VTABLE_LAYOUT_UNREVIEWED")
    return values + [text[start:]]


def address_targets(text: str, functions: dict, pointer_bytes: int,
                    reachable: set[str], no_return: set[str]) -> tuple[dict, dict]:
    globals_by_name = {}
    for line in text.splitlines():
        match = re.match(rf"@({SYMBOL}) =", line)
        if match:
            globals_by_name[match[1]] = line
    references = set()
    for name in reachable:
        for line in functions[name][1].splitlines():
            if line.lstrip().startswith(";"):
                continue
            callees = direct_calls(line)
            if callees & no_return:
                continue
            references.update(set(re.findall(rf"@({SYMBOL})", line)) - callees)
    pending = list(references)
    visited = set()
    while pending:
        name = pending.pop()
        if name in visited:
            continue
        visited.add(name)
        if name in globals_by_name:
            nested = set(re.findall(rf"@({SYMBOL})", globals_by_name[name])) - {name}
            references.update(nested)
            pending.extend(nested - visited)
    slots: dict[int, set[str]] = {}
    for line in text.splitlines():
        if line.startswith(("define ", "!")) or line.lstrip().startswith(";"):
            continue
        if re.search(r"\b(?:call|invoke)\b", line):
            continue
        global_name = re.match(rf"@({SYMBOL}) =", line)
        if global_name is None or global_name[1] not in references or "constant <{" not in line:
            continue
        values = line.split("}> <{", 1)
        if len(values) != 2:
            continue
        offset = 0
        for value in packed_values(values[1].split("}>", 1)[0]):
            pointer = re.match(rf"\s*ptr (?:@({SYMBOL})|null|inttoptr \([^)]*\))", value)
            array = re.match(r"\s*\[(\d+) x i8\]", value)
            require(pointer is not None or array is not None, "STACK_VTABLE_LAYOUT_UNREVIEWED")
            if pointer:
                if pointer[1] in functions:
                    slots.setdefault(offset, set()).add(pointer[1])
                offset += pointer_bytes
            elif array:
                offset += int(array[1])
    targets: dict[tuple, set[str]] = {}
    for name in references & functions.keys():
        targets.setdefault(signature(functions[name][0]), set()).add(name)
    return targets, slots


def entropy_pointer(value: str, definitions: dict[str, str], visited: frozenset[str] = frozenset()) -> bool:
    if value in visited or value not in definitions:
        return False
    expression = definitions[value]
    if expression.startswith("load atomic ptr") or re.search(r"\bcall\b", expression):
        symbol = re.search(rf"@({SYMBOL})", expression)
        return symbol is not None and origin(symbol[1]) == "getrandom"
    if expression.startswith("phi ptr"):
        inputs = re.findall(rf"\[ (%{SYMBOL}), %", expression)
        return bool(inputs) and all(entropy_pointer(item, definitions, visited | {value}) for item in inputs)
    return False


def call_graph(text: str, functions: dict, attributes: dict, pointer_bytes: int,
               roots: set[str]) -> tuple[dict, set]:
    no_return = {name for name, (header, _body) in functions.items()
                 if any("noreturn" in attributes.get(group, "").split()
                        for group in re.findall(r"#(\d+)", header))}
    direct = {name: direct_calls(body) - no_return for name, (_header, body) in functions.items()}
    reachable = set(roots)
    edges = {name: set(children) for name, children in direct.items()}
    # Only addresses reachable from these entrypoints may supply a callback.
    # In particular, panic-hook vtables cannot masquerade as Once callbacks on
    # ordinary arithmetic paths merely because their ABIs happen to match.
    while True:
        pending = list(reachable)
        while pending:
            name = pending.pop()
            for child in edges[name] & functions.keys() - reachable:
                reachable.add(child)
                pending.append(child)
        targets, slots = address_targets(text, functions, pointer_bytes, reachable, no_return)
        unresolved = set()
        changed = False
        for name in sorted(reachable):
            body = functions[name][1]
            values = dict(re.findall(rf"^\s*(%{SYMBOL}) = ([^\n]+)", body, re.M))
            for line in body.splitlines():
                match = re.search(rf"\b(?:call|invoke)\b[^\n@]*?(%{SYMBOL})\(", line)
                if match is None or "asm " in line:
                    continue
                kind = signature(line)
                candidates = targets.get(kind, set())
                load = values.get(match[1], "")
                pointer = re.search(rf"load (?:atomic )?ptr, ptr (%{SYMBOL})", load)
                gep = values.get(pointer[1], "") if pointer else load
                offset = re.search(r"getelementptr .*i8, ptr [^,]+, i(?:32|64) (\d+)", gep)
                slot = int(offset[1]) if offset else 0
                if not any(sret for _base, sret in kind[1]) and slot in slots:
                    candidates = candidates & slots[slot]
                if not candidates and not entropy_pointer(match[1], values):
                    unresolved.add(name)
                additions = candidates - no_return - edges[name]
                if additions:
                    edges[name].update(additions)
                    changed = True
        if not changed:
            break
    # Once erases its callback type. Keep distinct caller contexts so a thread
    # ID initializer cannot recursively dispatch a curve-table initializer.
    once = {name for name in reachable if origin(name) == "std" and "4Once4call" in name}
    contexts = {}
    for caller in sorted(reachable):
        dispatched = once & edges[caller] - {caller}
        if not dispatched:
            continue
        selected, context_slots = address_targets(text, functions, pointer_bytes, {caller}, no_return)
        for callee in dispatched:
            if callee == caller:
                continue
            context = callee + "$context$" + str(len(contexts))
            functions[context] = functions[callee]
            contexts[context] = callee
            outgoing = set(direct[callee])
            outgoing.discard(callee)
            if callee in direct[callee]:
                outgoing.add(context)
            body = functions[callee][1]
            for line in body.splitlines():
                if re.search(rf"\b(?:call|invoke)\b[^\n@]*?%{SYMBOL}\(", line):
                    candidates = selected.get(signature(line), set())
                    if not candidates:
                        unresolved.add(context)
                    outgoing.update(candidates - no_return)
            edges[context] = outgoing
            edges[caller].remove(callee)
            edges[caller].add(context)
    return edges, unresolved, contexts


def assembly_functions(text: str, functions: dict, target: str) -> dict[str, str]:
    bodies: dict[str, list[str]] = {}
    name = None
    for line in text.splitlines():
        label = re.fullmatch(rf"({SYMBOL}):", line)
        symbol = label[1] if label else None
        if symbol is not None and "apple" in target and symbol.startswith("_"):
            symbol = symbol[1:]
        if symbol in functions:
            name = symbol
            bodies[name] = []
        elif name is not None:
            bodies[name].append(line)
    return {name: "\n".join(lines) for name, lines in bodies.items()}


def assembly_frames(text: str, functions: dict, target: str) -> tuple[dict[str, int], dict[str, str]]:
    bodies = assembly_functions(text, functions, target)
    frames = {}
    for name, body in bodies.items():
        lines = body.splitlines()
        if target.startswith("wasm32-"):
            frames[name] = wasm_stack_frame(body)
            # Every LLVM alloca must be fixed-sized; dynamic adjustments need
            # a new model instead of quietly assigning the function zero bytes.
            require(not re.search(r"alloca [^\n]*, i(?:32|64) %", functions[name][1]),
                    "STACK_DYNAMIC_ALLOCATION_UNBOUNDED")
        elif target.startswith("aarch64-"):
            reserve = 0
            probes = re.findall(r"sub\s+(x\d+), sp, #(\d+), lsl #12", body)
            for register, pages in probes:
                require(re.search(rf"cmp\s+sp, {register}\s*\n\s*b.ne", body) is not None,
                        "STACK_PROBE_LOOP_UNREVIEWED")
                require(int(pages) >= 1, "STACK_PROBE_LOOP_UNREVIEWED")
                reserve += (int(pages) - 1) << 12
            for line in lines:
                adjustment = re.search(r"\bsub\s+sp, sp, #(\d+)(?:, lsl #(\d+))?", line)
                if adjustment:
                    size = int(adjustment[1]) << int(adjustment[2] or 0)
                    # The initial loop iteration is counted here; its remaining
                    # iterations were added above. Other adjustments still count.
                    reserve += size
                else:
                    require(re.search(r"\bsub\s+sp,", line) is None,
                            "STACK_DYNAMIC_ALLOCATION_UNBOUNDED")
                preindexed = re.search(r"\[sp, #-(\d+)\]!", line)
                if preindexed:
                    reserve += int(preindexed[1])
            frames[name] = reserve
        else:
            # Apple x86 uses the same downward stack and red zone as SysV.
            reserve = SYSV_RED_ZONE_BYTES
            probes = re.findall(r"movq\s+%rsp, (%(?:r\d+|rax))\s*\n\s*subq\s+\$(\d+), \1", body)
            for register, total in probes:
                require(int(total) >= 4096 and int(total) % 4096 == 0
                        and re.search(rf"cmpq\s+{re.escape(register)}, %rsp\s*\n\s*jne", body) is not None,
                        "STACK_PROBE_LOOP_UNREVIEWED")
                reserve += int(total) - 4096
            for line in lines:
                if re.search(r"\bpushq\s", line):
                    reserve += 8
                adjustment = re.search(r"\bsubq\s+\$(\d+), %rsp", line)
                if adjustment:
                    reserve += int(adjustment[1])
                else:
                    require(re.search(r"\bsubq\s+[^,]+, %rsp", line) is None,
                            "STACK_DYNAMIC_ALLOCATION_UNBOUNDED")
                alignment = re.search(r"\bandq\s+\$-(\d+), %rsp", line)
                if alignment:
                    reserve += int(alignment[1]) - 1
            frames[name] = reserve
    return frames, bodies


def wasm_stack_frame(body: str) -> int:
    # WASM leaf functions can keep scratch below a saved linear-stack pointer
    # without updating the global. Track fixed offsets through saved locals;
    # the pointer's load and subtraction need not be adjacent instructions.
    lines = [line.strip() for line in body.splitlines()
             if line.strip() and not line.lstrip().startswith((".", "#"))]
    require(sum(bool(re.fullmatch(r"global.get\s+__stack_pointer", line))
                for line in lines) <= 1, "STACK_WASM_ALLOCATION_UNREVIEWED")
    locals_by_offset: dict[str, int] = {}
    maximum = 0

    def source(index: int) -> int | None:
        if index < 0:
            return None
        if re.fullmatch(r"global.get\s+__stack_pointer", lines[index]):
            return 0
        local = re.fullmatch(r"local.(?:get|tee)\s+(\d+)", lines[index])
        return locals_by_offset.get(local[1]) if local else None

    def expression(index: int) -> int | None:
        if index < 0:
            return None
        simple = source(index)
        if simple is not None:
            return simple
        if lines[index] not in {"i32.add", "i32.sub"} or index < 2:
            return None
        literal = re.fullmatch(r"i32.const\s+(-?\d+)", lines[index - 1])
        base = source(index - 2)
        if literal is None or base is None:
            return None
        value = int(literal[1])
        require(-(1 << 31) <= value < 1 << 32, "STACK_WASM_ALLOCATION_UNREVIEWED")
        value = value - (1 << 32) if value >= 1 << 31 else value
        return base + value if lines[index] == "i32.add" else base - value

    for index, line in enumerate(lines):
        assignment = re.fullmatch(r"local.(?:set|tee)\s+(\d+)", line)
        if assignment:
            value = expression(index - 1)
            if value is None:
                locals_by_offset.pop(assignment[1], None)
            else:
                locals_by_offset[assignment[1]] = value
                maximum = max(maximum, -value)
        if line in {"i32.add", "i32.sub"}:
            value = expression(index)
            if value is not None:
                maximum = max(maximum, -value)
            elif maximum == 0 and index >= 2 and source(index - 2) is not None:
                raise StackCheckError("STACK_WASM_ALLOCATION_UNREVIEWED")
        if re.fullmatch(r"global.set\s+__stack_pointer", line):
            value = expression(index - 1)
            require(value is not None and value <= 0, "STACK_WASM_ALLOCATION_UNREVIEWED")
            if value is not None:
                maximum = max(maximum, -value)
    return maximum


def inspect_depth(ir: str, assembly: str, target: str, budgets: dict[str, int], *,
                  elf_sizes: str | None = None,
                  helpers: dict[str, int] | None = None) -> tuple[int, int]:
    functions, attributes = definitions(ir)
    pointer_bytes = 4 if target.startswith(("wasm32-", "armv7-", "i686-")) else 8
    edges, unresolved, contexts = call_graph(ir, functions, attributes, pointer_bytes, set(budgets))
    callbacks = ClosedCallbacks(ir, functions, edges, contexts, pointer_bytes, signature)
    if elf_sizes is not None:
        frames = {name: int(size, 0) for names, size in re.findall(
            r"Functions: \[([^\n]*)\]\n\s+Size: (0x[0-9A-Fa-f]+|[0-9]+)", elf_sizes)
                  for name in names.split(", ")}
        bodies = assembly_functions(assembly, functions, target)
        # Frame metadata describes fixed allocation, while realignment can
        # consume additional bytes depending on the incoming stack address.
        # Charge the complete possible alignment gap instead of assuming that
        # the caller happened to arrive at the stronger boundary.
        for name, body in bodies.items():
            gaps = re.findall(r"\band[lq]\s+\$-(\d+), %(?:r|e)sp", body)
            if name in frames:
                frames[name] += sum(int(alignment) - 1 for alignment in gaps)
    else:
        frames, bodies = assembly_frames(assembly, functions, target)
    for context, source in contexts.items():
        if source in frames:
            frames[context] = frames[source]
        if source in bodies:
            bodies[context] = bodies[source]
    for name in functions:
        if "$context$" in name:
            original = name.split("$context$", 1)[0]
            if original in frames:
                frames[name] = frames[original]
            if original in bodies:
                bodies[name] = bodies[original]
    cleanup = {name for name in functions if any(marker in name for marker in
               ("zeroize_stack", "RetiredStack"))}
    # A generic std/core function can contain inlined backend arithmetic. Its
    # defining crate is not evidence that its frame is free of field scratch.
    # Entropy acquisition remains an explicit runtime leaf; do not infer other
    # exclusions merely from crate names, formatting or destructor symbols.
    def runtime_leaf(name: str) -> bool:
        # This nongeneric std entrypoint only obtains the current thread. It
        # cannot contain a monomorphized field callback. Its own Once-based
        # thread-ID initialization must not be confused with a curve's Once
        # initializer; those are separate runtime state machines.
        thread_identity = (origin(name) == "std" and "6thread7current" in name
                           and name.endswith(("7current", "18current_or_unnamed")))
        # Arc<ThreadInner, System> only releases the runtime's thread handle
        # and parker. ThreadInner is nongeneric and cannot hold a curve or a
        # caller-supplied allocator. Other Arc/Drop instances remain modeled.
        thread_handle = (origin(name) == "alloc" and "3std6thread6thread5Inner" in name
                         and "5alloc6System" in name)
        return origin(name) == "getrandom" or thread_identity or thread_handle

    relevant = {name for name in functions if name not in cleanup and not runtime_leaf(name)}
    no_return = {name for name, (header, _body) in functions.items()
                 if any("noreturn" in attributes.get(group, "").split()
                        for group in re.findall(r"#(\d+)", header))}
    pending, cache = set(), {}

    def depth(name: str) -> int:
        if name in cache:
            return cache[name]
        require(name not in pending, "STACK_RECURSION_UNBOUNDED")
        require(name in frames, "STACK_FRAME_SIZE_MISSING")
        require(not re.search(r"alloca [^\n]*, i(?:32|64) %", functions[name][1]),
                "STACK_DYNAMIC_ALLOCATION_UNBOUNDED")
        allocation_blocks, _edges = blocks(functions[name][1])
        require(not any("alloca " in line for label, lines in allocation_blocks.items()
                        if label != next(iter(allocation_blocks)) for line in lines),
                "STACK_DYNAMIC_ALLOCATION_UNBOUNDED")
        # External calls must be known platform services or compiler intrinsics.
        for child in edges[name] - functions.keys():
            require(child.startswith("llvm.") or child in PLATFORM_LEAVES
                    or origin(child) in {"getrandom", "wasm_bindgen", "__rustc"},
                    "STACK_EXTERNAL_BACKEND_UNREVIEWED")
        require(not assembly.strip() or name in bodies, "STACK_MACHINE_BODY_MISSING")
        children = {child for child in edges[name]
                    if contexts.get(child, child) in direct_calls(functions[name][1])}
        for raw in functions[name][1].splitlines():
            line = raw.split(";", 1)[0].strip()
            opcode = re.match(rf"(?:%{SYMBOL} = )?(?:(?:tail|musttail|notail) )?(?:call|invoke)\b", line)
            if opcode is None:
                continue
            called = re.search(rf"\b(?:call|invoke)\b[^\n@]*?(%{SYMBOL})\(", line)
            if called is not None:
                if entropy_pointer(called[1], callbacks.values[name]):
                    continue
                if null_error_cleanup(functions[name][0], functions[name][1], line,
                                      functions, pointer_bytes):
                    continue
                require(callbacks.closed(name, called[1]), "STACK_INDIRECT_SOURCE_UNPROVEN")
                targets = callbacks.pointer(name, called[1])
                if targets is not None:
                    compatible = {child for _frame, child, _offset in targets
                                  if signature(functions[child][0]) == signature(line)}
                    require(bool(compatible), "STACK_INDIRECT_ABI_UNREVIEWED")
                    children.update(compatible - no_return)
            elif "asm " not in line and not direct_calls(line):
                raise StackCheckError("STACK_CALL_TARGET_UNREVIEWED")
        # Code generation can introduce calls absent from the Rust IR.
        helper_depth = 0
        for line in bodies.get(name, "").splitlines():
            call = re.match(r"^[ \t]*(?:blx?|callq|calll|call|jmpq?|b)[ \t]+([-\w.$]+)", line)
            if call is None:
                continue
            child = call[1]
            if "apple" in target and child.startswith("_"):
                child = child[1:]
            if child in functions:
                if child not in no_return:
                    replacements = {item for item in edges[name] if contexts.get(item) == child}
                    children.update(replacements or {child})
                continue
            if child.startswith((".L", "LBB")) or re.fullmatch(r"r\d+", child):
                continue
            if helpers is not None and child in helpers:
                helper_depth = max(helper_depth, helpers[child])
                continue
            require(child in PLATFORM_LEAVES or child.startswith("_Unwind_")
                    or child == "__gnu_unwind_frame"
                    or re.fullmatch(r"__aeabi_mem(?:cpy|move|set|clr)(?:4|8)?", child) is not None
                    or origin(child) in {"getrandom", "wasm_bindgen", "__rustc"},
                    "STACK_MACHINE_HELPER_UNREVIEWED")
        pending.add(name)
        maximum = helper_depth
        for child in children & relevant:
            maximum = max(maximum, depth(child))
        pending.remove(name)
        # ELF frame metadata can exclude the SysV x86-64 red zone. Reserve it
        # conservatively for every modeled frame, including leaf functions
        # whose stack pointer never moves. The Apple assembly model already
        # includes this allowance. Native edges also need call/alignment room.
        headroom = 0 if target.startswith("wasm32-") else NATIVE_CALL_HEADROOM_BYTES
        if elf_sizes is not None and target.startswith("x86_64-"):
            headroom += SYSV_RED_ZONE_BYTES
        result = frames[name] + maximum + headroom
        cache[name] = result
        return result

    require(bool(budgets) and set(budgets) <= functions.keys(), "STACK_DEPTH_ROOT_MISSING")
    maximum = 0
    for name, budget in budgets.items():
        used = depth(name)
        require(used <= budget, "STACK_CLEARING_BUDGET_EXCEEDED")
        maximum = max(maximum, used)
    return len(budgets), maximum


def elf_stack_sizes(archive: Path, compiler: str) -> str:
    sysroot = subprocess.check_output([compiler, "--print", "sysroot"], text=True).strip()
    host = subprocess.check_output([compiler, "-vV"], text=True)
    match = re.search(r"^host: ([-\w]+)$", host, re.M)
    require(match is not None, "STACK_LLVM_HOST_UNAVAILABLE")
    if match is None:
        raise StackCheckError("STACK_LLVM_HOST_UNAVAILABLE")
    executable = Path(sysroot) / "lib/rustlib" / match[1] / "bin/llvm-readobj"
    require(executable.is_file(), "STACK_LLVM_TOOLS_UNAVAILABLE")
    return subprocess.check_output([str(executable), "--stack-sizes", str(archive)], text=True)


def inspect_wasm_multiply(disassembly: str) -> int:
    """The compiler's 128-bit helper must use locals and the caller's output."""
    require(len(re.findall(r"<__multi3>:", disassembly)) == 1, "STACK_BUILTIN_MISSING")
    instructions = re.findall(r"^\s*[0-9a-f]+:\s+([\w.]+)", disassembly, re.M)
    allowed = {"local.get", "local.set", "local.tee", "i64.const", "i64.and", "i64.mul",
               "i64.shr_u", "i64.add", "i64.shl", "i64.or", "i64.lt_u",
               "i64.extend_i32_u", "i64.store", "end"}
    require(bool(instructions) and set(instructions) <= allowed, "STACK_BUILTIN_UNREVIEWED")
    require(instructions.count("i64.store") == 2, "STACK_BUILTIN_UNREVIEWED")
    # No global stack pointer, indirect call or fresh memory is used. The two
    # stores write the result to its caller-owned representation.
    return 0


def wasm_compiler_helpers(archive: Path, compiler: str) -> dict[str, int]:
    sysroot = subprocess.check_output([compiler, "--print", "sysroot"], text=True).strip()
    host = subprocess.check_output([compiler, "-vV"], text=True)
    match = re.search(r"^host: ([-\w]+)$", host, re.M)
    require(match is not None, "STACK_LLVM_HOST_UNAVAILABLE")
    if match is None:
        raise StackCheckError("STACK_LLVM_HOST_UNAVAILABLE")
    directory = Path(sysroot) / "lib/rustlib" / match[1] / "bin"
    symbols = subprocess.check_output([str(directory / "llvm-nm"), "--defined-only",
                                       "--print-file-name", str(archive)], text=True,
                                      stderr=subprocess.DEVNULL)
    members = re.findall(r":([^:\n]+):\s+[0-9a-f]+\s+[TW]\s+__multi3$", symbols, re.M)
    require(len(members) == 1 and re.fullmatch(r"[\w.-]+\.o", members[0]) is not None,
            "STACK_BUILTIN_MISSING")
    object_file = archive.parent / "stack-multiply-inspection.o"
    try:
        object_file.write_bytes(subprocess.check_output(
            [str(directory / "llvm-ar"), "p", str(archive), members[0]]))
        assembly = subprocess.check_output([str(directory / "llvm-objdump"),
                                           "--disassemble-symbols=__multi3", "--no-show-raw-insn",
                                           str(object_file)], text=True)
        return {"__multi3": inspect_wasm_multiply(assembly)}
    finally:
        object_file.unlink(missing_ok=True)
