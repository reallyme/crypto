# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bound optimized Rust arithmetic paths, including lazy table callbacks.

The bound covers frames that can contain backend arithmetic/serialization
scratch, including standard-library code. Entropy acquisition and external
platform services remain explicit runtime boundaries outside this frame bound.
"""

from __future__ import annotations

import re
from pathlib import Path
import subprocess

from sensitive_stack_error import StackCheckError, require
from resolve_sensitive_stack_calls import ClosedCallbacks
from prove_sensitive_stack_cleanup import blocks, null_error_cleanup
from inspect_sensitive_registers import check_register_banks
from sensitive_stack_symbols import origin
from parse_sensitive_signatures import signature
from inspect_sensitive_native_frames import (
    SYSV_RED_ZONE_BYTES, assembly_functions, assembly_frames, validate_stack_writes, wasm_stack_frame,
)

PLATFORM_LEAVES = frozenset(("malloc", "calloc", "realloc", "free", "memcpy", "memmove",
                            "memset", "memcmp", "bcmp", "bzero", "__bzero", "posix_memalign", "__errno_location", "__error",
                            "syscall", "write", "getauxval", "getrandom", "getentropy", "__errno", "dlsym", "dlopen",
                            "CCRandomGenerateBytes", "_tlv_atexit", "pthread_threadid_np",
                            "GetProcessHeap", "HeapAlloc", "HeapReAlloc", "HeapFree",
                            "ProcessPrng", "GetLastError",
                            "WaitOnAddress", "WakeByAddressSingle", "WakeByAddressAll",
                            "_Unwind_GetIPInfo", "_Unwind_GetLanguageSpecificData", "_Unwind_GetRegionStart",
                            "_Unwind_GetTextRelBase", "_Unwind_GetDataRelBase", "_Unwind_SetGR", "_Unwind_SetIP",
                            "_Unwind_VRS_Get", "_Unwind_VRS_Set",
                            "__CxxFrameHandler3", "__gnu_unwind_frame",
                            "sysctlbyname", "dispatch_semaphore_create", "dispatch_release",
                            "dispatch_semaphore_wait", "dispatch_semaphore_signal"))
ANDROID_CPU_PROPERTY_LOOKUP = "__system_property_get"
SYMBOL = r"[-\w.$]+"
NATIVE_CALL_HEADROOM_BYTES = 32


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
                    reachable: set[str], no_return: set[str], *,
                    globals_by_name: dict[str, str] | None = None) -> tuple[dict, dict]:
    if globals_by_name is None:
        globals_by_name = {name: line for line in text.splitlines()
                           if (match := re.match(rf"@({SYMBOL}) =", line))
                           for name in (match[1],)}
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
    for global_name in references & globals_by_name.keys():
        line = globals_by_name[global_name]
        if "constant <{" not in line:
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
    if expression.startswith("load atomic ptr") or re.search(r"\b(?:call|invoke)\b", expression):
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
    globals_by_name = {name: line for line in text.splitlines()
                       if (match := re.match(rf"@({SYMBOL}) =", line))
                       for name in (match[1],)}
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
        targets, slots = address_targets(text, functions, pointer_bytes, reachable, no_return,
                                        globals_by_name=globals_by_name)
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
        selected, context_slots = address_targets(text, functions, pointer_bytes, {caller}, no_return,
                                                  globals_by_name=globals_by_name)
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






def inspect_depth(ir: str, assembly: str, target: str, budgets: dict[str, int], *,
                  elf_sizes: str | None = None,
                  helpers: dict[str, int] | None = None,
                  wasm_frames: dict[str, int | str] | None = None,
                  wasm_calls: dict[str, frozenset[str]] | None = None,
                  wasm_indirect: frozenset[str] = frozenset(), reviewed_sources=None,
                  synthetic_frames: frozenset[str] = frozenset(), reviewed_toolchain=None) -> tuple[int, int]:
    functions, attributes = definitions(ir)
    pointer_bytes = 4 if target.startswith(("wasm32-", "armv7-", "i686-")) else 8
    edges, unresolved, contexts = call_graph(ir, functions, attributes, pointer_bytes, set(budgets))
    callbacks = ClosedCallbacks(ir, functions, edges, contexts, pointer_bytes, signature,
                                roots=set(budgets), reviewed_sources=reviewed_sources,
                                reviewed_toolchain=reviewed_toolchain)
    from prove_sensitive_thread_once import fresh_thread_once_calls
    impossible_calls = fresh_thread_once_calls(callbacks, reviewed_toolchain)
    from contextualize_sensitive_destructors import contextualize_destructors
    contextualize_destructors(callbacks)
    if target.startswith("wasm32-"):
        require(wasm_frames is not None, "STACK_WASM_MACHINE_FRAMES_MISSING")
        frames = {name: value for name, value in (wasm_frames or {}).items() if isinstance(value, int)}
        bodies = assembly_functions(assembly, functions, target)
    elif elf_sizes is not None:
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
                if target.startswith('armv7-'):
                    from prove_sensitive_arm_frames import fixed_register_restores
                    _restores, gap = fixed_register_restores(body)
                    frames[name] += gap
    else:
        frames, bodies = assembly_frames(assembly, functions, target)
    require(synthetic_frames <= functions.keys(), 'STACK_SYNTHETIC_FRAME_INVALID')
    for name in synthetic_frames:
        # Only the collector's abstract linker-choice dispatchers have no
        # machine frame. Every selectable implementation keeps its real frame.
        require(name not in bodies and '$variant$' not in name
                and re.match(r'\s*switch i32 undef, label %choice0 \[', functions[name][1]) is not None
                and all(child.startswith(name + '$variant$') for child in direct_calls(functions[name][1])),
                'STACK_SYNTHETIC_FRAME_INVALID')
        require(all(re.fullmatch(r'(?:switch i32 undef, label %choice0 \[.*\]|choice\d+:|'
                                 r'(?:%choice\d+_result = )?call .+|ret .+)', line.strip())
                    for line in functions[name][1].splitlines() if line.strip()),
                'STACK_SYNTHETIC_FRAME_INVALID')
        frames[name], bodies[name] = 0, ''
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
    relevant = {name for name in functions if name not in cleanup and origin(name) != "getrandom"}
    no_return = {name for name, (header, _body) in functions.items()
                 if any("noreturn" in attributes.get(group, "").split()
                        for group in re.findall(r"#(\d+)", header))}
    # Scalar arguments are contextual to these entrypoints. Include every
    # conservative IR edge and every direct machine edge before narrowing the
    # caller set; a compiler-generated helper must not escape this inventory.
    scope, waiting = set(budgets), list(budgets)
    while waiting:
        name = waiting.pop()
        children = set(edges.get(name, ()))
        original = contexts.get(name, name).split("$context$", 1)[0]
        machine = set((wasm_calls or {}).get(original, ()))
        for line in bodies.get(name, '').splitlines():
            call = re.match(r"^[ \t]*(?:blx?|callq|calll|call|jmpq?|b)[ \t]+([-\w.$]+)", line, re.I)
            if call:
                child = call[1]
                machine.add(child[1:] if 'apple' in target and child.startswith('_') else child)
        for child in machine & functions.keys():
            replacements = {item for item in edges.get(name, ()) if contexts.get(item) == child}
            children.update(replacements or {child})
        for child in children & functions.keys() - no_return - scope:
            scope.add(child)
            waiting.append(child)
    from prune_sensitive_known_branches import ActivePaths
    callbacks.parameter_scope = frozenset(scope)
    active_paths = ActivePaths(callbacks, frozenset(scope))
    callbacks.active_paths = active_paths
    callbacks.cache.clear()
    callbacks.mutation_cache.clear()
    from prove_sensitive_stderr_errors import literal_stderr_cells
    active_paths.bits.noncustom_cells = literal_stderr_cells(callbacks, active_paths, reviewed_toolchain)
    active_paths.bits.cache.clear()
    active_paths.cache.clear()
    callbacks.cache.clear()
    callbacks.mutation_cache.clear()
    pending, cache = set(), {}

    def depth(name: str) -> int:
        if name in cache:
            return cache[name]
        require(name not in pending, "STACK_RECURSION_UNBOUNDED")
        if wasm_frames is not None:
            original = contexts.get(name, name).split("$context$", 1)[0]
            require(isinstance(wasm_frames.get(original), int), "STACK_WASM_FRAME_UNBOUNDED")
        require(name in frames, "STACK_FRAME_SIZE_MISSING")
        require(not re.search(r"alloca [^\n]*, i(?:32|64) %", functions[name][1]),
                "STACK_DYNAMIC_ALLOCATION_UNBOUNDED")
        allocation_blocks, _edges = blocks(functions[name][1])
        require(not any("alloca " in line for label, lines in allocation_blocks.items()
                        if label != next(iter(allocation_blocks)) for line in lines),
                "STACK_DYNAMIC_ALLOCATION_UNBOUNDED")
        active_body = active_paths.body(name)
        active_direct = direct_calls(active_body)
        # On Android arm64 cpufeatures reads the public ro.arch property into
        # a fixed Bionic property buffer to screen Exynos 9810 capability bits.
        android_cpu_property_lookup = (target == "aarch64-linux-android"
                                       and ANDROID_CPU_PROPERTY_LOOKUP in active_direct)
        # External calls must be known platform services or compiler intrinsics.
        for child in edges[name] - functions.keys():
            if child in direct_calls(functions[name][1]) and child not in active_direct:
                continue
            require(child.startswith("llvm.") or child in PLATFORM_LEAVES
                    or (android_cpu_property_lookup and child == ANDROID_CPU_PROPERTY_LOOKUP)
                    or origin(child) in {"getrandom", "wasm_bindgen", "__rustc"},
                    "STACK_EXTERNAL_BACKEND_UNREVIEWED")
        require(not assembly.strip() or name in bodies, "STACK_MACHINE_BODY_MISSING")
        check_register_banks(bodies.get(name, ""), target)
        validate_stack_writes(bodies.get(name, ""), target)
        children = {child for child in edges[name]
                    if child in active_direct or contexts.get(child, child) in active_direct}
        children = {child for child in children
                    if contexts.get(child, child) not in impossible_calls.get(name, frozenset())}
        personality = re.search(rf'\bpersonality ptr @({SYMBOL})(?: |$)', functions[name][0])
        if personality is not None:
            handler = personality[1]
            if handler == name:
                from inspect_sensitive_once_bodies import personality_matches
                # The pinned C-ABI personality catches an internal unwind only
                # to abort. That path cannot return to this cleanup boundary.
                groups = re.findall(r'#(\d+)', functions[name][0])
                require(any('nounwind' in attributes.get(group, '').split() for group in groups)
                        and personality_matches(callbacks, functions[name][0], required=True),
                        'STACK_PERSONALITY_RECURSION_UNREVIEWED')
            elif handler in functions:
                children.add(handler)
            else:
                require(handler in PLATFORM_LEAVES and handler not in callbacks.globals,
                        'STACK_PERSONALITY_BODY_MISSING')
        for raw in active_body.splitlines():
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
        original = contexts.get(name, name).split("$context$", 1)[0]
        if original in wasm_indirect:
            require(re.search(r"\b(?:call|invoke)\b[^\n@]*?%[-\w.$]+\(", functions[name][1]) is not None,
                    "STACK_WASM_MACHINE_INDIRECT_UNREVIEWED")
        for child in (wasm_calls or {}).get(original, frozenset()):
            if child in impossible_calls.get(name, frozenset()):
                continue
            if child in functions:
                if child not in no_return:
                    replacements = {item for item in edges[name] if contexts.get(item) == child}
                    children.update(replacements or {child})
            elif helpers is not None and child in helpers:
                helper_depth = max(helper_depth, helpers[child])
            else:
                require(child in PLATFORM_LEAVES or child.startswith("llvm.")
                        or origin(child) in {"getrandom", "wasm_bindgen", "__rustc"},
                        "STACK_MACHINE_HELPER_UNREVIEWED")
        for line in bodies.get(name, "").splitlines():
            call = re.match(r"^[ \t]*(?:blx?|callq|calll|call|jmpq?|b)[ \t]+([-\w.$]+)", line, re.I)
            if call is None:
                continue
            child = call[1]
            if "apple" in target and child.startswith("_"):
                child = child[1:]
            if child in impossible_calls.get(name, frozenset()):
                continue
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
            if "windows" in target and child == "__chkstk":
                require(re.search(r"movl\s+\$\d+, %eax\s*\n\s*callq\s+__chkstk\s*\n\s*subq\s+%rax, %rsp",
                                  bodies[name]) is not None, "STACK_PROBE_LOOP_UNREVIEWED")
                helper_depth = max(helper_depth, NATIVE_CALL_HEADROOM_BYTES)
                continue
            require(child in PLATFORM_LEAVES or child.startswith("_Unwind_")
                    or (android_cpu_property_lookup and child == ANDROID_CPU_PROPERTY_LOOKUP)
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
