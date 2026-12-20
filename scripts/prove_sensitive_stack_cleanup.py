# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Prove unreachable boxed-error cleanup from a constructor's return states."""

from __future__ import annotations

import re

from resolve_sensitive_stack_calls import SYMBOL, arguments, has_attribute, operand, packed_fields


def store_destination(line: str) -> str | None:
    if not line.startswith("store "):
        return None
    fields = packed_fields(line[len("store "):])
    return operand(fields[1]) if fields is not None and len(fields) >= 2 else None


def blocks(body: str) -> tuple[dict[str, list[str]], dict[str, set[str]]]:
    result: dict[str, list[str]] = {}
    current = "entry"
    for raw in body.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        label = re.fullmatch(rf"({SYMBOL}):", line)
        if label:
            current = label[1]
        else:
            result.setdefault(current, []).append(line)
    edges = {name: set(re.findall(rf"label %({SYMBOL})", "\n".join(lines)))
             for name, lines in result.items()}
    return result, edges


def requires_edge(body_blocks: dict, edges: dict, destination: str,
                  source: str, required: str) -> bool:
    pending = [next(iter(body_blocks))]
    visited = set()
    while pending:
        name = pending.pop()
        if name == destination:
            return False
        if name in visited or name not in body_blocks:
            continue
        visited.add(name)
        pending.extend(child for child in edges[name]
                       if (name, child) != (source, required))
    return True


def requires_block(body_blocks: dict, edges: dict, destination: str, required: str) -> bool:
    pending, visited = [next(iter(body_blocks))], set()
    while pending:
        name = pending.pop()
        if name == required or name in visited:
            continue
        if name == destination:
            return False
        if name not in body_blocks:
            return False
        visited.add(name)
        pending.extend(edges[name])
    return True


def offsets(body: str, base: str) -> dict[str, int]:
    result = {base: 0}
    for _ in range(len(body.splitlines())):
        changed = False
        for value, parent, offset in re.findall(
                rf"^\s*(%{SYMBOL}) = getelementptr(?: inbounds| nuw| nusw)* i8, ptr (%{SYMBOL}), i(?:32|64) (-?\d+)",
                body, re.M):
            if parent in result and value not in result:
                result[value] = result[parent] + int(offset)
                changed = True
        if not changed:
            break
    return result


def unresolved_aliases(body: str, positions: dict[str, int]) -> set[str]:
    unknown = set()
    definitions = re.findall(rf"^\s*(%{SYMBOL}) = ([^\n]+)", body, re.M)
    while True:
        changed = False
        for value, expression in definitions:
            if value in positions or value in unknown or expression.startswith(("load ", "call ", "invoke ")):
                continue
            references = set(re.findall(rf"%{SYMBOL}", expression))
            if references & (positions.keys() | unknown):
                unknown.add(value)
                changed = True
        if not changed:
            return unknown


def register_only_select(line: str) -> bool:
    # These integer-only selections cannot mutate the result slot.
    # Check the complete template and constraints, including tied inputs.
    arm_mask = (r'i32 asm sideeffect "rsbs ${0}, ${1}, #0\0Asbcs ${0}, ${0}, ${0}", '
                r'"=r,r,~{cc}"')
    if re.fullmatch(rf"%{SYMBOL} = (?:tail )?call {re.escape(arm_mask)}"
                    rf"\(i32 %{SYMBOL}\) #\d+(?:, !noalias !\d+)?", line):
        return True
    x86 = (
        (64, r"xor ${0:q}, ${3:q}\0Acmovnz ${1:q}, ${5:q}"),
        (32, r"xor ${0:k}, ${3:k}\0Acmovnz ${1:k}, ${5:k}"),
        (16, r"xor ${0:w}, ${3:w}\0Acmovz ${1:k}, ${5:k}"),
    )
    arm64 = (
        (64, r"eor ${0:x}, ${2:x}, ${3:x}\0Acmp ${0:x}, 0\0Acsel ${1:x}, ${5:x}, ${6:x}, NE"),
        (16, r"eor ${0:w}, ${2:w}, ${3:w}\0Atst ${0:w}, 0xffff\0Acsel ${1:w}, ${5:w}, ${6:w}, EQ"),
    )
    for width, instructions in x86:
        template = f'{{ i{width}, i16 }} asm inteldialect "{instructions}", ' + (
            '"=&r,=r,0,r,1,r,~{dirflag},~{fpsr},~{flags}"')
        inputs = ", ".join(rf"i{bits} (?:%{SYMBOL}|-?\d+)" for bits in (width, width, 16, 16))
        if re.fullmatch(rf"%{SYMBOL} = (?:tail )?call {re.escape(template)}\({inputs}\) #\d+", line):
            return True
    for width, instructions in arm64:
        template = f'{{ i32, i16 }} asm "{instructions}", "=&r,=r,r,r,1,r,r,~{{cc}}"'
        inputs = ", ".join(rf"i{bits} (?:%{SYMBOL}|-?\d+)" for bits in (width, width, 16, 16, 16))
        if re.fullmatch(rf"%{SYMBOL} = (?:tail )?call {re.escape(template)}\({inputs}\) #\d+", line):
            return True
    return False


def null_error_returns(header: str, body: str, width: int) -> bool:
    """On every normal Err return, the optional boxed source must be null.

    Keep tag and payload together while walking every CFG edge. A success
    variant can reuse the same bytes for integers without proving anything
    about the error variant. Unknown writes invalidate the relevant facts.
    """
    params = arguments(header)
    base = operand(params[0]) if params else None
    if base is None:
        return False
    positions = offsets(body, base)
    uncertain = unresolved_aliases(body, positions)
    body_blocks, edges = blocks(body)
    pending = [(next(iter(body_blocks)), None, None, False)]
    visited = set()
    returned = False
    while pending:
        name, predecessor, tag, null = pending.pop()
        state = name, predecessor, tag, null
        if state in visited:
            continue
        if name not in body_blocks:
            return False
        visited.add(state)
        local_values = dict(re.findall(rf'^(%{SYMBOL}) = (.*)', '\n'.join(body_blocks[name]), re.M))
        for line in body_blocks[name]:
            store = re.match(rf"store (ptr|i\d+) ([^,]+), ptr (%{SYMBOL})(?:,|$)", line)
            written = store_destination(line)
            if written in positions.keys() | uncertain and store is None:
                return False
            if store and store[1] == "ptr" and store[2] in positions.keys() | uncertain:
                return False
            if store and store[3] in uncertain:
                return False
            if "asm " in line:
                if register_only_select(line):
                    continue
                # The portable selection backend uses a compiler barrier on a
                # local integer. Require an empty instruction stream and an
                # independent scratch allocation, never the result pointer.
                barrier = re.fullmatch(
                    rf'call void asm sideeffect "", "r,~\{{memory\}}"\(ptr nonnull (%{SYMBOL})\)'
                    r' #\d+(?:, !noalias !\d+)?', line)
                if barrier and re.search(
                        rf"^\s*{re.escape(barrier[1])} = alloca \[(?:4|8) x i8\], align (?:4|8)$",
                        body, re.M):
                    continue
                return False
            if "atomicrmw " in line or "cmpxchg " in line:
                return False
            if re.search(rf"\b(?:call|invoke)\b[^\n@]*?(%{SYMBOL})\(", line):
                return False
            if store and store[3] in positions:
                start = positions[store[3]]
                size = width if store[1] == "ptr" else (int(store[1][1:]) + 7) // 8
                if start < width and start + size > 0:
                    tag = None
                    if start == 0 and size == width:
                        if store[2] in {'0', '1'}:
                            tag = int(store[2])
                        else:
                            phi = re.fullmatch(rf'phi i{width * 8} (.*?)(?:, ![\w.-]+ !\d+)*',
                                               local_values.get(store[2], ''))
                            if phi is not None:
                                selected = [int(value) for value, source in re.findall(
                                    rf'\[\s*([01])\s*,\s*%({SYMBOL})\s*\]', phi[1])
                                    if source == predecessor]
                                if len(selected) == 1:
                                    tag = selected[0]
                if start < 2 * width and start + size > width:
                    null = start == width and size == width and store[2] in {"null", "0"}
            call = re.search(rf"\b(?:call|invoke)\b[^@]*@({SYMBOL})\(", line)
            if call:
                args = arguments(line)
                if call[1].startswith("llvm.lifetime."):
                    continue
                if call[1].startswith(("llvm.memcpy.", "llvm.memmove.", "llvm.memset.")) and len(args) >= 3:
                    destination = operand(args[0])
                    if destination in uncertain:
                        return False
                    size = re.fullmatch(r"i(?:32|64) (\d+)", args[2])
                    if destination in positions:
                        start = positions[destination]
                        if size is None or start < width and start + int(size[1]) > 0:
                            tag = None
                        if size is None or start < 2 * width and start + int(size[1]) > width:
                            null = False
                else:
                    # A call receiving the output prefix could mutate either
                    # field. Later explicit stores may establish new facts.
                    for arg in args:
                        destination = operand(arg)
                        if arg.startswith("ptr ") and destination in uncertain:
                            return False
                        if destination in positions and positions[destination] < 2 * width and not has_attribute(arg, "readonly"):
                            tag, null = None, False
            if line.startswith("ret "):
                returned = True
                # A null source excludes the erased drop call regardless
                # of a discriminant whose scalar value stayed opaque. Only
                # a proven success tag can make a non-null payload safe.
                if tag != 0 and not null:
                    return False
        pending.extend((child, name, tag, null) for child in edges[name])
    return returned


def slot_null_before(body: str, base: str, width: int, site: str) -> bool:
    """Follow every path to the use, retaining only proven complete null stores."""
    positions = offsets(body, base)
    uncertain = unresolved_aliases(body, positions)
    body_blocks, edges = blocks(body)
    pending, visited = [(next(iter(body_blocks)), False)], set()
    reached = False
    while pending:
        name, null = pending.pop()
        if (name, null) in visited:
            continue
        if name not in body_blocks:
            return False
        visited.add((name, null))
        for line in body_blocks[name]:
            if line == site.strip():
                reached = True
                if not null:
                    return False
                break
            store = re.match(rf"store (ptr|i\d+) ([^,]+), ptr (%{SYMBOL})(?:,|$)", line)
            if store and store[3] in uncertain:
                return False
            if store and store[3] in positions:
                start = positions[store[3]]
                size = width if store[1] == "ptr" else (int(store[1][1:]) + 7) // 8
                if start < 2 * width and start + size > width:
                    null = start == width and size == width and store[2] in {"null", "0"}
            written = store_destination(line)
            if written in positions.keys() | uncertain and store is None:
                null = False
            if "asm " in line or "atomicrmw " in line or "cmpxchg " in line:
                null = False
            call = re.search(rf"\b(?:call|invoke)\b[^@]*@({SYMBOL})\(", line)
            if call is None and re.search(rf"\b(?:call|invoke)\b[^\n@]*?(%{SYMBOL})\(", line):
                if any(arg.startswith("ptr ") and not has_attribute(arg, "readonly")
                       and operand(arg) in positions.keys() | uncertain for arg in arguments(line)):
                    null = False
            if call and not call[1].startswith("llvm.lifetime."):
                args = arguments(line)
                if call[1].startswith(("llvm.memcpy.", "llvm.memmove.", "llvm.memset.")) and len(args) >= 3:
                    destination = operand(args[0])
                    size = re.fullmatch(r"i(?:32|64) (\d+)", args[2])
                    if destination in uncertain:
                        return False
                    if destination in positions:
                        start = positions[destination]
                        if size is None or start < 2 * width and start + int(size[1]) > width:
                            null = False
                elif any(arg.startswith("ptr ") and not has_attribute(arg, "readonly")
                         and operand(arg) in positions.keys() | uncertain for arg in args):
                    null = False
        else:
            pending.extend((child, null) for child in edges[name])
    return reached


def null_error_cleanup(header: str, body: str, line: str, functions: dict, width: int) -> bool:
    args = arguments(line)
    if len(args) != 1 or not args[0].startswith("ptr "):
        return False
    data = operand(args[0])
    values = dict(re.findall(rf"^\s*(%{SYMBOL}) = ([^\n]+)", body, re.M))
    loaded = re.match(rf"load ptr, ptr (%{SYMBOL})(?:,|$)", values.get(data, ""))
    slot = re.match(rf"getelementptr(?: inbounds| nuw| nusw)* i8, ptr (%{SYMBOL}), i(?:32|64) {width}(?:,|$)",
                    values.get(loaded[1], "") if loaded else "")
    if slot is None or not values.get(slot[1], "").startswith("alloca "):
        return False
    base = slot[1]
    body_blocks, edges = blocks(body)
    sites = [name for name, lines in body_blocks.items() if line.strip() in lines]
    if len(sites) != 1:
        return False
    site = sites[0]
    nonnull = False
    error = False
    for name, lines in body_blocks.items():
        branch = re.search(rf"br i1 (%{SYMBOL}), label %({SYMBOL}), label %({SYMBOL})", "\n".join(lines))
        if branch is None:
            continue
        condition = values.get(branch[1], "")
        comparison = re.match(rf"icmp (eq|ne) ptr {re.escape(data)}, null", condition)
        if comparison:
            nonnull = nonnull or requires_edge(body_blocks, edges, site, name,
                                               branch[3] if comparison[1] == "eq" else branch[2])
        trunc = re.match(rf"trunc(?: nuw| nsw)* i(?:32|64) (%{SYMBOL}) to i1", condition)
        tag = values.get(trunc[1], "") if trunc else ""
        if re.match(rf"load i(?:32|64), ptr {re.escape(base)}(?:,|$)", tag):
            error = error or requires_edge(body_blocks, edges, site, name, branch[2])
    if not nonnull:
        return False
    if slot_null_before(body, base, width, line):
        return True
    if not error:
        return False
    positions = offsets(body, base)
    uncertain = unresolved_aliases(body, positions)
    constructors = []
    for name, lines in body_blocks.items():
        for instruction in lines:
            written = store_destination(instruction)
            if written in uncertain or written in positions and positions[written] < 2 * width:
                return False
            call = re.search(rf"\b(?:call|invoke)\b[^@]*@({SYMBOL})\(", instruction)
            if call is None and re.search(rf"\b(?:call|invoke)\b[^\n@]*?(%{SYMBOL})\(", instruction):
                if any(operand(arg) in positions.keys() | uncertain for arg in arguments(instruction)):
                    return False
            if call is None or call[1].startswith("llvm.lifetime."):
                continue
            params = arguments(instruction)
            # LLVM memory-copy intrinsics never write through their source.
            # An inlined success path may read the Result payload without
            # repeating a readonly attribute at this particular call site.
            if call[1].startswith(('llvm.memcpy.', 'llvm.memmove.')) and params:
                params = params[:1]
            writable = [(index, operand(arg)) for index, arg in enumerate(params)
                        if arg.startswith("ptr ") and not has_attribute(arg, "readonly")
                        and (operand(arg) in uncertain or operand(arg) in positions
                             and positions[operand(arg)] < 2 * width)]
            if not writable:
                continue
            if writable != [(0, base)]:
                return False
            if call[1] not in functions:
                return False
            declared = arguments(functions[call[1]][0])
            if not declared or not has_attribute(declared[0], "noalias") or not has_attribute(declared[0], "captures(none)"):
                return False
            if not requires_block(body_blocks, edges, site, name):
                return False
            if name == site and lines.index(instruction) >= lines.index(line.strip()):
                return False
            if "invoke " in instruction:
                index = lines.index(instruction)
                if index + 1 >= len(lines):
                    return False
                normal = re.search(rf"to label %({SYMBOL})", lines[index + 1])
                if normal is None or not requires_edge(body_blocks, edges, site, name, normal[1]):
                    return False
            constructors.append(call[1])
    return len(constructors) == 1 and null_error_returns(*functions[constructors[0]], width)
