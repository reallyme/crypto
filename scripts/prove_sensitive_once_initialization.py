# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Prove phase-specific callback reads from a reused Once initializer union."""

from __future__ import annotations

import re

from resolve_sensitive_stack_calls import SYMBOL, OPERAND, packed_fields, operand

def wasm_once_table_overwrite(callbacks, location: tuple[str, str, int], writer: str,
                              copy: str, length: int, *, reader: tuple[str, str] | None = None) -> bool:
    """Prove WASM Once's initializer is read before its monotone overwrite.

    LazyLock reuses its initializer slot for the completed table. Treating
    arbitrary table bytes as callback addresses is incorrect, but ignoring
    mutable storage is also unsafe. Require the single-threaded Once state
    machine and its write ordering; unfamiliar implementations fail closed.
    """
    from prove_sensitive_stack_cleanup import blocks, requires_block, requires_edge

    source = callbacks.contexts.get(writer, writer)
    if (callbacks.pointer_bytes != 4 or location[0] or location[2] != 0
            or "3std3sys4sync4once10no_threads" not in source or "4Once4call" not in source):
        return False
    body = callbacks.functions[writer][1]
    body_blocks, edges = blocks(body)
    copies = [name for name, lines in body_blocks.items() if copy.strip() in lines]
    if len(copies) != 1:
        return False
    site = copies[0]
    lines = body_blocks[site]
    before, after = lines[:lines.index(copy.strip())], lines[lines.index(copy.strip()) + 1:]
    indirect = [line for line in before if re.search(rf"\bcall\b[^@]*%{SYMBOL}\(", line)]
    if len(indirect) != 1:
        return False
    callback = re.search(rf"%{SYMBOL}(?=\()", indirect[0])
    loaded = re.fullmatch(rf"load ptr, ptr ({OPERAND})(?:,.*)?",
                          callbacks.values[writer].get(callback[0], "") if callback else "")
    if loaded is None or callbacks.pointer(writer, loaded[1]) != frozenset({location}):
        return False
    if reader is not None and (callbacks.contexts.get(reader[0], reader[0]) != source
                               or callback is None or reader[1] != callback[0]):
        return False
    # A proof about this pre-overwrite callback must never bless another
    # load from the same union after it contains completed table bytes.
    for value, expression in callbacks.values[writer].items():
        other = re.fullmatch(rf"load ptr, ptr ({OPERAND})(?:,.*)?", expression)
        if other and value != callback[0] and location in (callbacks.pointer(writer, other[1]) or ()):
            return False
    tag_address = rf"getelementptr(?: inbounds| nuw| nusw)* \(i8, ptr @{re.escape(location[1])}, i32 (\d+)\)"
    tag_load = re.search(rf"(%{SYMBOL}) = load i8, ptr ({tag_address})", body)
    if tag_load is None or int(tag_load[3]) < length:
        return False
    address = tag_load[2]
    tag_offset = int(tag_load[3])
    switch = re.search(rf"switch i8 {re.escape(tag_load[1])}, label %({SYMBOL}) \[([^]]+)\]", body)
    if switch is None:
        return False
    cases = re.findall(rf"i8 (\d+), label %({SYMBOL})", switch[2])
    if len(cases) != 4 or {int(value) for value, _label in cases} != {0, 1, 2, 3}:
        return False
    targets = dict(cases)
    entry = next(iter(body_blocks))
    if targets['0'] != targets['1'] or not requires_edge(body_blocks, edges, site, entry, targets['0']):
        return False
    running = [name for name, instructions in body_blocks.items()
               if any(line.startswith(f"store i8 2, ptr {address}") for line in instructions)]
    if len(running) != 1 or not requires_block(body_blocks, edges, site, running[0]):
        return False
    if not any(line.startswith(f"store i8 3, ptr {address}") for line in after):
        return False
    # No completion path may re-enter the callback block in this invocation.
    pending, seen = list(edges[site]), set()
    while pending:
        name = pending.pop()
        if name == site or name not in body_blocks:
            return False
        if name not in seen:
            seen.add(name)
            pending.extend(edges[name])
    permitted = set()
    # Direct tag writes must belong to this same state machine and never
    # reset completion to an initializer-bearing state on a later call.
    for name in callbacks.writer_functions:
        _header, candidate = callbacks.functions[name]
        for line in candidate.splitlines():
            stripped = line.strip()
            if not stripped.startswith("store "):
                continue
            if address in line:
                if callbacks.contexts.get(name, name) != source or re.match(
                        rf"\s*store i8 [23], ptr {re.escape(address)}(?:,|$)", line) is None:
                    return False
                permitted.add((name, stripped))
                continue
            fields = packed_fields(stripped[len("store "):])
            if fields is None or len(fields) < 2:
                return False
            destination = operand(fields[1])
            points = callbacks.pointer(name, destination) if destination is not None else None
            for frame, base, offset in points or ():
                if frame or base != location[1]:
                    continue
                integer = re.fullmatch(r"i(\d+) ([^ ]+)", fields[0])
                size = (int(integer[1]) + 7) // 8 if integer else None
                if offset > tag_offset or size is not None and offset + size <= tag_offset:
                    continue
                if (callbacks.contexts.get(name, name) != source or offset != tag_offset
                        or integer is None or integer[1] != "8" or integer[2] not in {"2", "3"}):
                    return False
                permitted.add((name, stripped))
    # The monotone tag proof covers every mutation family and transitive
    # writable call, not only syntactic integer stores to the tag itself.
    ignored = frozenset(permitted)
    tag_location = ("", location[1], tag_offset)
    for writer in callbacks.writer_functions:
        if "@" + location[1] not in callbacks.functions[writer][1]:
            continue
        writes = callbacks.cell_stores(tag_location, writer, frozenset(), ignored_writes=ignored)
        if writes is None or writes:
            return False
    return True
