# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Establish pointer provenance before bounding an indirect backend call."""

from __future__ import annotations

import re

SYMBOL = r"[-\w.$]+"
OPERAND = rf"(?:[@%]{SYMBOL}|null)"


def packed_fields(source: str) -> list[str] | None:
    quoted, depth, start, fields = False, 0, 0, []
    for index, character in enumerate(source):
        if character == '"':
            quoted = not quoted
        elif not quoted:
            if character in "([{":
                depth += 1
            elif character in ")]}":
                depth -= 1
            elif character == "," and depth == 0:
                fields.append(source[start:index].strip())
                start = index + 1
    return None if quoted or depth != 0 else fields + [source[start:].strip()]


def arguments(line: str) -> list[str]:
    match = re.search(rf"[@%]{SYMBOL}\(", line)
    if match is None:
        return []
    source = line[match.end():]
    depth, start, pieces = 0, 0, []
    for index, character in enumerate(source):
        if character == ")" and depth == 0:
            pieces.append(source[start:index])
            break
        if character in "([{":
            depth += 1
        elif character in ")]}":
            depth -= 1
        elif character == "," and depth == 0:
            pieces.append(source[start:index])
            start = index + 1
    else:
        return []
    return [piece.strip() for piece in pieces if piece.strip()]


def operand(source: str) -> str | None:
    match = re.search(rf"({OPERAND})\s*$", source)
    return match[1] if match else None


def has_attribute(source: str, attribute: str) -> bool:
    # Operand names are not attributes: %readonly must not turn a writable
    # argument into a proven read-only one.
    match = re.search(rf"{OPERAND}\s*$", source)
    prefix = source[:match.start()] if match else source
    return attribute in prefix.split()


class ClosedCallbacks:
    """Resolve fixed pointer cells; unknown inputs never become code addresses.

    ABI compatibility bounds possible internal targets only after the callable
    is shown to come from compiler-owned storage. A matching address elsewhere
    in the module cannot justify a caller-supplied function pointer.
    """

    def __init__(self, text: str, functions: dict, edges: dict, contexts: dict,
                 pointer_bytes: int, signature_key):
        self.functions, self.edges, self.contexts = functions, edges, contexts
        self.pointer_bytes = pointer_bytes
        self.values = {name: dict(re.findall(rf"^\s*(%{SYMBOL}) = ([^\n]+)", body, re.M))
                       for name, (_header, body) in functions.items()}
        self.globals = dict(re.findall(rf"^@({SYMBOL}) = ([^\n]+)", text, re.M))
        self.parameters = {name: [operand(arg) for arg in arguments(header)]
                           for name, (header, _body) in functions.items()}
        self.callers: dict[str, list[tuple[str, list[str]]]] = {}
        for caller, (_header, body) in functions.items():
            for line in body.splitlines():
                direct = re.search(rf"\b(?:call|invoke)\b[^\n@]*@({SYMBOL})\(", line)
                indirect = re.search(rf"\b(?:call|invoke)\b[^\n@]*?(%{SYMBOL})\(", line)
                if direct is not None:
                    children = {child for child in edges.get(caller, set())
                                if contexts.get(child, child) == direct[1]}
                elif indirect is not None:
                    children = edges.get(caller, set()) - set(re.findall(
                        rf"\b(?:call|invoke)\b[^\n@]*@({SYMBOL})\(", body))
                    children = {child for child in children & functions.keys()
                                if signature_key(functions[child][0]) == signature_key(line)}
                else:
                    continue
                for child in children & functions.keys():
                    self.callers.setdefault(child, []).append((caller, arguments(line)))
        self.cache: dict[tuple[str, str], frozenset | None] = {}
        self.pending: set[tuple[str, str]] = set()
        self.cell_pending: set[tuple[str, str, int]] = set()

    def union(self, inputs: list[tuple[str, str | None]]) -> frozenset | None:
        if not inputs or any(value is None for _owner, value in inputs):
            return None
        result = set()
        for owner, value in inputs:
            points = self.pointer(owner, value)
            if points is None:
                return None
            result.update(points)
        return frozenset(result)

    def pointer(self, owner: str, value: str | None) -> frozenset | None:
        if value is None:
            return None
        key = owner, value
        if key in self.pending:
            return None
        if key in self.cache:
            return self.cache[key]
        self.pending.add(key)
        try:
            result = self.resolve(owner, value)
            self.cache[key] = result
            return result
        finally:
            self.pending.remove(key)

    def resolve(self, owner: str, value: str) -> frozenset | None:
        if value == "null":
            return frozenset()
        if value.startswith("@"):
            return frozenset({("", value[1:], 0)})
        expression = self.values.get(owner, {}).get(value)
        if expression is None:
            parameters = self.parameters.get(owner, [])
            if value not in parameters:
                return None
            index = parameters.index(value)
            return self.union([(caller, operand(args[index]) if index < len(args) else None)
                               for caller, args in self.callers.get(owner, [])])
        if expression.startswith("alloca "):
            return frozenset({(owner, value, 0)})
        gep = re.fullmatch(rf"getelementptr(?: inbounds| nuw| nusw)* i8, ptr ({OPERAND}), i(?:32|64) (-?\d+)(?:,.*)?",
                           expression)
        if gep:
            base = self.pointer(owner, gep[1])
            return None if base is None else frozenset(
                (frame, name, offset + int(gep[2])) for frame, name, offset in base)
        load = re.match(rf"load(?: atomic)? ptr, ptr ({OPERAND})(?:[, ]|$)", expression)
        if load:
            locations = self.pointer(owner, load[1])
            if locations is None or not locations:
                return None
            result = set()
            for location in locations:
                contents = self.cell(location)
                if contents is None:
                    return None
                result.update(contents)
            return frozenset(result)
        if expression.startswith("phi ptr "):
            return self.union([(owner, item) for item in re.findall(
                rf"\[ ({OPERAND}), %", expression)])
        select = re.match(rf"select i1 [^,]+, ptr ({OPERAND}), ptr ({OPERAND})(?:,.*)?", expression)
        if select:
            return self.union([(owner, select[1]), (owner, select[2])])
        cast = re.fullmatch(rf"(?:freeze ptr|bitcast ptr) ({OPERAND})(?: to ptr)?(?:,.*)?", expression)
        if cast:
            return self.pointer(owner, cast[1])
        call = re.search(rf"\b(?:call|invoke)\b[^@]*@({SYMBOL})\(", expression)
        if call:
            # Fresh allocation addresses are distinct cells whose contents must
            # still be established by explicit stores in this function.
            if any(marker in call[1] for marker in ("__rust_alloc", "__rust_realloc")):
                return frozenset({(owner, value, 0)})
            if call[1] in self.functions:
                returns = re.findall(rf"^\s*ret ptr ({OPERAND})(?:,.*)?$",
                                     self.functions[call[1]][1], re.M)
                return self.union([(call[1], item) for item in returns])
        return None

    def cell(self, location: tuple[str, str, int]) -> frozenset | None:
        if location in self.cell_pending:
            return None
        self.cell_pending.add(location)
        try:
            return self.read_cell(location)
        finally:
            self.cell_pending.remove(location)

    def read_cell(self, location: tuple[str, str, int]) -> frozenset | None:
        owner, base, offset = location
        if not owner:
            initial = self.globals.get(base, "")
            if " constant " not in " " + initial and not re.search(r"\b(?:private|internal)\b", initial):
                return None
            direct = re.search(rf"\b(?:constant|global) ptr ({OPERAND})(?:,|$)", initial)
            if direct and offset == 0:
                result = self.pointer("", direct[1])
                if " constant " in " " + initial:
                    return result
                writes = []
                for writer, (_header, body) in self.functions.items():
                    if "@" + base not in body:
                        continue
                    found = self.cell_stores(location, writer, frozenset())
                    if found is None:
                        return None
                    writes.extend(found)
                    for line in body.splitlines():
                        store = re.match(rf"\s*store i\d+ [^,]+, ptr ({OPERAND})(?:,|$)", line)
                        if store and location in (self.pointer(writer, store[1]) or ()):
                            return None
                return result if not writes else self.union([( "", direct[1]), *writes])
            packed = initial.split("}> <{", 1)
            if len(packed) != 2:
                return None
            # Pointer-bearing immutable vtables and LazyLock initializers use
            # packed pointer/byte-array fields. Do not infer offsets for an
            # unfamiliar aggregate layout.
            cursor = 0
            fields = packed_fields(packed[1].split("}>", 1)[0])
            if fields is None:
                return None
            result = None
            for field in fields:
                pointer = re.fullmatch(rf"ptr ({OPERAND})", field)
                size = re.fullmatch(r'\[(\d+) x i8\] (?:c"(?:[^"\\]|\\.)*"|zeroinitializer|undef)', field)
                if pointer is not None:
                    if cursor == offset:
                        result = self.pointer("", pointer[1])
                    cursor += self.pointer_bytes
                elif size is not None:
                    cursor += int(size[1])
                else:
                    return None
            if " constant " in " " + initial or result is None:
                return result
            writes = []
            for writer, (_header, body) in self.functions.items():
                if "@" + base not in body:
                    continue
                found = self.cell_stores(location, writer, frozenset())
                if found is None:
                    return None
                writes.extend(found)
            return result if not writes else self.union(
                [("", "@" + name) for frame, name, offset in result if not frame and offset == 0] + writes)
        stores = self.cell_stores(location, owner, frozenset())
        return None if stores is None else self.union(stores)

    def cell_stores(self, location: tuple[str, str, int], writer: str,
                    visited: frozenset[str]) -> list[tuple[str, str]] | None:
        if writer in visited:
            return []
        visited = visited | {writer}
        stores = []
        for line in self.functions[writer][1].splitlines():
            store = re.match(rf"\s*store(?: atomic)? ptr ({OPERAND}), ptr ({OPERAND})(?:[, ]|$)", line)
            if store is not None:
                destination = self.pointer(writer, store[2])
                if destination is not None and location in destination:
                    stores.append((writer, store[1]))
                continue
            opaque = re.search(rf"(?:atomicrmw \w+|cmpxchg) ptr ({OPERAND})(?:,|$)", line)
            if opaque and location in (self.pointer(writer, opaque[1]) or ()):
                return None
            integer = re.match(rf"\s*store(?: atomic)? (i\d+) [^,]+, ptr ({OPERAND})(?:[, ]|$)", line)
            if integer:
                width = (int(integer[1][1:]) + 7) // 8
                for destination in self.pointer(writer, integer[2]) or ():
                    if destination[:2] == location[:2] and destination[2] < location[2] + self.pointer_bytes and destination[2] + width > location[2]:
                        return None
            called = re.search(rf"\b(?:call|invoke)\b[^\n@]*@({SYMBOL})\(", line)
            if called is None:
                continue
            args = arguments(line)
            if called[1].startswith(("llvm.memcpy.", "llvm.memmove.")) and len(args) >= 3:
                destinations = self.pointer(writer, operand(args[0]))
                length = re.fullmatch(r"i(?:32|64) (\d+)", args[2])
                if destinations is not None:
                    for destination in destinations:
                        if destination[:2] != location[:2]:
                            continue
                        displacement = location[2] - destination[2]
                        if destination[2] >= location[2] + self.pointer_bytes:
                            continue
                        if length is None:
                            return None
                        if displacement >= int(length[1]):
                            continue
                        if displacement < 0 or int(length[1]) < displacement + self.pointer_bytes:
                            return None
                        if self.once_table_overwrite(location, writer, line, int(length[1])):
                            continue
                        sources = self.pointer(writer, operand(args[1]))
                        if sources is None:
                            return None
                        for frame, base, offset in sources:
                            contents = self.cell((frame, base, offset + displacement))
                            if contents is None or any(frame or offset for frame, _name, offset in contents):
                                return None
                            stores.extend(("", "@" + name) for _frame, name, _offset in contents)
                continue
            children = {child for child in self.edges.get(writer, set())
                        if self.contexts.get(child, child) == called[1]}
            for child in children & self.functions.keys():
                parameters = arguments(self.functions[child][0])
                for index, arg in enumerate(args):
                    if has_attribute(arg, "readonly") or not arg.startswith("ptr "):
                        continue
                    destinations = self.pointer(writer, operand(arg))
                    if destinations is None or not any(point[:2] == location[:2]
                                                       for point in destinations):
                        continue
                    if index >= len(parameters) or has_attribute(parameters[index], "readonly"):
                        continue
                    nested = self.cell_stores(location, child, visited)
                    if nested is None:
                        return None
                    stores.extend(nested)
                    break
        return stores

    def once_table_overwrite(self, location: tuple[str, str, int], writer: str,
                             copy: str, length: int) -> bool:
        """Prove WASM Once's initializer is read before its monotone overwrite.

        LazyLock reuses its initializer slot for the completed table. Treating
        arbitrary table bytes as callback addresses is incorrect, but ignoring
        mutable storage is also unsafe. Require the single-threaded Once state
        machine and its write ordering; unfamiliar implementations fail closed.
        """
        from prove_sensitive_stack_cleanup import blocks, requires_block, requires_edge

        source = self.contexts.get(writer, writer)
        if (self.pointer_bytes != 4 or location[0] or location[2] != 0
                or "3std3sys4sync4once10no_threads" not in source or "4Once4call" not in source):
            return False
        body = self.functions[writer][1]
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
                              self.values[writer].get(callback[0], "") if callback else "")
        if loaded is None or self.pointer(writer, loaded[1]) != frozenset({location}):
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
        # Direct tag writes must belong to this same state machine and never
        # reset completion to an initializer-bearing state on a later call.
        for name, (_header, candidate) in self.functions.items():
            for line in candidate.splitlines():
                stripped = line.strip()
                if not stripped.startswith("store "):
                    continue
                if address in line:
                    if self.contexts.get(name, name) != source or re.match(
                            rf"\s*store i8 [23], ptr {re.escape(address)}(?:,|$)", line) is None:
                        return False
                    continue
                fields = packed_fields(stripped[len("store "):])
                if fields is None or len(fields) < 2:
                    return False
                destination = operand(fields[1])
                points = self.pointer(name, destination) if destination is not None else None
                for frame, base, offset in points or ():
                    if frame or base != location[1]:
                        continue
                    integer = re.fullmatch(r"i(\d+) ([^ ]+)", fields[0])
                    size = (int(integer[1]) + 7) // 8 if integer else None
                    if offset > tag_offset or size is not None and offset + size <= tag_offset:
                        continue
                    if (self.contexts.get(name, name) != source or offset != tag_offset
                            or integer is None or integer[1] != "8" or integer[2] not in {"2", "3"}):
                        return False
        return True

    def closed(self, owner: str, value: str) -> bool:
        points = self.pointer(owner, value)
        return points is not None and bool(points) and all(
            not frame and name in self.functions and offset == 0
            for frame, name, offset in points)
