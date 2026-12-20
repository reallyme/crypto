# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Establish pointer provenance before bounding an indirect backend call."""

from __future__ import annotations

import re

from inspect_sensitive_memory_writes import overlaps, stored_width
from parse_sensitive_globals import global_definition, symbol_address

from parse_sensitive_calls import SYMBOL, OPERAND, arguments, operand, has_attribute, packed_fields


class ClosedCallbacks:
    """Resolve fixed pointer cells; unknown inputs never become code addresses.

    ABI compatibility bounds possible internal targets only after the callable
    is shown to come from compiler-owned storage. A matching address elsewhere
    in the module cannot justify a caller-supplied function pointer.
    """

    def __init__(self, text: str, functions: dict, edges: dict, contexts: dict,
                 pointer_bytes: int, signature_key, *, roots: set[str] | None = None,
                 reviewed_sources=None, reviewed_toolchain=None):
        self.functions, self.edges, self.contexts = functions, edges, contexts
        self.pointer_bytes = pointer_bytes
        targets = set(re.findall(r'^target triple = "([^"]+)"', text, re.M))
        self.target = next(iter(targets)) if len(targets) == 1 else None
        self.reviewed_sources = reviewed_sources
        self.native_captures = None
        self.active_paths = None
        self.roots = frozenset(roots or ())
        self.values = {name: dict(re.findall(rf"^\s*(%{SYMBOL}) = ([^\n]+)", body, re.M))
                       for name, (_header, body) in functions.items()}
        self.globals = dict(re.findall(rf"^@({SYMBOL}) = ([^\n]+)", text, re.M))
        assembly, inside = [], False
        for line in text.splitlines():
            if line.startswith('module asm'):
                inside = True
            elif inside and re.fullmatch(r'\s*".*"', line) is None:
                inside = False
            if inside:
                assembly.append(line)
        self.module_asm = re.sub(r'\\([0-9A-Fa-f]{2})', lambda match: chr(int(match[1], 16)),
                                 '\n'.join(assembly))
        attribute_groups = dict(re.findall(r"^attributes #(\d+) = \{([^\n]*)\}", text, re.M))
        self.nonmutating_calls = set()
        self.allocation_returns = set()
        for header in re.findall(r"^(?:declare|define) [^\n]*", text, re.M):
            name = re.search(rf"@({SYMBOL})\(", header)
            if name and has_attribute(header[:name.start()], 'noalias'):
                self.allocation_returns.add(name[1])
            end, depth = 0, 1
            if name:
                for index in range(name.end(), len(header)):
                    if header[index] == '(':
                        depth += 1
                    elif header[index] == ')':
                        depth -= 1
                        if depth == 0:
                            end = index + 1
                            break
            attributes = header[end:] + " " + " ".join(attribute_groups.get(group, "") for group in re.findall(r"#(\d+)", header))
            attributes = re.sub(r'"(?:\\.|[^"\\])*"', '""', attributes)
            attributes = re.sub(rf"[@%!]{SYMBOL}", "", attributes)
            if name and (re.search(r"\b(?:readonly|readnone)\b", attributes)
                         or re.search(r"memory\((?:none|read)\)", attributes)):
                self.nonmutating_calls.add(name[1])

        self.parameters = {name: [operand(arg) for arg in arguments(header)]
                           for name, (header, _body) in functions.items()}
        # A context clone represents a call of its original implementation.
        # Remove a redundant template from writer traversal only when every
        # actual incoming edge was redirected and no address/root can invoke
        # the template independently. Other functions, including independent
        # reset/mutation entrypoints, remain in the complete writer inventory.
        self.writer_functions = set(functions)
        incoming = set().union(*edges.values()) if edges else set()
        for source in set(contexts.values()):
            address_taken = re.search(rf"@{re.escape(source)}(?![\w.$(])", text) is not None
            if source not in incoming and (roots is None or source not in roots) and not address_taken:
                self.writer_functions.discard(source)
        self.callers: dict[str, list[tuple[str, list[str]]]] = {}
        self.call_sites: dict[tuple, set[str | None]] = {}
        self.cache: dict[tuple[str, str], frozenset | None] = {}
        self.pending: set[tuple[str, str]] = set()
        self.cell_approximations: dict[tuple, frozenset] = {}
        self.cell_solver_running = False
        self.rejected_cells: set[tuple] = set()
        self.mutation_cache: dict[tuple, list[tuple[str, str]] | None] = {}
        from collect_sensitive_effect_calls import collect_effect_calls
        collect_effect_calls(self, roots, signature_key)
        from prove_sensitive_native_captures import NativeCaptures
        if reviewed_toolchain is not None and not reviewed_toolchain.target.startswith('wasm32-'):
            self.native_captures = NativeCaptures(self, reviewed_toolchain)
        elif reviewed_toolchain is not None:
            from prove_sensitive_wasm_captures import WasmCaptures
            self.native_captures = WasmCaptures(self, reviewed_toolchain)
        self.cache.clear()

    def body(self, owner: str) -> str:
        return self.active_paths.body(owner) if self.active_paths is not None else self.functions[owner][1]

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
            expression = self.values.get(owner, {}).get(value, "")
            load = re.match(rf"load(?: atomic)? ptr, ptr ({OPERAND})(?:[, ]|$)", expression)
            if load:
                locations = self.pointer(owner, load[1])
                if locations is not None:
                    facts = [self.cell(location, reader=key) for location in locations]
                    if all(fact is not None for fact in facts):
                        return frozenset().union(*facts)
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
        if self.native_captures is not None and (owner, value) in self.native_captures.facts:
            return self.native_captures.facts[owner, value]
        if value == "null":
            return frozenset()
        literal_pointer = re.fullmatch(r"inttoptr \(i(?:32|64) (-?\d+) to ptr\)", value)
        if literal_pointer:
            # Literal integer pointers have no provenance from an LLVM alloca
            # or global (LangRef, Pointer Aliasing Rules). Keep this external
            # address opaque: it can neither initialize nor close a callback.
            return frozenset({("$integer", literal_pointer[1], 0)})
        if value.startswith("@"):
            name = symbol_address(self.globals, value[1:])
            return frozenset({('', name, 0)}) if name is not None else None
        constant_gep = re.fullmatch(rf"getelementptr(?: inbounds| nuw| nusw)* \(i8, ptr ({OPERAND}), i(?:32|64) (-?\d+)\)", value)
        if constant_gep:
            base = self.pointer(owner, constant_gep[1])
            return None if base is None else frozenset(
                (frame, name, offset + int(constant_gep[2])) for frame, name, offset in base)
        expression = self.values.get(owner, {}).get(value)
        if expression is None:
            parameters = self.parameters.get(owner, [])
            if value not in parameters:
                return None
            index = parameters.index(value)
            from resolve_immutable_stack_pointers import parameter_inputs
            return self.union(parameter_inputs(self, owner, index))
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
                contents = self.cell(location, reader=(owner, value))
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
            # Use LLVM's allocation/return contract, never a symbol spelling.
            # A similarly named function may return a caller-owned alias.
            if call[1] in self.allocation_returns or has_attribute(expression[:call.start(1)], 'noalias'):
                return frozenset({(owner, value, 0)})
            if call[1] in self.functions:
                returns = re.findall(rf"^\s*ret ptr ({OPERAND})(?:,.*)?$",
                                     self.functions[call[1]][1], re.M)
                return self.union([(call[1], item) for item in returns])
        return None

    def cell(self, location: tuple[str, str, int], *, reader: tuple[str, str] | None = None) -> frozenset | None:
        from resolve_sensitive_callback_cells import resolve_cell
        return resolve_cell(self, location, reader)

    def read_cell(self, location: tuple[str, str, int], *, reader: tuple[str, str] | None = None) -> frozenset | None:
        owner, base, offset = location
        if (not owner and offset == 0 and '10arithmetic6tables15BASEPOINT_TABLE' in base
                and self.target and not self.target.startswith('wasm32-')):
            # After initialization these bytes are point data. Only a certified
            # callback read in the pre-initialization phase can be code.
            return None
        if not owner:
            initial = self.globals.get(base, "")
            if offset == 0:
                from prove_sensitive_atomic_globals import atomic_pointer_values
                closed = atomic_pointer_values(self, base)
                if closed is not None:
                    return closed
            definition = global_definition(initial)
            if definition is None or definition[0] not in {'global', 'constant'}:
                return None
            storage, initializer, qualifiers = definition
            if storage != 'constant' and not {'private', 'internal'} & set(qualifiers):
                return None
            direct = re.match(rf"ptr ({OPERAND})(?:,|$)", initializer)
            if direct and offset == 0:
                result = self.pointer("", direct[1])
                if storage == 'constant':
                    return result
                writes = []
                for writer in self.writer_functions:
                    _header, body = self.functions[writer]
                    if "@" + base not in body:
                        continue
                    found = self.cell_stores(location, writer, frozenset(), reader=reader)
                    if found is None:
                        return None
                    writes.extend(found)
                    for line in body.splitlines():
                        store = re.match(rf"\s*store i\d+ [^,]+, ptr ({OPERAND})(?:,|$)", line)
                        if store and location in (self.pointer(writer, store[1]) or ()):
                            return None
                return result if not writes else self.union([( "", direct[1]), *writes])
            packed = initializer.split("}> <{", 1) if initializer.startswith('<{') else []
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
            if storage == 'constant' or result is None:
                return result
            writes = []
            for writer in self.writer_functions:
                _header, body = self.functions[writer]
                if "@" + base not in body:
                    continue
                found = self.cell_stores(location, writer, frozenset(), reader=reader)
                if found is None:
                    return None
                writes.extend(found)
            return result if not writes else self.union(
                [("", "@" + name) for frame, name, offset in result if not frame and offset == 0] + writes)
        if owner not in self.functions:
            return None
        stores = self.cell_stores(location, owner, frozenset(), reader=reader)
        return None if stores is None else self.union(stores)

    def may_write_cell(self, owner: str, destination: str | None,
                       location: tuple[str, str, int], width: int | None) -> bool:
        points = self.pointer(owner, destination)
        if points is None:
            if (owner == location[0] and self.values[owner].get(location[1], "").startswith("alloca ")
                    and self.loaded_from_immutable_argument(owner, destination)):
                return False
            from resolve_sensitive_allocation_origins import allocation_origins
            origins = allocation_origins(self, owner, destination)
            if origins is not None and location[:2] not in origins:
                return False
        return overlaps(points, location, width, self.pointer_bytes)

    def loaded_from_immutable_argument(self, owner: str, destination: str | None) -> bool:
        # A pointer read from a readonly, noalias argument slot predates this
        # invocation's allocations. The pointee itself may be writable. This
        # proves disjointness only for a local alloca, never a callback target.
        if destination is None:
            return False
        values = self.values[owner]
        load = re.match(rf"load ptr, ptr (%{SYMBOL})(?:,|$)", values.get(destination, ""))
        if load is None:
            return False
        slot = load[1]
        field = re.fullmatch(
            rf"getelementptr inbounds(?: nuw| nusw)* i8, ptr (%{SYMBOL}), i(?:32|64) \d+(?:,.*)?",
            values.get(slot, ""),
        )
        base = field[1] if field else slot
        return any(arg.startswith("ptr ") and operand(arg) == base
                   and has_attribute(arg, "noalias") and has_attribute(arg, "readonly")
                   for arg in arguments(self.functions[owner][0]))

    def cell_stores(self, location: tuple[str, str, int], writer: str,
                    visited: frozenset[str], *, reader: tuple[str, str] | None = None,
                    trailing: frozenset[str] = frozenset(),
                    ignored_writes: frozenset[tuple[str, str]] = frozenset()) -> list[tuple[str, str]] | None:
        key = location, writer, visited, reader, ignored_writes, trailing
        if not self.cell_solver_running:
            return self.scan_cell_stores(location, writer, visited, reader=reader,
                                         ignored_writes=ignored_writes, trailing=trailing)
        if key not in self.mutation_cache:
            self.mutation_cache[key] = self.scan_cell_stores(
                location, writer, visited, reader=reader, ignored_writes=ignored_writes, trailing=trailing)
        return self.mutation_cache[key]

    def forward_field(self, writer: str, value: str) -> tuple[str, int] | None:
        field = re.fullmatch(
            rf"getelementptr inbounds nuw i8, ptr (%{SYMBOL}), i(32|64) (\d+)",
            self.values[writer].get(value, ""),
        )
        if not field:
            return None
        # GEP indices are sign extended or truncated to the pointer width.
        bits = min(int(field[2]), self.pointer_bytes * 8)
        offset = int(field[3])
        return (field[1], offset) if offset < 1 << (bits - 1) else None

    def trailing_arguments(self, writer: str, child: str, args: list[str],
                           location: tuple[str, str, int]) -> frozenset[str]:
        # Keep the offset of a local payload passed to a shared helper. Other
        # calls can have unrelated arguments, so this fact is call-site local.
        if writer != location[0] or not self.values[writer].get(location[1], "").startswith("alloca "):
            return frozenset()
        end = location[2] + self.pointer_bytes
        trailing = set()
        for arg, parameter in zip(args, self.parameters[child]):
            if not parameter or not arg.startswith("ptr "):
                continue
            value = operand(arg)
            if value is None:
                continue
            field = self.forward_field(writer, value)
            if field and field[0] == location[1] and field[1] >= end:
                trailing.add(parameter)
        # A recursive invocation could receive a different pointer. Limit
        # these call-site facts to leaves with only direct LLVM intrinsics.
        if trailing and any(not re.search(r"\bcall\b[^@%]*@llvm\.", line)
                            for line in self.functions[child][1].splitlines()
                            if re.search(r"\b(?:call|invoke|callbr)\b", line)):
            return frozenset()
        return frozenset(trailing)

    def is_trailing_store(self, writer: str, destination: str | None, trailing: frozenset[str]) -> bool:
        if not trailing or not destination:
            return False
        if destination in trailing:
            return True
        # Only nonnegative, nonwrapping byte offsets preserve the lower bound.
        field = self.forward_field(writer, destination)
        return field is not None and field[0] in trailing

    def scan_cell_stores(self, location: tuple[str, str, int], writer: str,
                         visited: frozenset[str], *, reader: tuple[str, str] | None = None,
                         trailing: frozenset[str] = frozenset(),
                         ignored_writes: frozenset[tuple[str, str]] = frozenset()) -> list[tuple[str, str]] | None:
        if writer in visited:
            return []
        visited = visited | {writer}
        stores = []
        for line in self.body(writer).splitlines():
            if (writer, line.strip()) in ignored_writes:
                continue
            store = re.match(rf"\s*store(?: atomic)? ptr ({OPERAND}), ptr ({OPERAND})(?:[, ]|$)", line)
            if store is not None:
                destination = self.pointer(writer, store[2])
                if destination is None:
                    if not self.may_write_cell(writer, store[2], location, self.pointer_bytes):
                        continue
                    return None
                if any(point[:2] == location[:2] and point[2] != location[2]
                       and overlaps(frozenset({point}), location, self.pointer_bytes, self.pointer_bytes)
                       for point in destination):
                    return None
                if location in destination:
                    stores.append((writer, store[1]))
                continue
            opaque = re.search(rf"(?:atomicrmw \w+|cmpxchg) ptr ({OPERAND})(?:,|$)", line)
            if opaque and self.may_write_cell(writer, opaque[1], location, None):
                return None
            if line.lstrip().startswith("store "):
                fields = packed_fields(line.strip()[len("store "):])
                if fields is None or len(fields) < 2:
                    return None
                width = stored_width(fields[0], self.pointer_bytes)
                destination = operand(fields[1])
                if self.is_trailing_store(writer, destination, trailing):
                    continue
                if self.may_write_cell(writer, destination, location, width):
                    return None
            called = re.search(rf"\b(?:call|invoke)\b[^\n@]*@({SYMBOL})\(", line)
            if called is None:
                indirect = re.search(rf"\b(?:call|invoke)\b[^\n@]*?(%{SYMBOL})\(", line)
                if indirect:
                    from prove_sensitive_stack_cleanup import null_error_cleanup
                    if null_error_cleanup(self.functions[writer][0], self.functions[writer][1],
                                          line, self.functions, self.pointer_bytes):
                        continue
                    from resolve_immutable_stack_pointers import immutable_pointer
                    targets = immutable_pointer(self, writer, indirect[1])
                    if targets and all(not frame and offset == 0 and name in self.functions
                                       for frame, name, offset in targets):
                        for _frame, child, _offset in targets:
                            found = self.cell_stores(location, child, visited, reader=reader,
                                                     ignored_writes=ignored_writes)
                            if found is None:
                                return None
                            stores.extend(found)
                        continue
                    for arg in arguments(line):
                        if (arg.startswith("ptr ") and not has_attribute(arg, "readonly")
                                and self.may_write_cell(writer, operand(arg), location, None)):
                            return None
                continue
            args = arguments(line)
            if called[1] in self.nonmutating_calls:
                continue
            if called[1].startswith(("llvm.memcpy.", "llvm.memmove.")) and len(args) >= 3:
                destinations = self.pointer(writer, operand(args[0]))
                length = re.fullmatch(r"i(?:32|64) (\d+)", args[2])
                if destinations is None:
                    if not self.may_write_cell(writer, operand(args[0]), location, None):
                        continue
                    return None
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
                        if reader is not None and self.once_table_overwrite(location, writer, line, int(length[1]), reader=reader):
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
            if called[1].startswith("llvm.memset.") and len(args) >= 3:
                length = re.fullmatch(r"i(?:32|64) (\d+)", args[2])
                if self.may_write_cell(writer, operand(args[0]), location, int(length[1]) if length else None):
                    return None
                continue
            children = {child for child in self.edges.get(writer, set())
                        if self.contexts.get(child, child) == called[1]}
            # Depth traversal omits nonreturning callees. Their definitions
            # remain relevant to mutation/alias proofs, including unwind paths.
            if not children and called[1] in self.functions:
                children = {called[1]}
            if not children & self.functions.keys() and not called[1].startswith(("llvm.lifetime.", "llvm.assume", "llvm.dbg.")):
                for arg in args:
                    if (arg.startswith("ptr ") and not has_attribute(arg, "readonly")
                            and self.may_write_cell(writer, operand(arg), location, None)):
                        return None
            for child in children & self.functions.keys():
                # Readonly covers the capture's storage, not independent
                # pointers loaded from it. A callee can also reach globals
                # without receiving this cell as a direct argument.
                nested = self.cell_stores(location, child, visited, reader=reader,
                                          trailing=self.trailing_arguments(writer, child, args, location),
                                          ignored_writes=ignored_writes)
                if nested is None:
                    return None
                stores.extend(nested)
        return stores

    def once_table_overwrite(self, location: tuple[str, str, int], writer: str,
                             copy: str, length: int, *, reader: tuple[str, str] | None = None) -> bool:
        from prove_sensitive_once_initialization import wasm_once_table_overwrite
        if wasm_once_table_overwrite(self, location, writer, copy, length, reader=reader):
            return True
        return False

    def closed(self, owner: str, value: str) -> bool:
        points = self.pointer(owner, value)
        return points is not None and bool(points) and all(
            not frame and name in self.functions and offset == 0
            for frame, name, offset in points)
