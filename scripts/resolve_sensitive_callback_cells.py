# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Solve owned pointer-cell cycles without dropping unknown writes or aliases."""

from __future__ import annotations

import re

from prove_sensitive_stack_cleanup import blocks, requires_block, offsets
from resolve_sensitive_stack_calls import OPERAND, operand, packed_fields
from parse_sensitive_globals import global_definition, symbol_address

MAX_CELL_REFINEMENTS = 32


def seed_cell(callbacks, location: tuple[str, str, int]) -> frozenset:
    owner, base, offset = location
    if not owner:
        definition = global_definition(callbacks.globals.get(base, ''))
        if offset == 0 and definition is not None:
            initial = re.match(r'(?:ptr |<\{ ptr )(@[-\w.$]+)(?:,|$)', definition[1])
            if initial:
                name = symbol_address(callbacks.globals, initial[1][1:])
                return frozenset({('', name, 0)}) if name is not None else frozenset()
        return frozenset()
    if not callbacks.values.get(owner, {}).get(base, '').startswith('alloca '):
        return frozenset()
    body = callbacks.functions[owner][1]
    positions = offsets(body, base)
    values = set()
    for source, destination in re.findall(
            r'^\s*store ptr ([@%][-\w.$]+), ptr (%[-\w.$]+)(?:,|$)', body, re.M):
        if positions.get(destination) == offset:
            if source.startswith('@'):
                name = symbol_address(callbacks.globals, source[1:])
                if name is not None:
                    values.add(('', name, 0))
            elif callbacks.values.get(owner, {}).get(source, '').startswith('alloca '):
                values.add((owner, source, 0))
    return frozenset(values)


def grounded_null(callbacks, location: tuple[str, str, int], reader: tuple[str, str] | None) -> bool:
    owner, base, offset = location
    if not owner:
        initial = callbacks.globals.get(base, "")
        return offset == 0 and re.search(r"\b(?:global|constant) ptr null(?:,|$)", initial) is not None
    if reader is None or reader[0] != owner:
        return False
    body = callbacks.functions[owner][1]
    body_blocks, edges = blocks(body)
    reads = [(block, index) for block, lines in body_blocks.items() for index, line in enumerate(lines)
             if line.startswith(reader[1] + " = load ptr,")]
    if len(reads) != 1:
        return False
    read_block, read_index = reads[0]
    for block, lines in body_blocks.items():
        for index, line in enumerate(lines):
            fields = packed_fields(line[len("store "):]) if line.startswith("store ") else None
            if fields is None or len(fields) < 2 or fields[0] != "ptr null":
                continue
            points = callbacks.pointer(owner, operand(fields[1]))
            if points != frozenset({location}):
                continue
            if (block == read_block and index < read_index
                    or block != read_block and requires_block(body_blocks, edges, read_block, block)):
                return True
    return False


def resolve_cell(callbacks, location: tuple[str, str, int], reader: tuple[str, str] | None):
    key = location, reader
    if callbacks.cell_solver_running:
        if key not in callbacks.cell_approximations:
            callbacks.cell_approximations[key] = seed_cell(callbacks, location)
        return None if key in callbacks.rejected_cells else callbacks.cell_approximations[key]
    callbacks.cell_solver_running = True
    # Literal initializers bootstrap cycles only. Acceptance still requires
    # the full mutation proof, followed by propagation of every unknown cell.
    callbacks.cell_approximations[key] = seed_cell(callbacks, location)
    try:
        for _round in range(MAX_CELL_REFINEMENTS):
            # These results depend on the current provisional cell facts.
            # Reuse within a round only; a growing alias set must be checked
            # again before the fixed point can validate.
            callbacks.mutation_cache.clear()
            keys = list(callbacks.cell_approximations)
            changed = False
            outcomes = {}
            for cell, use in keys:
                if (cell, use) in callbacks.rejected_cells:
                    continue
                callbacks.cache.clear()
                result = callbacks.read_cell(cell, reader=use)
                outcomes[cell, use] = result
                if result is None:
                    continue
                previous = callbacks.cell_approximations[cell, use]
                updated = previous | result
                if updated != previous:
                    callbacks.cell_approximations[cell, use] = updated
                    changed = True
            if changed or len(keys) != len(callbacks.cell_approximations):
                continue
            rejected = {cell for cell, result in outcomes.items() if result is None}
            for cell, use in keys:
                if ((cell, use) not in callbacks.rejected_cells
                        and not callbacks.cell_approximations[cell, use]):
                    callbacks.cache.clear()
                    if not grounded_null(callbacks, cell, use):
                        rejected.add((cell, use))
            if len(keys) != len(callbacks.cell_approximations):
                continue
            if rejected - callbacks.rejected_cells:
                # An unsupported cell is TOP, never an initialized empty set.
                # Propagate it through every dependent query before accepting
                # the requested root. An unrelated failed alias query need not
                # poison a root that proves disjointness independently.
                callbacks.rejected_cells.update(rejected)
                continue
            return None if key in callbacks.rejected_cells else callbacks.cell_approximations[key]
        # All discovered cells must converge AND validate. A provisional empty
        # set is not an initialized null, and unknown mutations never disappear.
        return None
    finally:
        callbacks.cell_solver_running = False
        callbacks.cell_approximations.clear()
        callbacks.rejected_cells.clear()
        callbacks.cache.clear()
        callbacks.mutation_cache.clear()
