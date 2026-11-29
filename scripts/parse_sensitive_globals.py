# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Separate LLVM global storage qualifiers from its type and initializer."""

import re


def global_definition(source: str):
    storage = re.match(r'^(?:(?!(?:global|constant|alias|ifunc)\b)\S+\s+)*(global|constant|alias|ifunc)\s+', source)
    if storage is None:
        return None
    return storage[1], source[storage.end():], source[:storage.start(1)].split()


def symbol_address(globals_by_name: dict[str, str], name: str) -> str | None:
    visited = set()
    while name not in visited:
        visited.add(name)
        definition = global_definition(globals_by_name.get(name, ''))
        if definition is None or definition[0] not in {'alias', 'ifunc'}:
            return name
        target = re.fullmatch(r'.*, ptr @([-\w.$]+)', definition[1]) if definition[0] == 'alias' else None
        if target is None:
            return None
        name = target[1]
    return None
