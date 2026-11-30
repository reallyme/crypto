# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Close a private atomic pointer only when its address never escapes."""

from __future__ import annotations

import re

from parse_sensitive_calls import SYMBOL
from parse_sensitive_globals import global_definition


def atomic_pointer_values(callbacks, name):
    cache = getattr(callbacks, 'atomic_global_facts', None)
    if cache is None:
        cache = {}
        callbacks.atomic_global_facts = cache
    if name not in cache:
        cache[name] = inspect_atomic_pointer(callbacks, name)
    return cache[name]


def inspect_atomic_pointer(callbacks, name):
    cb = callbacks
    definition = global_definition(cb.globals.get(name, ''))
    if (definition is None or definition[0] != 'global'
            or not {'private', 'internal'} & set(definition[2])):
        return None
    initial = re.match(rf'ptr @({SYMBOL})(?:,|$)', definition[1])
    if initial is None:
        return None
    address = re.compile(rf'@{re.escape(name)}(?![\w.$])')
    if name in getattr(cb, 'module_asm', ''):
        return None
    if any(other != name and address.search(value) for other, value in cb.globals.items()):
        return None
    values = {initial[1]}
    loads = 0
    for header, body in cb.functions.values():
        if address.search(header):
            return None
        for raw in body.splitlines():
            line = raw.strip()
            if not address.search(line):
                continue
            loaded = re.fullmatch(rf'%{SYMBOL} = load atomic ptr, ptr @{re.escape(name)} '
                                  r'(?:unordered|monotonic|acquire|seq_cst), align \d+(?:, ![\w.-]+ !\d+)*', line)
            if loaded:
                loads += 1
                continue
            stored = re.fullmatch(rf'store atomic ptr @({SYMBOL}), ptr @{re.escape(name)} '
                                  r'(?:unordered|monotonic|release|seq_cst), align \d+(?:, ![\w.-]+ !\d+)*', line)
            if stored is None:
                return None
            values.add(stored[1])
    if not loads:
        return None
    for value in values:
        target = global_definition(cb.globals.get(value, ''))
        if target is None or target[0] != 'constant':
            return None
    return frozenset(('', value, 0) for value in values)
