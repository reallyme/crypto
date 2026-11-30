# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Keep mutation/capture call bindings independent of returned-frame pruning."""

from __future__ import annotations

import re

from parse_sensitive_calls import SYMBOL, arguments
from resolve_immutable_stack_pointers import immutable_pointer
from sensitive_stack_error import StackCheckError


def collect_effect_calls(callbacks, roots, signature_key) -> None:
    functions, edges, contexts = callbacks.functions, callbacks.edges, callbacks.contexts
    active = set(functions) if roots is None else set(roots)
    parsed = {}
    for owner, (_header, body) in functions.items():
        calls = []
        direct_names = set(re.findall(rf'\b(?:call|invoke)\b[^@\n]*@({SYMBOL})\(', body))
        for line in body.splitlines():
            direct = re.search(rf'\b(?:call|invoke)\b[^@\n]*@({SYMBOL})\(', line)
            indirect = re.search(rf'\b(?:call|invoke)\b[^@\n]*?(%{SYMBOL})\(', line)
            if direct is not None or indirect is not None:
                calls.append((direct[1] if direct else None, indirect[1] if indirect else None,
                              line, arguments(line)))
        parsed[owner] = direct_names, calls
    for _round in range(32):
        changed = False
        callbacks.cache.clear()
        for caller in list(active):
            direct_names, calls = parsed[caller]
            for direct, indirect, line, args in calls:
                if direct is not None:
                    children = {child for child in edges.get(caller, set())
                                if contexts.get(child, child) == direct}
                    if not children and direct in functions:
                        children = {direct}
                else:
                    children = {child for child in (edges.get(caller, set()) - direct_names) & functions.keys()
                                if signature_key(functions[child][0]) == signature_key(line)}
                    targets = immutable_pointer(callbacks, caller, indirect)
                    if targets and all(not frame and not offset and name in functions
                                       for frame, name, offset in targets):
                        children = {name for _frame, name, _offset in targets
                                    if signature_key(functions[name][0]) == signature_key(line)}
                for child in children & functions.keys():
                    row = caller, args
                    rows = callbacks.callers.setdefault(child, [])
                    sites = callbacks.call_sites.setdefault((child, caller, tuple(args)), set())
                    if row not in rows:
                        rows.append(row)
                        changed = True
                    if indirect not in sites:
                        sites.add(indirect)
                        changed = True
                    if child not in active:
                        active.add(child)
                        changed = True
        if not changed:
            # A template used only by a pruned nonreturning call is still a
            # real effect writer. Context cloning must not hide that call.
            callbacks.writer_functions.update(name for name in contexts.values()
                                              if callbacks.callers.get(name))
            callbacks.cache.clear()
            return
    raise StackCheckError('STACK_EFFECT_CALL_GRAPH_UNBOUNDED')
