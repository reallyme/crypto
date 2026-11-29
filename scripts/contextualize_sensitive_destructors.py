# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Keep merged destructor arguments distinct without changing machine frames."""

from __future__ import annotations

import re

from parse_sensitive_calls import SYMBOL, arguments


def contextualize_destructors(callbacks):
    cb = callbacks
    cb.analysis_bodies = {}
    candidates = {name for name, (header, body) in cb.functions.items()
                  if 'drop_glue' in name and '$context$' not in name
                  and len(arguments(header)) == 1
                  and re.search(rf'\b(?:call|invoke)\b[^@\n]*?%{SYMBOL}\(', body)}
    originals = list(cb.functions.items())
    count = 0
    for caller, (_header, body) in originals:
        lines = []
        for line in body.splitlines():
            called = re.search(rf'\b(?:call|invoke)\b[^@\n]*@({SYMBOL})\(', line)
            if called and called[1] in candidates:
                source = called[1]
                context = source + '$context$drop$' + str(count)
                count += 1
                while context in cb.functions:
                    context += '$'
                cb.functions[context] = cb.functions[source]
                cb.contexts[context] = source
                cb.edges[context] = set(cb.edges.get(source, ()))
                cb.edges.setdefault(caller, set()).add(context)
                cb.values[context] = cb.values[source]
                cb.parameters[context] = cb.parameters[source]
                actual = arguments(line)
                cb.callers[context] = [(caller, actual)]
                cb.call_sites[context, caller, tuple(actual)] = {None}
                line = line[:called.start(1)] + context + line[called.end(1):]
            lines.append(line)
        cb.analysis_bodies[caller] = '\n'.join(lines)
    cb.cache.clear()
    cb.mutation_cache.clear()
