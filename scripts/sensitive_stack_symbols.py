# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Identify narrowly scoped Rust runtime services in compiler-owned symbols."""

import re


def origin(symbol: str) -> str:
    match = re.search(r'C(?:s[0-9A-Za-z]+_)?(\d+)', symbol)
    if match is None:
        return 'external'
    start = match.end() + (1 if symbol[match.end():].startswith('_') else 0)
    return symbol[start:start + int(match[1])]
