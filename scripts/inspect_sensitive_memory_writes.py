# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Conservative byte ranges for mutations of a tracked code-pointer cell."""

from __future__ import annotations

import re


def stored_width(value: str, pointer_bytes: int) -> int | None:
    if value.startswith('ptr '):
        return pointer_bytes
    integer = re.match(r'i(\d+)\b', value)
    if integer:
        return (int(integer[1]) + 7) // 8
    array = re.match(r'\[(\d+) x i8\]', value)
    if array:
        return int(array[1])
    vector = re.match(r'<(\d+) x i(\d+)>', value)
    if vector:
        return (int(vector[1]) * int(vector[2]) + 7) // 8
    # Named/unpacked aggregates may contain ABI padding. Their extent remains
    # unknown rather than using an underestimated sum of visible field sizes.
    return None


def overlaps(points: frozenset | None, location: tuple[str, str, int],
             width: int | None, pointer_bytes: int) -> bool:
    if points is None:
        return True
    if width == 0:
        return False
    for owner, base, offset in points:
        if (owner, base) != location[:2] or offset >= location[2] + pointer_bytes:
            continue
        if width is None or offset + width > location[2]:
            return True
    return False
