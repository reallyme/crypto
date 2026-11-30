# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Fixed diagnostics shared by the isolated stack inspectors."""


class StackCheckError(Exception):
    """A fixed diagnostic, never a compiler or application input payload."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise StackCheckError(reason)
