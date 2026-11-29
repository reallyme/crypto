# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Certify fixed ARM alignment and restores from a preserved entry frame."""

from __future__ import annotations

import re


def instructions(body):
    rows = []
    aliases = {'fp': 'r11', 'ip': 'r12', 'sl': 'r10', 'sb': 'r9'}
    for index, raw in enumerate(body.splitlines()):
        if not raw.strip() or raw.lstrip().startswith(('.', '#', ';', '//')) or raw.strip().endswith(':'):
            continue
        opcode, _, operands = ' '.join(raw.split()).partition(' ')
        operands = re.sub(r'\b(?:r\d+|fp|ip|sl|sb|sp|lr|pc)\b',
                          lambda match: aliases.get(match[0].lower(), match[0].lower()), operands, flags=re.I)
        rows.append((index, opcode.lower() + (' ' + operands if operands else '')))
    return rows


def branch_targets(rows):
    targets = set()
    for _index, line in rows:
        branch = re.fullmatch(r'b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?'
                              r'(?:\.[nw])? ([.\w$]+)', line)
        compare = re.fullmatch(r'(?:cbz|cbnz) r\d+, ([.\w$]+)', line)
        if branch or compare:
            targets.add((branch or compare)[1])
    return targets


def writes(line, register):
    opcode, _, operands = line.partition(' ')
    if opcode.startswith(('bl', 'svc')):
        return register in {'r0', 'r1', 'r2', 'r3', 'r12'}
    if opcode.startswith(('pop', 'ldm')) and re.search(r'\{[^}]*\b' + register + r'\b', operands):
        return True
    if opcode.startswith(('pop', 'ldm')):
        for low, high in re.findall(r'\br(\d+)-r(\d+)\b', operands):
            if int(low) <= int(register[1:]) <= int(high):
                return True
    if re.search(r'\[' + register + r'(?:, [^\]]*)?\](?:!|,)', operands):
        return True
    first = operands.split(',', 1)[0].strip()
    if first == register + '!' and opcode.startswith(('ldm', 'stm')):
        return True
    if first.rstrip('!') == register and not opcode.startswith(('cmp', 'cmn', 'tst', 'teq', 'str', 'stm', 'push')):
        return True
    return (opcode.startswith(('ldrd', 'umull', 'smull', 'umlal', 'smlal', 'umaal', 'vmov', 'mrrc'))
            and re.match(r'[^,]+, ' + register + r'(?:,|$)', operands) is not None)


def switch_targets(body, rows):
    raw = body.splitlines()
    defined = {line.strip()[:-1] for line in raw if re.fullmatch(r'[.\w$]+:', line.strip())}
    incoming = branch_targets(rows)
    targets = set()
    for position, (index, line) in enumerate(rows):
        table = re.fullmatch(r'(tbb|tbh) \[(pc|r\d+), (r\d+)(, lsl #1)?\]', line)
        if not line.startswith(('tbb ', 'tbh ')):
            continue
        if table is None or (table[1] == 'tbh') != bool(table[4]):
            return None
        branch_position = next((at for at in range(position - 1, 0, -1)
                                if rows[at][1].startswith(('bhi ', 'bhi.w '))), None)
        if branch_position is None:
            return None
        if rows[branch_position][1].rsplit(' ', 1)[-1] not in defined:
            return None
        bound = re.fullmatch(r'cmp ' + table[3] + r', #(\d+)', rows[branch_position - 1][1])
        if (bound is None or any(writes(other, table[3])
                                for _at, other in rows[branch_position + 1:position])):
            return None
        # The intervening instructions cannot bypass the unsigned bound.
        if any(re.match(r'(?:b\w*|it\w*|cbz|cbnz)\b', other)
               for _at, other in rows[branch_position + 1:position]):
            return None
        if any(line.strip()[:-1] in incoming for line in raw[rows[branch_position][0] + 1:index + 1]
               if line.strip().endswith(':')):
            return None
        before = raw[index - 1].strip() if index else ''
        base = re.fullmatch(r'([.\w$]+):', before)
        table_start = index + 1
        if table[2] != 'pc':
            setter = next(((at, instruction) for at, (_raw, instruction) in
                           reversed(list(enumerate(rows[:position])))
                           if writes(instruction, table[2])), None)
            address = re.fullmatch(r'adr(?:\.w)? ' + table[2] + r', ([.\w$]+)', setter[1]) if setter else None
            if address is None or setter[0] <= branch_position:
                return None
            table_start = next((at for at, row in enumerate(raw) if row.strip() == address[1] + ':'), -1)
        after = raw[table_start].strip() if 0 <= table_start < len(raw) else ''
        if base is None or re.fullmatch(r'[.\w$]+:', after) is None:
            return None
        count = 0
        for entry in raw[table_start + 1:]:
            directive = 'byte' if table[1] == 'tbb' else 'short'
            matched = re.fullmatch(r'\s*\.' + directive + r'\s+\(([.\w$]+)-\(' + re.escape(base[1]) + r'\+4\)\)/2', entry)
            if matched is None:
                break
            if matched[1] not in defined:
                return None
            targets.add(matched[1])
            count += 1
        if count != int(bound[1]) + 1:
            return None
    return targets


def fixed_register_restores(body):
    rows = instructions(body)
    control = re.compile(r'(?:it\w*|b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?(?:\.[nw])?|'
                         r'cbz|cbnz|bx|tbb|tbh)\b')
    controls = {at for at, (_raw, line) in enumerate(rows) if control.match(line)}
    first_control = min(controls, default=len(rows))
    targets = branch_targets(rows)
    tables = switch_targets(body, rows)
    if tables is None:
        return frozenset(), 0
    targets.update(tables)
    labels = {index for index, raw in enumerate(body.splitlines()) if raw.strip().endswith(':')
              and raw.strip()[:-1] in targets}
    entry_end = min(labels | ({rows[first_control][0]} if first_control < len(rows) else {len(body.splitlines())}))
    anchors = {}
    for position, (_index, line) in enumerate(rows):
        match = re.fullmatch(r'(?:mov(?:\.w)? (r(?:7|11)), sp|add(?:\.w)? (r(?:7|11)), sp, #(\d+))', line)
        if match:
            if rows[position][0] >= entry_end:
                continue
            register, offset = match[1] or match[2], int(match[3] or 0)
            if any(writes(other, register) for _at, other in rows[position + 1:]
                   if not re.fullmatch(r'pop(?:\.w)? \{[^}]*\bpc\}', other)):
                continue
            anchors[register] = position, offset
    allowed, gap = set(), 0
    for position, (index, line) in enumerate(rows):
        moved = re.fullmatch(r'mov(?:\.w)? sp, (r(?:[4-9]|10|11))', line)
        if moved is None:
            continue
        register = moved[1]
        if position >= 2:
            before, aligned = rows[position - 2][1], rows[position - 1][1]
            amount = re.fullmatch(r'bfc ' + register + r', #0, #(\d+)', aligned)
            if (index < entry_end and before == f'mov {register}, sp'
                    and amount and 1 <= int(amount[1]) <= 31):
                allowed.add(index)
                gap += (1 << int(amount[1])) - 1
                continue
        previous = next(((at, instruction) for at, (_raw, instruction) in
                         reversed(list(enumerate(rows[:position])))
                         if writes(instruction, register)), None)
        if previous is None:
            continue
        # The restored value must reach this instruction within one block;
        # a branch into the middle cannot inherit an earlier definition.
        if (any(previous[0] <= at < position for at in controls)
                or any(rows[previous[0]][0] < label <= index for label in labels)):
            continue
        restored = re.fullmatch(r'sub(?:\.w)? ' + register + r', (r(?:7|11)), #(\d+)', previous[1])
        if restored and restored[1] in anchors:
            anchor_position, offset = anchors[restored[1]]
            if previous[0] > anchor_position and int(restored[2]) == offset:
                allowed.add(index)
    return frozenset(allowed), gap
