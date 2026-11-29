# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Read fixed native frames and reject unfamiliar stack-pointer mutations."""

from __future__ import annotations

import re

from sensitive_stack_error import StackCheckError, require
from resolve_sensitive_stack_calls import SYMBOL

SYSV_RED_ZONE_BYTES = 128

def assembly_functions(text: str, functions: dict, target: str) -> dict[str, str]:
    bodies: dict[str, list[str]] = {}
    name = None
    for line in text.splitlines():
        label = re.fullmatch(rf"({SYMBOL}):", line)
        symbol = label[1] if label else None
        if symbol is not None and "apple" in target and symbol.startswith("_"):
            symbol = symbol[1:]
        if symbol in functions:
            name = symbol
            bodies[name] = []
        elif name is not None:
            bodies[name].append(line)
    return {name: "\n".join(lines) for name, lines in bodies.items()}


def assembly_frames(text: str, functions: dict, target: str) -> tuple[dict[str, int], dict[str, str]]:
    bodies = assembly_functions(text, functions, target)
    frames = {}
    for name, body in bodies.items():
        body = body.lower()
        lines = body.splitlines()
        if target.startswith("wasm32-"):
            raise StackCheckError("STACK_WASM_MACHINE_FRAMES_MISSING")
        elif target.startswith("aarch64-"):
            reserve = 0
            probes = re.findall(r"sub\s+(x\d+), sp, #(\d+), lsl #12", body)
            for register, pages in probes:
                require(re.search(rf"cmp\s+sp, {register}\s*\n\s*b.ne", body) is not None,
                        "STACK_PROBE_LOOP_UNREVIEWED")
                require(int(pages) >= 1, "STACK_PROBE_LOOP_UNREVIEWED")
                reserve += (int(pages) - 1) << 12
            for line in lines:
                adjustment = re.search(r"\bsub\s+sp, sp, #(\d+)(?:, lsl #(\d+))?", line)
                if adjustment:
                    size = int(adjustment[1]) << int(adjustment[2] or 0)
                    # The initial loop iteration is counted here; its remaining
                    # iterations were added above. Other adjustments still count.
                    reserve += size
                else:
                    require(re.search(r"\bsub\s+sp,", line) is None,
                            "STACK_DYNAMIC_ALLOCATION_UNBOUNDED")
                preindexed = re.search(r"\[sp, #-(\d+)\]!", line)
                if preindexed:
                    reserve += int(preindexed[1])
                postindexed = re.search(r"\[sp\], #-(\d+)\s*$", line)
                if postindexed:
                    reserve += int(postindexed[1])
            frames[name] = reserve
        else:
            # Apple x86 uses the same downward stack and red zone as SysV.
            reserve = 0 if "windows" in target else SYSV_RED_ZONE_BYTES
            probes = re.findall(r"movq\s+%rsp, (%(?:r\d+|rax))\s*\n\s*subq\s+\$(\d+), \1", body)
            for register, total in probes:
                require(int(total) >= 4096 and int(total) % 4096 == 0
                        and re.search(rf"cmpq\s+{re.escape(register)}, %rsp\s*\n\s*jne", body) is not None,
                        "STACK_PROBE_LOOP_UNREVIEWED")
                reserve += int(total) - 4096
            frame_pointer_bound = None
            for index, line in enumerate(lines):
                if re.search(r"\bpushq\s", line):
                    reserve += 8
                adjustment = re.search(r"\bsubq\s+\$(\d+), %rsp", line)
                if adjustment:
                    reserve += int(adjustment[1])
                elif "windows" in target and re.search(r"\bsubq\s+%rax, %rsp", line):
                    # Windows probes pages with __chkstk before reserving a
                    # large fixed frame. Require the exact constant sequence;
                    # any other register-sized adjustment remains unbounded.
                    prefix = "\n".join(lines[max(0, index - 2):index])
                    probe = re.fullmatch(r"\s*movl\s+\$(\d+), %eax\s*\n\s*callq\s+__chkstk\s*", prefix)
                    require(probe is not None, "STACK_PROBE_LOOP_UNREVIEWED")
                    if probe is not None:
                        reserve += int(probe[1])
                else:
                    require(re.search(r"\bsubq\s+[^,]+, %rsp", line) is None,
                            "STACK_DYNAMIC_ALLOCATION_UNBOUNDED")
                descending_add = re.search(r"\baddq\s+\$-(\d+), %rsp", line)
                if descending_add:
                    reserve += int(descending_add[1])
                descending_lea = re.search(r"\bleaq\s+-(\d+)\(%rsp\), %rsp", line)
                if descending_lea:
                    reserve += int(descending_lea[1])
                normalized = ' '.join(line.split())
                if re.fullmatch(r"movq %rsp, %rbp", normalized):
                    frame_pointer_bound = reserve
                based_frame = re.fullmatch(r"leaq (\d+)\(%rsp\), %rbp", normalized)
                if based_frame:
                    frame_pointer_bound = max(reserve - int(based_frame[1]), 0)
                based_lea = re.fullmatch(r"leaq (-?\d*)\(%rbp\), %rsp", normalized)
                if based_lea and frame_pointer_bound is not None:
                    reserve = max(reserve, frame_pointer_bound + max(-int(based_lea[1] or 0), 0))
                alignment = re.search(r"\bandq\s+\$-(\d+), %rsp", line)
                if alignment:
                    reserve += int(alignment[1]) - 1
            frames[name] = reserve
    return frames, bodies


def wasm_stack_frame(machine_body: str) -> int:
    """Read a finalized machine frame; stackified assembly is insufficient."""
    from inspect_wasm_machine_frames import frame_size
    return frame_size(machine_body)


def terminates_after_pop(lines):
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(('.cfi_', '.seh_', '.loc ', '.cv_loc ', '#', ';', '//')):
            continue
        if line == 'vzeroupper':
            continue
        return re.fullmatch(r'ret[ql]?', line) is not None
    return False


def validate_stack_writes(body: str, target: str) -> None:
    if target.startswith('wasm32-'):
        return
    require('.intel_syntax' not in body.lower(), 'STACK_ASSEMBLY_SYNTAX_UNREVIEWED')
    inline = False
    for raw in body.splitlines():
        if re.search(r'(?:#|@|//)\s*APP\b', raw):
            inline = True
        elif re.search(r'(?:#|@|//)\s*NO_APP\b', raw):
            inline = False
        elif inline:
            require(re.match(r'\s*(?:callq?|calll|lcall|bl|blx|blr)\b', raw, re.I) is None,
                    'STACK_INLINE_CALL_UNREVIEWED')
    frame_pointer = False
    arm_restores = None
    arm_rows = {}
    if target.startswith('armv7-'):
        from prove_sensitive_arm_frames import instructions
        arm_rows = dict(instructions(body))
    raw_lines = body.splitlines()
    for index, raw in enumerate(raw_lines):
        line = ' '.join(raw.split('# ', 1)[0].split())
        if not line or line.startswith(('.', '#', ';')) or line.endswith(':'):
            continue
        line = arm_rows.get(index, line.lower())
        if target.startswith(('x86_64-', 'i686-')):
            instruction = re.fullmatch(r'([a-z][a-z0-9]*)\s*(.*)', line)
            if instruction is None:
                continue
            opcode, operands = instruction.groups()
            if (re.fullmatch(r'mov[ql] %(?:r|e)sp, %(?:r|e)bp', line)
                    or re.fullmatch(r'lea[ql] \d+\(%(?:r|e)sp\), %(?:r|e)bp', line)):
                frame_pointer = True
            elif (re.fullmatch(r'pop[ql] %(?:r|e)bp', line)
                  and terminates_after_pop(raw_lines[index + 1:])):
                # This restore terminates its path. A second epilogue later
                # in textual order still receives the original frame pointer.
                continue
            elif operands.endswith(('%rbp', '%ebp')) and not opcode.startswith(('cmp', 'test', 'push')):
                frame_pointer = False
            if opcode in {'enter', 'enterq', 'enterl'}:
                raise StackCheckError('STACK_DYNAMIC_ALLOCATION_UNBOUNDED')
            if opcode in {'leave', 'leaveq', 'leavel'}:
                require(frame_pointer, 'STACK_DYNAMIC_ALLOCATION_UNBOUNDED')
                frame_pointer = False
                continue
            destination = operands.rsplit(',', 1)[-1].strip()
            if opcode.startswith('xchg') and re.search(r'%(?:r|e)sp\b', operands):
                raise StackCheckError('STACK_DYNAMIC_ALLOCATION_UNBOUNDED')
            if destination not in {'%rsp', '%esp'} or opcode.startswith(('cmp', 'test', 'bt')):
                continue
            allowed = (
                re.fullmatch(r'(?:sub|add)[ql] \$-?\d+, %(?:r|e)sp', line)
                or re.fullmatch(r'and[ql] \$-\d+, %(?:r|e)sp', line)
                or re.fullmatch(r'lea[ql] -?\d*\(%(?:r|e)sp\), %(?:r|e)sp', line)
                or (frame_pointer and re.fullmatch(r'(?:mov[ql] %(?:r|e)bp|lea[ql] -?\d*\(%(?:r|e)bp\)), %(?:r|e)sp', line))
                or ('windows' in target and line == 'subq %rax, %rsp'
                    and re.search(r'movl\s+\$\d+, %eax\s*\n\s*callq\s+__chkstk\s*\n\s*subq\s+%rax, %rsp', body))
            )
            require(bool(allowed), 'STACK_DYNAMIC_ALLOCATION_UNBOUNDED')
        elif target.startswith('aarch64-'):
            if re.fullmatch(r'(?:mov x29, sp|add x29, sp, #\d+)', line):
                frame_pointer = True
            elif re.match(r'(?:mov|add|sub|ldr|ldp)\s+x29\b', line):
                frame_pointer = False
            postindexed = re.search(r'\[sp\], (.*)', line)
            if postindexed:
                require(re.fullmatch(r'#\d+', postindexed[1]) is not None
                        or (re.fullmatch(r'ldr xzr, \[sp\], #-\d+', line) is not None
                            and int(postindexed[1][2:]) % 16 == 0),
                        'STACK_DYNAMIC_ALLOCATION_UNBOUNDED')
            if re.match(r'\w+\s+sp,', line) and not line.startswith(('cmp ', 'cmn ', 'tst ')):
                require(re.fullmatch(r'(?:sub|add) sp, sp, #\d+(?:, lsl #\d+)?', line) is not None
                        or (frame_pointer and line == 'mov sp, x29'),
                        'STACK_DYNAMIC_ALLOCATION_UNBOUNDED')
        elif target.startswith('armv7-'):
            # Fixed ELF metadata supplies the frame size. Reject a variable
            # stack pivot even if that metadata happens to say zero bytes.
            if re.match(r'(?:mov|add|sub|and|bic|bfc|ldr)\w*\s+sp,', line):
                if arm_restores is None:
                    from prove_sensitive_arm_frames import fixed_register_restores
                    arm_restores, _gap = fixed_register_restores(body)
                require(re.fullmatch(r'(?:add|sub)(?:w|eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?'
                                     r'(?:\.w)? sp, (?:sp, )?#\d+', line) is not None
                        or index in arm_restores,
                        'STACK_DYNAMIC_ALLOCATION_UNBOUNDED')
            require(re.search(r'\bpop\w*\s+\{[^}]*\bsp\b', line) is None,
                    'STACK_DYNAMIC_ALLOCATION_UNBOUNDED')
