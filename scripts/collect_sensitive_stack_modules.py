# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Conservatively compose separately compiled IR and its actual machine frames.

This is an analysis graph, not replacement product code. Weak definitions keep
all linker-selectable bodies. Private functions, globals, types and metadata
remain scoped to their original compilation unit.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

from inspect_sensitive_stack_depth import definitions, signature
from resolve_sensitive_stack_calls import arguments
from sensitive_stack_error import require
from parse_sensitive_globals import global_definition

SYMBOL = r"[-\w.$]+"
FUNCTION = re.compile(r"^(define [^\n]*)\n(.*?)^}", re.M | re.S)
TOKENS = re.compile(r'@[-\w.$]+|%(?:"(?:\\.|[^"\\])*"|[-\w.$]+)|![0-9]+|#[0-9]+|"(?:\\.|[^"\\])*"')
WEAK = re.compile(r"\b(?:linkonce_odr|weak_odr)\b")
BOUNDARY = ("sensitive_stack6invoke", "sensitive_stack10with_stack", "RetiredStack", "zeroize_stack")


@dataclass(frozen=True)
class MachineModule:
    ir: str
    assembly: str


@dataclass(frozen=True)
class CollectedModules:
    ir: str
    assembly: str
    synthetic_frames: frozenset[str]


def rewrite_tokens(source: str, globals_by_name: dict[str, str], types: dict[str, str],
                   attribute_offset: int, metadata_offset: int) -> str:
    def token(match: re.Match) -> str:
        value = match[0]
        if value.startswith('@'):
            return '@' + globals_by_name.get(value[1:], value[1:])
        if value.startswith('%'):
            return '%' + types.get(value[1:], value[1:])
        if value.startswith('#'):
            return '#' + str(int(value[1:]) + attribute_offset)
        if value.startswith('!'):
            return '!' + str(int(value[1:]) + metadata_offset)
        return value
    return TOKENS.sub(token, source)


def resolve_aliases(ir: str, assembly: str, target: str) -> tuple[str, str]:
    aliases = {}
    kept = []
    for line in ir.splitlines():
        match = re.match(rf'^@({SYMBOL}) = .*\balias\b', line)
        if match is None:
            kept.append(line)
            continue
        destination = re.search(rf', ptr @({SYMBOL})\s*$', line)
        require(destination is not None, 'STACK_MODULE_ALIAS_UNREVIEWED')
        if destination is not None:
            aliases[match[1]] = destination[1]
    for alias in aliases:
        seen = {alias}
        name = aliases[alias]
        while name in aliases:
            require(name not in seen, 'STACK_MODULE_ALIAS_CYCLE')
            seen.add(name)
            name = aliases[name]
        aliases[alias] = name
    source = rewrite_tokens('\n'.join(kept), aliases, {}, 0, 0)
    prefix = '_' if 'apple' in target else ''
    asm_names = {prefix + name: prefix + destination for name, destination in aliases.items()}
    machine = re.sub(r'[-\w.$]+', lambda m: asm_names.get(m[0], m[0]), assembly)
    return source, machine


def collect_modules(modules: list[MachineModule], target: str) -> CollectedModules:
    require(bool(modules), 'STACK_MODULES_MISSING')
    prepared = []
    attribute_offset = metadata_offset = 0
    for index, module in enumerate(modules):
        source = module.ir
        local = set(re.findall(rf'^@({SYMBOL}) = (?:private|internal)\b', source, re.M))
        # These lists retain addresses for the compiler/linker; they are not
        # program-addressable storage. Keep each unit's complete list scoped.
        for special in ('llvm.used', 'llvm.compiler.used'):
            if re.search(rf'^@{re.escape(special)} = appending global ', source, re.M):
                require(not any('@' + special in body for _header, body in FUNCTION.findall(source)),
                        'STACK_MODULE_COMPILER_METADATA_ACCESS')
                local.add(special)
        local.update(re.findall(rf'^define (?:private|internal)\b[^\n@]*@({SYMBOL})\(', source, re.M))
        renamed = {name: name + f'$module${index}' for name in local}
        types = {name: f'module{index}_type{slot}' for slot, name in enumerate(
            re.findall(r'^%("[^"\n]+"|[-\w.$]+) = type', source, re.M))}
        rewritten = rewrite_tokens(source, renamed, types, attribute_offset, metadata_offset)
        attribute_offset += max((int(x) for x in re.findall(r'^attributes #(\d+) =', source, re.M)), default=-1) + 1
        metadata_offset += max((int(x) for x in re.findall(r'^!(\d+) =', source, re.M)), default=-1) + 1
        prefix = '_' if 'apple' in target else ''
        asm_map = {prefix + name: prefix + value for name, value in renamed.items()}
        assembly = re.sub(r'[-\w.$]+', lambda m: asm_map.get(m[0], m[0]), module.assembly)
        # Non-emitted optimization hints cannot stand in for a linked body.
        rewritten = FUNCTION.sub(lambda m: '' if 'available_externally' in m[1] else m[0], rewritten)
        prepared.append([rewritten, assembly])

    occurrences: dict[str, list[tuple[int, str, str]]] = {}
    for index, (source, _assembly) in enumerate(prepared):
        for header, body in FUNCTION.findall(source):
            name = re.search(rf'@({SYMBOL})\(', header)
            require(name is not None, 'STACK_MODULE_SYMBOL_INVALID')
            if name is not None:
                occurrences.setdefault(name[1], []).append((index, header, body))
    replacements: dict[tuple[int, str], str] = {}
    attribute_groups = dict(re.findall(r'^attributes #(\d+) = \{([^\n]*)\}',
                                       '\n'.join(source for source, _assembly in prepared), re.M))

    def contract(header: str) -> str:
        header = re.sub(r'![\w.-]+ !\d+', '', header)
        header = re.sub(r'#(\d+)', lambda m: '{' + attribute_groups.get(m[1], '') + '}', header)
        # SSA parameter spelling is local; ABI and semantic attributes are
        # contracts, and must agree across every possible linked definition.
        header = re.sub(r'%[-\w.$]+', '%parameter', header)
        return ' '.join(header.split())
    unions = []
    synthetic = set()
    for name, choices in occurrences.items():
        if len(choices) == 1:
            continue
        require(all(WEAK.search(header) is not None for _i, header, _body in choices),
                'STACK_MODULE_STRONG_DEFINITION_CONFLICT')
        require(len({signature(header) for _i, header, _body in choices}) == 1,
                'STACK_MODULE_WEAK_ABI_CONFLICT')
        require(len({contract(header) for _i, header, _body in choices}) == 1,
                'STACK_MODULE_WEAK_CONTRACT_CONFLICT')
        # Boundary routines themselves must retain the reviewed exact sequence;
        # an abstract union is appropriate only for ordinary backend callees.
        require(not any(marker in name for marker in BOUNDARY),
                'STACK_MODULE_BOUNDARY_DUPLICATE')
        first_header = choices[0][1]
        params = arguments(first_header)
        branches = []
        result_type, _parameters, convention = signature(first_header)
        calling_convention = '' if convention == 'ccc' else convention + ' '
        for slot, (index, _header, _body) in enumerate(choices):
            variant = name + f'$variant${index}'
            replacements[index, name] = variant
            # Keep every linker-selectable return as well as every call. A
            # void dispatcher would lose pointer provenance for returned cells.
            returned = '' if result_type == 'void' else f'%choice{slot}_result = '
            value = '' if result_type == 'void' else f' %choice{slot}_result'
            branches.extend((f'choice{slot}:',
                f'  {returned}call {calling_convention}{result_type} @{variant}({", ".join(params)})',
                f'  ret {result_type}{value}'))
        cases = ' '.join(f'i32 {slot}, label %choice{slot}' for slot in range(1, len(choices)))
        dispatch = f'  switch i32 undef, label %choice0 [ {cases} ]'
        unions.append(first_header + '\n' + dispatch + '\n' + '\n'.join(branches) + '\n}')
        synthetic.add(name)
    for index, (source, assembly) in enumerate(prepared):
        def definition(match: re.Match) -> str:
            name = re.search(rf'@({SYMBOL})\(', match[1])
            if name is None or (index, name[1]) not in replacements:
                return match[0]
            variant = replacements[index, name[1]]
            header = match[1].replace('@' + name[1] + '(', '@' + variant + '(', 1)
            return header + '\n' + match[2] + '\n}'
        source = FUNCTION.sub(definition, source)
        prefix = '_' if 'apple' in target else ''
        for (owner, name), variant in replacements.items():
            if owner == index:
                assembly = re.sub(rf'^{re.escape(prefix + name)}:', prefix + variant + ':', assembly, flags=re.M)
        prepared[index] = [source, assembly]
    # Duplicate data definitions can have different vtables or state. Do not
    # choose the first or pretend their storage is interchangeable.
    globals_seen: set[str] = set()
    for source, _assembly in prepared:
        for name, value in re.findall(rf'^@({SYMBOL}) = (.*)', source, re.M):
            definition = global_definition(value)
            if definition and {'external', 'extern_weak'} & set(definition[2]):
                continue
            require(name not in globals_seen, 'STACK_MODULE_GLOBAL_DEFINITION_CONFLICT')
            globals_seen.add(name)
    sources = []
    for source, _assembly in prepared:
        lines = []
        for line in source.splitlines():
            declaration = re.match(rf'^@({SYMBOL}) = (.*)', line)
            definition = global_definition(declaration[2]) if declaration else None
            if (declaration and declaration[1] in globals_seen and definition
                    and {'external', 'extern_weak'} & set(definition[2])):
                continue
            lines.append(line)
        sources.append('\n'.join(lines))
    ir = '\n'.join(sources) + '\n' + '\n'.join(unions)
    ir, assembly = resolve_aliases(ir, '\n'.join(assembly for _source, assembly in prepared), target)
    # Catch any unsupported duplicate left by malformed input or new linkage.
    definitions(ir)
    return CollectedModules(ir, assembly, frozenset(synthetic))
