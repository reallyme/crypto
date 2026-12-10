# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify the registry sources whose private table ownership the model uses."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path, PurePosixPath
import tarfile
import re
import subprocess

from sensitive_stack_error import require

REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
REVIEWED_PACKAGES = {
    'p256': ('0.14.0', 'd2c9239b2dbc807adbbe147e8cf72ea7450c3a0aabe62cb8e75ff4ec22e1f72a'),
    'p384': ('0.14.0', 'd17b851e6b3e378ab4ecb07fa2ed23f4d15f075735f8fec9fa1e7bdce5f8301f'),
    'p521': ('0.14.1', '8e6634cd83c1e13e476d1ffefb06c9c070ec60c3f556cd6f5191fe495759dc08'),
    'primefield': ('0.14.0', 'c555a6e4eb7d4e158fcb028c835c3b8642206ddc279b5c6b202ef9a8bdb592f4'),
    'primeorder': ('0.14.0', '5c9f42978c78a00e3d68f69fc03e57a234debae69da4020a4fb588fcdcd07b06'),
}
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_SOURCE_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class ReviewedSources:
    packages: frozenset[str]
    tables: frozenset[str] = frozenset()


def verify_archive_sources(archive: Path, source: Path, expected: str, package: str) -> None:
    require(not archive.is_symlink() and archive.is_file()
            and archive.stat().st_size <= MAX_ARCHIVE_BYTES, 'STACK_SOURCE_ARCHIVE_INVALID')
    with archive.open('rb') as stream:
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == expected,
                'STACK_SOURCE_ARCHIVE_CHANGED')
    require(not source.is_symlink() and source.is_dir(), 'STACK_SOURCE_DIRECTORY_INVALID')
    root, files, total = source.resolve(strict=True), set(), 0
    with tarfile.open(archive, 'r:gz') as entries:
        for item in entries:
            path = PurePosixPath(item.name)
            require(not path.is_absolute() and '\\' not in item.name
                    and path.parts and path.parts[0] == package
                    and all(part not in {'', '.', '..'} for part in path.parts),
                    'STACK_SOURCE_ARCHIVE_INVALID')
            if item.isdir():
                continue
            require(item.isfile() and len(path.parts) > 1, 'STACK_SOURCE_ARCHIVE_INVALID')
            relative = Path(*path.parts[1:])
            require(relative not in files, 'STACK_SOURCE_ARCHIVE_INVALID')
            files.add(relative)
            total += item.size
            require(item.size >= 0 and total <= MAX_SOURCE_BYTES, 'STACK_SOURCE_ARCHIVE_INVALID')
            actual = root / relative
            require(actual.is_file() and not actual.is_symlink()
                    and actual.resolve(strict=True).is_relative_to(root), 'STACK_SOURCE_DIRECTORY_CHANGED')
            stored = entries.extractfile(item)
            require(stored is not None, 'STACK_SOURCE_ARCHIVE_INVALID')
            if stored is not None:
                with stored, actual.open('rb') as compiled:
                    require(hashlib.file_digest(stored, 'sha256').digest()
                            == hashlib.file_digest(compiled, 'sha256').digest(),
                            'STACK_SOURCE_DIRECTORY_CHANGED')
    require(bool(files), 'STACK_SOURCE_ARCHIVE_INVALID')
    # Additional source/build inputs must not hide behind a genuine archive.
    for actual in root.rglob('*'):
        require(not actual.is_symlink(), 'STACK_SOURCE_DIRECTORY_CHANGED')
        if actual.is_file():
            relative = actual.relative_to(root)
            require(relative in files or relative.as_posix() in {'.cargo-ok', '.cargo-checksum.json'},
                    'STACK_SOURCE_DIRECTORY_CHANGED')


def reviewed_backend_sources(lock: dict, metadata: dict) -> ReviewedSources:
    verified = set()
    for name, (version, checksum) in REVIEWED_PACKAGES.items():
        locked = [package for package in lock.get('package', []) if package.get('name') == name]
        require(len(locked) == 1 and locked[0].get('version') == version
                and locked[0].get('source') == REGISTRY and locked[0].get('checksum') == checksum,
                'STACK_TABLE_SOURCE_UNREVIEWED')
        packages = [package for package in metadata.get('packages', []) if package.get('name') == name]
        require(len(packages) == 1 and packages[0].get('version') == version
                and packages[0].get('source') == REGISTRY, 'STACK_TABLE_SOURCE_UNREVIEWED')
        source = Path(packages[0]['manifest_path']).parent
        require(source.name == f'{name}-{version}' and source.parent.parent.name == 'src',
                'STACK_SOURCE_DIRECTORY_INVALID')
        archive = source.parent.parent.parent / 'cache' / source.parent.name / f'{name}-{version}.crate'
        verify_archive_sources(archive, source, checksum, f'{name}-{version}')
        verified.add(name)
    return ReviewedSources(frozenset(verified))


def bind_table_symbols(sources: ReviewedSources, output: Path, compiler: str, target: str) -> ReviewedSources:
    """Use the registry crates' pre-LTO symbols, not a name found in user IR."""
    sysroot = Path(subprocess.check_output([compiler, '--print', 'sysroot'], text=True).strip())
    version = subprocess.check_output([compiler, '-vV'], text=True)
    host = re.search(r'^host: ([-\w]+)$', version, re.M)
    require(host is not None, 'STACK_LLVM_HOST_UNAVAILABLE')
    if host is None:
        return sources
    binary = sysroot / 'lib/rustlib' / host[1] / 'bin/llvm-nm'
    if not binary.is_file():
        binary = binary.with_suffix('.exe')
    require(binary.is_file(), 'STACK_LLVM_TOOLS_UNAVAILABLE')
    tables = set()
    for crate in ('p384', 'p521'):
        libraries = list(output.rglob(f'lib{crate}-*.rlib'))
        require(len(libraries) == 1, 'STACK_TABLE_INPUT_AMBIGUOUS')
        symbols = subprocess.check_output([binary, '--defined-only', '--extern-only',
                                           '--format=posix', libraries[0]], text=True,
                                          stderr=subprocess.DEVNULL)
        if 'apple' in target:
            symbols = re.sub(r'^__R', '_R', symbols, flags=re.M)
        candidates = set(re.findall(rf'^(_R[-\w.$]*_4{crate}10arithmetic6tables15BASEPOINT_TABLE) [BDR] ',
                                     symbols, re.M))
        require(len(candidates) == 1, 'STACK_TABLE_INPUT_AMBIGUOUS')
        tables.update(candidates)
    return ReviewedSources(sources.packages, frozenset(tables))
