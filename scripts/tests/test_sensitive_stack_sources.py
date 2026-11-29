# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Keep table-ownership assumptions tied to genuine, unchanged registry files."""

from pathlib import Path
import hashlib
import io
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_sensitive_backend_sources import reviewed_backend_sources, verify_archive_sources
from sensitive_stack_error import StackCheckError


class BackendSourceTests(unittest.TestCase):
    def fixture(self, root: Path, member: str = 'example-1/src/lib.rs', *, link: bool = False):
        archive, source = root / 'example-1.crate', root / 'example-1'
        (source / 'src').mkdir(parents=True)
        (source / 'src/lib.rs').write_bytes(b'pub struct Example;\n')
        with tarfile.open(archive, 'w:gz') as output:
            info = tarfile.TarInfo(member)
            data = b'pub struct Example;\n'
            info.size = len(data)
            if link:
                info.type, info.linkname, info.size = tarfile.SYMTYPE, '/outside', 0
            output.addfile(info, io.BytesIO(data) if not link else None)
        return archive, source, hashlib.sha256(archive.read_bytes()).hexdigest()

    def test_compiled_sources_must_match_the_checked_archive(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive, source, checksum = self.fixture(Path(temporary))
            verify_archive_sources(archive, source, checksum, 'example-1')
            (source / 'src/lib.rs').write_bytes(b'pub struct Changed;\n')
            with self.assertRaisesRegex(StackCheckError, 'STACK_SOURCE_DIRECTORY_CHANGED'):
                verify_archive_sources(archive, source, checksum, 'example-1')

    def test_extra_build_inputs_and_replaced_archives_reject(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive, source, checksum = self.fixture(Path(temporary))
            (source / 'build.rs').write_bytes(b'fn main() {}\n')
            with self.assertRaisesRegex(StackCheckError, 'STACK_SOURCE_DIRECTORY_CHANGED'):
                verify_archive_sources(archive, source, checksum, 'example-1')
            with self.assertRaisesRegex(StackCheckError, 'STACK_SOURCE_ARCHIVE_CHANGED'):
                verify_archive_sources(archive, source, '0' * 64, 'example-1')

    def test_archive_paths_and_links_cannot_escape_the_package(self) -> None:
        for member, link in (('../outside', False), ('other/src/lib.rs', False),
                             ('example-1/src/lib.rs', True)):
            with self.subTest(member=member, link=link), tempfile.TemporaryDirectory() as temporary:
                archive, source, checksum = self.fixture(Path(temporary), member, link=link)
                with self.assertRaisesRegex(StackCheckError, 'STACK_SOURCE_ARCHIVE_INVALID'):
                    verify_archive_sources(archive, source, checksum, 'example-1')

    def test_an_unreviewed_registry_graph_cannot_claim_source_ownership(self) -> None:
        for package in ({'name': 'p256', 'version': '0.14.0'},
                        {'name': 'p256', 'version': '0.14.1', 'source': 'registry+https://github.com/rust-lang/crates.io-index'},
                        {'name': 'p256', 'version': '0.14.0', 'source': 'registry+https://github.com/rust-lang/crates.io-index',
                         'checksum': '0' * 64}):
            with self.subTest(package=package), self.assertRaisesRegex(StackCheckError, 'STACK_TABLE_SOURCE_UNREVIEWED'):
                reviewed_backend_sources({'package': [package]}, {'packages': []})


if __name__ == '__main__':
    unittest.main()
