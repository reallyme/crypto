# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check the Cargo reader used by the native verification tools."""

from pathlib import Path
from runpy import run_path
import unittest


ROOT = Path(__file__).resolve().parents[1]
decode = run_path(str(ROOT / "scripts/gen/cargo_metadata.py"))["decode_cargo_metadata"]


class CargoMetadataTests(unittest.TestCase):
    def setUp(self):
        self.metadata = (
            b'{"packages":[{"name":"sample","version":"1.0.0","manifest_path":"/sample/Cargo.toml",'
            b'"source":null,"publish":null,"dependencies":[{"name":"local","req":"^1","source":null}]}]}'
        )

    def test_bytes_and_text_retain_package_and_dependency_evidence(self):
        for source in (self.metadata, self.metadata.decode("utf8")):
            with self.subTest(kind=type(source)):
                package = decode(source)["packages"][0]
                self.assertEqual(package["manifest_path"], "/sample/Cargo.toml")
                self.assertEqual(package["dependencies"][0]["req"], "^1")
                self.assertIsNone(package["publish"])

    def test_malformed_or_ambiguous_metadata_is_rejected(self):
        for source in (
            self.metadata.replace(b'"name":', b'"name":"other","name":'),
            self.metadata.replace(b'"req":"^1"', b'"req":false'),
            self.metadata.replace(b'"source":null', b'"source":123'),
            self.metadata.replace(b'"publish":null', b'"publish":[null]'),
            self.metadata.replace(b'"version":"1.0.0",', b''),
            self.metadata.replace(b'"source":null', b'"source":NaN'),
            b'[]', b'{}', b'\xff', b'[' * 5000 + b']' * 5000,
        ):
            with self.subTest(source=source[:50]):
                with self.assertRaisesRegex(ValueError, "^invalid Cargo metadata$"):
                    decode(source)


if __name__ == "__main__":
    unittest.main()
