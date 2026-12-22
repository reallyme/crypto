# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the generated verification readers with the checked-in fixtures."""

from pathlib import Path
from runpy import run_path
import hashlib
import re
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
READERS = run_path(str(ROOT / "scripts/gen/vector_metadata.py"))


class VectorMetadataTests(unittest.TestCase):
    def test_malformed_jwk_inputs_are_byte_exact(self):
        prepare = run_path(str(ROOT / "scripts/prepare_fuzz_seeds.py"))["prepare"]
        with tempfile.TemporaryDirectory() as temporary:
            prepare(Path(temporary))
            for index, digest in enumerate((
                "33206099a66c9a249f0213a81c00403833c484018a4a4daa968979061a2b3439",
                "c0e84e247805ec24e577b9ba85b10728fc78274803ad9fb46db12252d110b1f9",
            )):
                seed = Path(temporary) / "jwk_multikey" / str(index)
                self.assertEqual(hashlib.sha256(seed.read_bytes()).hexdigest(), digest)


    def test_published_schedules_and_acvp_require_typed_unambiguous_fields(self):
        readers = run_path(str(ROOT / "scripts/gen/fixture_records.py"))
        external = ROOT / "vectors/external"
        schedules = readers["decode_schedule_row"]
        for path in (external / "hpke").glob("*.json"):
            self.assertTrue(schedules(path.read_bytes()))
        source = (external / "hpke/rfc9180_test_vectors.json").read_bytes()
        for value in (b"{}", b"[null]", source.replace(b"{", b'{"mode":false,', 1),
                      source.replace(b'"exports"', b'"missing"', 1)):
            with self.assertRaises(ValueError):
                schedules(value)
        acvp = readers["decode_acvp_document"]
        corpus = (external / "nist-acvp/ml-kem/encap-decap/internalProjection.json").read_bytes()
        self.assertTrue(acvp(corpus)["testGroups"])
        with self.assertRaises(ValueError):
            acvp(corpus.replace(b'"tests"', b'"missing"', 1))

    def test_prime_group_documents_preserve_fixture_bytes_and_reject_unknown_fields(self):
        readers = run_path(str(ROOT / "scripts/gen/fixture_records.py"))
        source = (ROOT / "crates/crypto/tests/prime_groups/known_answers.json").read_bytes()
        decode = readers["decode_prime_group_document"]
        encode = readers["encode_prime_group_document"]
        value = decode(source)
        self.assertEqual(encode(value).encode(), source)
        with self.assertRaises(ValueError):
            decode(source + b" ")
        with self.assertRaises(ValueError):
            encode(dict(value, schema_version=True))
        value["groups"][0]["answers"]["extra"] = ""
        with self.assertRaises(ValueError):
            encode(value)

    def test_external_inventory_requires_unique_fields_and_both_file_digests(self):
        source = (ROOT / "vectors/external/provenance.json").read_bytes()
        decode = run_path(str(ROOT / "scripts/gen/external_provenance.py"))["decode_external_provenance"]
        record = decode(source)
        self.assertTrue(record["files"])
        self.assertTrue(record["derived_files"])
        for invalid in (
            source.replace(b'"sha256"', b'"other"', 1),
            source.replace(b'"reference_archive_sha256"', b'"other"', 1),
            source.replace(b'"schema_version":', b'"schema_version":2,"schema_version":', 1),
        ):
            with self.assertRaisesRegex(ValueError, "^invalid external provenance$"):
                decode(invalid)

    def test_required_fields_and_duplicate_keys(self):
        for name, method in (
            ("p256", "decode_p256_vector"),
            ("rsa", "decode_rsa_vector"),
            ("jwk", "decode_jwk_vectors"),
        ):
            with self.subTest(name=name):
                source = (ROOT / "vectors" / (name + ".json")).read_bytes()
                decode = READERS[method]
                self.assertTrue(decode(source))
                for invalid in (source[:-5], b"{}", source.replace(b"{", b'{"alg":"other",', 2)):
                    with self.assertRaisesRegex(ValueError, "^invalid vector metadata$"):
                        decode(invalid)

    def test_nested_unsigned_length_does_not_accept_boolean_or_overflow(self):
        source = (ROOT / "vectors/jwk.json").read_bytes()
        for invalid in (b"true", b"-1", b"4294967296", b"null"):
            changed, count = re.subn(rb'("public_key_length":\s*)[0-9]+', lambda match: match[1] + invalid, source, count=1)
            self.assertEqual(count, 1)
            with self.assertRaisesRegex(ValueError, "^invalid vector metadata$"):
                READERS["decode_jwk_vectors"](changed)


if __name__ == "__main__":
    unittest.main()
