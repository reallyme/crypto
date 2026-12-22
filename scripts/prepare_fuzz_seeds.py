# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build replay inputs from tracked conformance vectors, separate from local fuzz state."""

import base64
import sys
from pathlib import Path
from runpy import run_path

VECTORS = Path(__file__).resolve().parents[1] / "vectors"


def decode(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def prepare(destination: Path) -> None:
    readers = run_path(str(VECTORS.parent / "scripts/gen/vector_metadata.py"))
    point = readers["decode_p256_vector"]((VECTORS / "p256.json").read_bytes())
    compressed = decode(point["public_key_compressed"])
    public = decode(point["public_key_uncompressed"])
    signature = decode(point["ecdsa_signature_der"])
    message = decode(point["ecdsa_message"])
    # The reader header selects P-256, SHA-256, DER, then the signature length.
    reader = bytes([0, 0, 0, len(signature)]) + decode(point["secret_key"]) + public + signature + message
    rsa = decode(readers["decode_rsa_vector"]((VECTORS / "rsa.json").read_bytes())["public_key_der"])
    # The public-key split hint is a single byte. Keep the standalone DER
    # input intact and also exercise a truncated key with a signature suffix.
    inputs = {
        "rsa_der": [b"\\x02" + rsa, b"\\x02\\xff" + rsa, b"\\x03\\x30\\x80"],
        "p256_point": [compressed, public, compressed[:-1], signature],
        "key_encodings": [public, compressed, signature, decode(point["signature_der_nonminimal_integer_length"])],
        "reader_primitives": [reader, reader[:-len(message) - 1], bytes(256)],
        # Preserve duplicate members and truncation exactly as captured.
        # Parsing and re-encoding these fixtures would destroy the test.
        "jwk_multikey": [
            (VECTORS / "negative/jwk-duplicate-key.invalid").read_bytes(),
            (VECTORS / "negative/jwk-truncated.invalid").read_bytes(),
        ],
    }
    for vector in readers["decode_jwk_vectors"]((VECTORS / "jwk.json").read_bytes())["vectors"]:
        inputs["jwk_multikey"].append(vector["jwk_jcs"].encode("utf-8"))
    for target, seeds in inputs.items():
        directory = destination / target
        directory.mkdir(parents=True)
        for index, seed in enumerate(seeds):
            (directory / str(index)).write_bytes(seed)


if __name__ == "__main__":
    prepare(Path(sys.argv[1]))
