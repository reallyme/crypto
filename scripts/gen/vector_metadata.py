# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Generated from vectors.proto by generate_vector_views.mjs.
import json


def _is_p256_vector(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "alg" in record and isinstance(record["alg"], str)
        and "curve" in record and isinstance(record["curve"], str)
        and "secret_key" in record and isinstance(record["secret_key"], str)
        and "public_key_compressed" in record and isinstance(record["public_key_compressed"], str)
        and "public_key_uncompressed" in record and isinstance(record["public_key_uncompressed"], str)
        and "ecdsa_message" in record and isinstance(record["ecdsa_message"], str)
        and "ecdsa_signature_der" in record and isinstance(record["ecdsa_signature_der"], str)
        and "peer_secret_key" in record and isinstance(record["peer_secret_key"], str)
        and "peer_public_key_compressed" in record and isinstance(record["peer_public_key_compressed"], str)
        and "peer_public_key_uncompressed" in record and isinstance(record["peer_public_key_uncompressed"], str)
        and "shared_secret" in record and isinstance(record["shared_secret"], str)
        and "signature_der_nonminimal_sequence_length" in record and isinstance(record["signature_der_nonminimal_sequence_length"], str)
        and "signature_der_indefinite_sequence_length" in record and isinstance(record["signature_der_indefinite_sequence_length"], str)
        and "signature_der_nonminimal_integer_length" in record and isinstance(record["signature_der_nonminimal_integer_length"], str)
        and "public_key_hybrid_even" in record and isinstance(record["public_key_hybrid_even"], str)
        and "public_key_hybrid_odd" in record and isinstance(record["public_key_hybrid_odd"], str)
    )


def _is_rsa_vector(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "alg" in record and isinstance(record["alg"], str)
        and "key_format" in record and isinstance(record["key_format"], str)
        and "public_key_der" in record and isinstance(record["public_key_der"], str)
        and "message" in record and isinstance(record["message"], str)
        and "pkcs1v15_sha1_signature" in record and isinstance(record["pkcs1v15_sha1_signature"], str)
        and "pkcs1v15_sha256_signature" in record and isinstance(record["pkcs1v15_sha256_signature"], str)
        and "pkcs1v15_sha384_signature" in record and isinstance(record["pkcs1v15_sha384_signature"], str)
        and "pkcs1v15_sha512_signature" in record and isinstance(record["pkcs1v15_sha512_signature"], str)
        and "pss_sha256_mgf1_sha256_salt_len" in record and (type(record["pss_sha256_mgf1_sha256_salt_len"]) is int and 0 <= record["pss_sha256_mgf1_sha256_salt_len"] <= 0xffffffff)
        and "pss_sha256_mgf1_sha256_signature" in record and isinstance(record["pss_sha256_mgf1_sha256_signature"], str)
        and "pss_sha1_mgf1_sha1_salt_len" in record and (type(record["pss_sha1_mgf1_sha1_salt_len"]) is int and 0 <= record["pss_sha1_mgf1_sha1_salt_len"] <= 0xffffffff)
        and "pss_sha1_mgf1_sha1_signature" in record and isinstance(record["pss_sha1_mgf1_sha1_signature"], str)
        and "pss_sha384_mgf1_sha384_salt_len" in record and (type(record["pss_sha384_mgf1_sha384_salt_len"]) is int and 0 <= record["pss_sha384_mgf1_sha384_salt_len"] <= 0xffffffff)
        and "pss_sha384_mgf1_sha384_signature" in record and isinstance(record["pss_sha384_mgf1_sha384_signature"], str)
        and "pss_sha512_mgf1_sha512_salt_len" in record and (type(record["pss_sha512_mgf1_sha512_salt_len"]) is int and 0 <= record["pss_sha512_mgf1_sha512_salt_len"] <= 0xffffffff)
        and "pss_sha512_mgf1_sha512_signature" in record and isinstance(record["pss_sha512_mgf1_sha512_signature"], str)
    )


def _is_jwk_vector(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "alg" in record and isinstance(record["alg"], str)
        and "public_key" in record and isinstance(record["public_key"], str)
        and "public_key_length" in record and (type(record["public_key_length"]) is int and 0 <= record["public_key_length"] <= 0xffffffff)
        and "kty" in record and isinstance(record["kty"], str)
        and "crv" in record and isinstance(record["crv"], str)
        and "jwk_jcs" in record and isinstance(record["jwk_jcs"], str)
        and ("multikey" not in record or (record["multikey"] is None or isinstance(record["multikey"], str)))
        and "multikey_status" in record and isinstance(record["multikey_status"], str)
    )


def _is_jwk_vectors(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "vectors" in record and (isinstance(record["vectors"], list) and all(_is_jwk_vector(item) for item in record["vectors"]))
    )


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate vector metadata field")
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("invalid vector metadata number")


def decode_p256_vector(source: bytes | str) -> dict[str, object]:
    try:
        value = json.loads(source, object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
    except (RecursionError, ValueError):
        raise ValueError("invalid vector metadata") from None
    if not _is_p256_vector(value):
        raise ValueError("invalid vector metadata")
    return value


def decode_rsa_vector(source: bytes | str) -> dict[str, object]:
    try:
        value = json.loads(source, object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
    except (RecursionError, ValueError):
        raise ValueError("invalid vector metadata") from None
    if not _is_rsa_vector(value):
        raise ValueError("invalid vector metadata")
    return value


def decode_jwk_vectors(source: bytes | str) -> dict[str, object]:
    try:
        value = json.loads(source, object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
    except (RecursionError, ValueError):
        raise ValueError("invalid vector metadata") from None
    if not _is_jwk_vectors(value):
        raise ValueError("invalid vector metadata")
    return value
