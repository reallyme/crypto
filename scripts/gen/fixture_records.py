# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Generated from publication.proto by generate_publication.mjs.
import json


def _is_schedule_encryption(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "nonce" in record and isinstance(record["nonce"], str)
        and "aad" in record and isinstance(record["aad"], str)
        and "pt" in record and isinstance(record["pt"], str)
        and "ct" in record and isinstance(record["ct"], str)
    )


def _is_schedule_export(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "exporter_context" in record and isinstance(record["exporter_context"], str)
        and "L" in record and (type(record["L"]) is int and 0 <= record["L"] <= 0xffffffff)
        and "exported_value" in record and isinstance(record["exported_value"], str)
    )


def _is_schedule_row(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "mode" in record and (type(record["mode"]) is int and 0 <= record["mode"] <= 0xffffffff)
        and "kem_id" in record and (type(record["kem_id"]) is int and 0 <= record["kem_id"] <= 0xffffffff)
        and "kdf_id" in record and (type(record["kdf_id"]) is int and 0 <= record["kdf_id"] <= 0xffffffff)
        and "aead_id" in record and (type(record["aead_id"]) is int and 0 <= record["aead_id"] <= 0xffffffff)
        and "skRm" in record and isinstance(record["skRm"], str)
        and "pkRm" in record and isinstance(record["pkRm"], str)
        and "ikmE" in record and isinstance(record["ikmE"], str)
        and "enc" in record and isinstance(record["enc"], str)
        and "info" in record and isinstance(record["info"], str)
        and "shared_secret" in record and isinstance(record["shared_secret"], str)
        and ("key_schedule_context" not in record or isinstance(record["key_schedule_context"], str))
        and ("secret" not in record or isinstance(record["secret"], str))
        and "key" in record and isinstance(record["key"], str)
        and "base_nonce" in record and isinstance(record["base_nonce"], str)
        and "exporter_secret" in record and isinstance(record["exporter_secret"], str)
        and ("psk" not in record or isinstance(record["psk"], str))
        and ("psk_id" not in record or isinstance(record["psk_id"], str))
        and "encryptions" in record and (isinstance(record["encryptions"], list) and all(_is_schedule_encryption(item) for item in record["encryptions"]))
        and "exports" in record and (isinstance(record["exports"], list) and all(_is_schedule_export(item) for item in record["exports"]))
    )


def _is_acvp_case(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "dk" in record and isinstance(record["dk"], str)
        and ("c" not in record or isinstance(record["c"], str))
        and ("k" not in record or isinstance(record["k"], str))
        and ("reason" not in record or isinstance(record["reason"], str))
    )


def _is_acvp_group(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "function" in record and isinstance(record["function"], str)
        and "parameterSet" in record and isinstance(record["parameterSet"], str)
        and "tests" in record and (isinstance(record["tests"], list) and all(_is_acvp_case(item) for item in record["tests"]))
    )


def _is_acvp_document(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "testGroups" in record and (isinstance(record["testGroups"], list) and all(_is_acvp_group(item) for item in record["testGroups"]))
    )


def _is_prime_group_domain(record: object) -> bool:
    return (
        isinstance(record, dict)
        and len(record) == 5
        and "p" in record and isinstance(record["p"], str)
        and "q" in record and isinstance(record["q"], str)
        and "a" in record and isinstance(record["a"], str)
        and "b" in record and isinstance(record["b"], str)
        and "generator" in record and isinstance(record["generator"], str)
    )


def _is_field_encoding(record: object) -> bool:
    return (
        isinstance(record, dict)
        and len(record) == 2
        and "input" in record and isinstance(record["input"], str)
        and "expected" in record and isinstance(record["expected"], str)
    )


def _is_prime_group_answers(record: object) -> bool:
    return (
        isinstance(record, dict)
        and len(record) == 13
        and "multiple_2" in record and isinstance(record["multiple_2"], str)
        and "multiple_3" in record and isinstance(record["multiple_3"], str)
        and "multiple_6" in record and isinstance(record["multiple_6"], str)
        and "multiple_11" in record and isinstance(record["multiple_11"], str)
        and "multiple_22" in record and isinstance(record["multiple_22"], str)
        and "multiple_33" in record and isinstance(record["multiple_33"], str)
        and "multiple_66" in record and isinstance(record["multiple_66"], str)
        and "negative_generator" in record and isinstance(record["negative_generator"], str)
        and "reduction_input" in record and isinstance(record["reduction_input"], str)
        and "reduction_expected" in record and isinstance(record["reduction_expected"], str)
        and "field_encodings" in record and (isinstance(record["field_encodings"], list) and all(_is_field_encoding(item) for item in record["field_encodings"]))
        and "leading_zero_scalar" in record and isinstance(record["leading_zero_scalar"], str)
        and "leading_zero_element" in record and isinstance(record["leading_zero_element"], str)
    )


def _is_prime_group_record(record: object) -> bool:
    return (
        isinstance(record, dict)
        and len(record) == 3
        and "group" in record and isinstance(record["group"], str)
        and "domain" in record and _is_prime_group_domain(record["domain"])
        and "answers" in record and _is_prime_group_answers(record["answers"])
    )


def _is_prime_group_document(record: object) -> bool:
    return (
        isinstance(record, dict)
        and len(record) == 3
        and "schema_version" in record and (type(record["schema_version"]) is int and 0 <= record["schema_version"] <= 0xffffffff)
        and "sources" in record and (isinstance(record["sources"], list) and all(isinstance(item, str) for item in record["sources"]))
        and "groups" in record and (isinstance(record["groups"], list) and all(_is_prime_group_record(item) for item in record["groups"]))
    )


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate fixture field")
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("invalid fixture number")


def decode_schedule_row(source: bytes | str) -> list[dict[str, object]]:
    try:
        value = json.loads(source, object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
    except (RecursionError, ValueError):
        raise ValueError("invalid fixture") from None
    if not (isinstance(value, list) and all(_is_schedule_row(row) for row in value)):
        raise ValueError("invalid fixture")
    return value


def decode_acvp_document(source: bytes | str) -> dict[str, object]:
    try:
        value = json.loads(source, object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
    except (RecursionError, ValueError):
        raise ValueError("invalid fixture") from None
    if not _is_acvp_document(value):
        raise ValueError("invalid fixture")
    return value


def encode_prime_group_document(value: object) -> str:
    if not _is_prime_group_document(value):
        raise ValueError("invalid fixture")
    return json.dumps(value, allow_nan=False, indent=2) + "\n"


def decode_prime_group_document(source: bytes | str) -> dict[str, object]:
    try:
        value = json.loads(source, object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
    except (RecursionError, ValueError):
        raise ValueError("invalid fixture") from None
    if not _is_prime_group_document(value):
        raise ValueError("invalid fixture")
    if encode_prime_group_document(value) != (source.decode("utf-8") if isinstance(source, bytes) else source):
        raise ValueError("noncanonical fixture")
    return value
