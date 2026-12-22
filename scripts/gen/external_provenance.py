# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Generated from publication.proto by generate_publication.mjs.
import json


def _is_corpus_license(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "declared" in record and isinstance(record["declared"], str)
        and "note" in record and isinstance(record["note"], str)
    )


def _is_corpus_source(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "source_id" in record and isinstance(record["source_id"], str)
        and "name" in record and isinstance(record["name"], str)
        and "website_url" in record and isinstance(record["website_url"], str)
        and "source_tree_url" in record and isinstance(record["source_tree_url"], str)
        and "commit" in record and isinstance(record["commit"], str)
        and ("schema_or_revision" not in record or isinstance(record["schema_or_revision"], str))
        and ("retrieved_at" not in record or isinstance(record["retrieved_at"], str))
        and "license" in record and _is_corpus_license(record["license"])
    )


def _is_corpus_coverage(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "reallyme_algorithm" in record and isinstance(record["reallyme_algorithm"], str)
        and "source_id" in record and isinstance(record["source_id"], str)
        and "status" in record and isinstance(record["status"], str)
        and "upstream_path" in record and (record["upstream_path"] is None or isinstance(record["upstream_path"], str))
    )


def _is_corpus_file(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "source_id" in record and isinstance(record["source_id"], str)
        and "upstream_url" in record and isinstance(record["upstream_url"], str)
        and "local_path" in record and isinstance(record["local_path"], str)
        and "sha256" in record and isinstance(record["sha256"], str)
        and "format" in record and isinstance(record["format"], str)
    )


def _is_derived_file(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "source_id" in record and isinstance(record["source_id"], str)
        and "generator" in record and isinstance(record["generator"], str)
        and "input_path" in record and isinstance(record["input_path"], str)
        and "local_path" in record and isinstance(record["local_path"], str)
        and "reference_archive_url" in record and isinstance(record["reference_archive_url"], str)
        and "reference_archive_sha256" in record and isinstance(record["reference_archive_sha256"], str)
        and "sha256" in record and isinstance(record["sha256"], str)
        and "format" in record and isinstance(record["format"], str)
    )


def _is_external_provenance(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "schema_version" in record and (type(record["schema_version"]) is int and 0 <= record["schema_version"] <= 0xffffffff)
        and "retrieved_at" in record and isinstance(record["retrieved_at"], str)
        and "sources" in record and (isinstance(record["sources"], list) and all(_is_corpus_source(item) for item in record["sources"]))
        and "coverage" in record and (isinstance(record["coverage"], list) and all(_is_corpus_coverage(item) for item in record["coverage"]))
        and "files" in record and (isinstance(record["files"], list) and all(_is_corpus_file(item) for item in record["files"]))
        and "derived_files" in record and (isinstance(record["derived_files"], list) and all(_is_derived_file(item) for item in record["derived_files"]))
    )


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate external provenance field")
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("invalid external provenance number")


def decode_external_provenance(source: bytes | str) -> dict[str, object]:
    try:
        value = json.loads(source, object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
    except (RecursionError, ValueError):
        raise ValueError("invalid external provenance") from None
    if not _is_external_provenance(value):
        raise ValueError("invalid external provenance")
    return value
