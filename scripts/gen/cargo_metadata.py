# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Generated from publication.proto by generate_publication.mjs.
import json


def _is_cargo_dependency(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "name" in record and isinstance(record["name"], str)
        and "req" in record and isinstance(record["req"], str)
        and "source" in record and (record["source"] is None or isinstance(record["source"], str))
        and ("package" not in record or (record["package"] is None or isinstance(record["package"], str)))
        and ("kind" not in record or (record["kind"] is None or isinstance(record["kind"], str)))
        and ("path" not in record or isinstance(record["path"], str))
    )


def _is_cargo_package(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "name" in record and isinstance(record["name"], str)
        and "version" in record and isinstance(record["version"], str)
        and "publish" in record and (record["publish"] is None or (isinstance(record["publish"], list) and all(isinstance(item, str) for item in record["publish"])))
        and "dependencies" in record and (isinstance(record["dependencies"], list) and all(_is_cargo_dependency(item) for item in record["dependencies"]))
        and ("manifest_path" not in record or isinstance(record["manifest_path"], str))
        and ("source" not in record or (record["source"] is None or isinstance(record["source"], str)))
    )


def _is_cargo_metadata(record: object) -> bool:
    return (
        isinstance(record, dict)
        and "packages" in record and (isinstance(record["packages"], list) and all(_is_cargo_package(item) for item in record["packages"]))
        and ("workspace_root" not in record or isinstance(record["workspace_root"], str))
        and ("target_directory" not in record or isinstance(record["target_directory"], str))
    )


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate Cargo metadata field")
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("invalid Cargo metadata number")


def decode_cargo_metadata(source: bytes | str) -> dict[str, object]:
    try:
        value = json.loads(source, object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
    except (RecursionError, ValueError):
        raise ValueError("invalid Cargo metadata") from None
    if not _is_cargo_metadata(value):
        raise ValueError("invalid Cargo metadata")
    return value
