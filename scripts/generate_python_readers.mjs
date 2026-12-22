// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Native verification runs without a JavaScript or protobuf runtime. Emit
// only the requested subtrees from the same validated field model.
export function pythonReaders(models, roots, schema, description = schema === "publication" ? "Cargo metadata" : "vector metadata") {
  const checks = new Map();
  const validator = name => "_" + name.replace(/[A-Z]/gu, letter => "_" + letter.toLowerCase());
  const active = new Set();
  function emit(name, closed) {
    if (checks.has(name)) return;
    if (active.has(name)) throw new TypeError("recursive verification input");
    active.add(name);
    const fields = models.get(name);
    if (!fields) throw new TypeError("unsupported verification input type");
    const lines = fields.map(({ key, type, repeated, nullable, optional }) => {
      const value = `record["${key}"]`;
      function valid(item) {
        if (type === "text") return `isinstance(${item}, str)`;
        if (type === "uint32") return `(type(${item}) is int and 0 <= ${item} <= 0xffffffff)`;
        emit(type, closed);
        return `${validator(type)}(${item})`;
      }
      let check = repeated ? `(isinstance(${value}, list) and all(${valid("item")} for item in ${value}))` : valid(value);
      if (nullable) check = `(${value} is None or ${check})`;
      return optional ? `("${key}" not in record or ${check})` : `"${key}" in record and ${check}`;
    });
    if (closed) lines.unshift(`len(record) == ${fields.length}`);
    active.delete(name);
    checks.set(name, `def ${validator(name)}(record: object) -> bool:
    return (
        isinstance(record, dict)
        and ${lines.join("\n        and ")}
    )`);
  }
  const readers = roots.map(entry => {
    const { root, array, canonical } = typeof entry === "string" ? { root: entry } : entry;
    const name = "is" + root;
    emit(name, canonical);
    const suffix = validator(root).slice(1);
    const check = array ? `(isinstance(value, list) and all(${validator(name)}(row) for row in value))`
      : `${validator(name)}(value)`;
    const result = array ? "list[dict[str, object]]" : "dict[str, object]";
    const writer = canonical ? `def encode${suffix}(value: object) -> str:
    if not ${check}:
        raise ValueError("invalid ${description}")
    return json.dumps(value, allow_nan=False, indent=2) + "\\n"


` : "";
    const verify = canonical ? `
    if encode${suffix}(value) != (source.decode("utf-8") if isinstance(source, bytes) else source):
        raise ValueError("noncanonical ${description}")` : "";
    return `${writer}def decode${suffix}(source: bytes | str) -> ${result}:
    try:
        value = json.loads(source, object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
    except (RecursionError, ValueError):
        raise ValueError("invalid ${description}") from None
    if not ${check}:
        raise ValueError("invalid ${description}")${verify}
    return value`;
  });
  return `# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Generated from ${schema}.proto by generate_${schema === "publication" ? "publication" : "vector_views"}.mjs.
import json


${[...checks.values()].join("\n\n\n")}


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate ${description} field")
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("invalid ${description} number")


${readers.join("\n\n\n")}
`;
}
