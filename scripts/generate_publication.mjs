// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { readDescriptor } from "./generate_descriptor_reader.mjs";

const namespace = "reallyme.crypto.tooling.v1";
const option = (value, name) => value.options?.[`[${namespace}.${name}]`] === true;

export function publicationSchema() {
  const run = args => execFileSync("buf", args, {
    cwd: new URL("../", import.meta.url), timeout: 30_000, maxBuffer: 1_048_576,
  });
  run(["lint", "contracts/tooling"]);
  return readDescriptor(run(["build", "contracts/tooling", "--as-file-descriptor-set",
    "--exclude-source-info", "--exclude-imports", "-o", "-#format=json"]));
}

const scalar = new Map([
  ["TYPE_STRING", "text"], ["TYPE_BOOL", "boolean"], ["TYPE_UINT32", "uint32"], ["TYPE_UINT64", "safeId"],
]);

// These are the native JSON formats emitted by external commands. In
// particular, a numeric string cannot stand in for an exact run identifier.
export function publicationReaders(document) {
  const [file] = document.file;
  if (document.file.length !== 1 || file.package !== namespace || file.service || file.enumType ||
      !file.messageType?.length) throw new TypeError("invalid publication schema");
  const messages = new Map(file.messageType.map(item => ["." + namespace + "." + item.name, item]));
  const validators = new Map();
  const models = new Map();
  const readers = [];
  function visit(message, ancestors) {
    if (!message?.field?.length || !/^[A-Z][a-zA-Z0-9]*$/u.test(message.name) || message.nestedType ||
        ancestors.includes(message)) throw new TypeError("invalid publication message");
    const name = "is" + message.name;
    if (validators.has(name)) return name;
    const keys = new Set();
    const model = [];
    const fields = message.field.map(field => {
      const key = field.jsonName;
      const repeated = field.label === "LABEL_REPEATED";
      if (typeof key !== "string" || !/^[a-z][a-zA-Z0-9_]*$/u.test(key) || keys.has(key) ||
          (!repeated && field.label !== "LABEL_OPTIONAL") || (!repeated && option(field, "absent_list")) ||
          (field.oneofIndex !== undefined && !field.proto3Optional)) throw new TypeError("invalid publication field");
      keys.add(key);
      const type = field.type === "TYPE_MESSAGE" ? visit(messages.get(field.typeName), [...ancestors, message]) :
        scalar.get(field.type);
      if (!type) throw new TypeError("unsupported publication field");
      const nullable = option(field, "nullable");
      const optional = field.proto3Optional || option(field, "absent_list");
      model.push({ key, type, repeated, nullable, optional });
      const value = "value." + key;
      let check = repeated ? `(Array.isArray(${value}) && ${value}.every(${type}))` : `${type}(${value})`;
      if (nullable) check = `(${value} === null || ${check})`;
      const present = `Object.hasOwn(value, "${key}")`;
      return optional ? `(!${present} || ${check})` : `${present} && ${check}`;
    });
    models.set(name, model);
    validators.set(name, `const ${name} = value => object(value) &&\n  ${fields.join(" &&\n  ")};`);
    return name;
  }
  for (const message of file.messageType) {
    const array = option(message, "array_input");
    if (!array && !option(message, "input")) continue;
    if (array && option(message, "input")) throw new TypeError("ambiguous publication input");
    const check = visit(message, []);
    const valid = array ? `Array.isArray(value) && value.every(${check})` : `${check}(value)`;
    readers.push(`export function decode${message.name}${array ? "s" : ""}(source) {
  const value = JSON.parse(source);
  if (!(${valid})) throw new TypeError("invalid ${message.name} record");
  return value;
}`);
  }
  if (validators.size !== file.messageType.length) throw new TypeError("unreachable publication schema");
  const definitions = Array.from(validators.values()).join("\n\n");
  const javascript = `// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from publication.proto by generate_publication.mjs.
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
const safeId = value => Number.isSafeInteger(value) && value >= 0;
const uint32 = value => safeId(value) && value <= 0xffffffff;

${definitions}

${readers.join("\n\n")}
`;
  return { javascript, python: cargoReader(models) };
}

// Native verification runs without a JavaScript or protobuf runtime. Emit
// only the Cargo subtree from the same validated field model.
function cargoReader(models) {
  const checks = new Map();
  const validator = name => "_" + name.replace(/[A-Z]/gu, letter => "_" + letter.toLowerCase());
  function emit(name) {
    if (checks.has(name)) return;
    const fields = models.get(name);
    if (!fields) throw new TypeError("unsupported Cargo metadata type");
    const lines = fields.map(({ key, type, repeated, nullable, optional }) => {
      const value = `record["${key}"]`;
      if (type !== "text") emit(type);
      const valid = item => type === "text" ? `isinstance(${item}, str)` : `${validator(type)}(${item})`;
      let check = repeated ? `(isinstance(${value}, list) and all(${valid("item")} for item in ${value}))` : valid(value);
      if (nullable) check = `(${value} is None or ${check})`;
      return optional ? `("${key}" not in record or ${check})` : `"${key}" in record and ${check}`;
    });
    checks.set(name, `def ${validator(name)}(record: object) -> bool:
    return (
        isinstance(record, dict)
        and ${lines.join("\n        and ")}
    )`);
  }
  emit("isCargoMetadata");
  return `# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Generated from publication.proto by generate_publication.mjs.
import json


${[...checks.values()].join("\n\n\n")}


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
`;
}
