// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { format } from "./generate_rust_views.mjs";
import { fixtureDescriptor } from "./generate_vector_views.mjs";
import { pythonReaders } from "./generate_python_readers.mjs";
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
export function publicationReaders(document, inventory = fixtureDescriptor()) {
  const [file] = document.file;
  if (document.file.length !== 1 || file.package !== namespace || file.service || file.enumType ||
      !file.messageType?.length) throw new TypeError("invalid publication schema");
  const messages = new Map(file.messageType.map(item => ["." + namespace + "." + item.name, item]));
  const validators = new Map();
  const owners = new Map();
  const models = new Map();
  const readers = [];
  function visit(message, ancestors) {
    if (!message?.field?.length || !/^[A-Z][a-zA-Z0-9]*$/u.test(message.name) || message.nestedType ||
        ancestors.includes(message)) throw new TypeError("invalid publication message");
    const name = "is" + message.name;
    if (owners.has(name) && owners.get(name) !== message) throw new TypeError("ambiguous tooling record");
    owners.set(name, message);
    if (validators.has(name)) return name;
    const keys = new Set();
    const model = [];
    const fields = message.field.map(field => {
      const key = field.jsonName;
      const repeated = field.label === "LABEL_REPEATED";
      if (typeof key !== "string" || !/^[a-zA-Z][a-zA-Z0-9_-]*$/u.test(key) || keys.has(key) ||
          (!repeated && field.label !== "LABEL_OPTIONAL") || (!repeated && option(field, "absent_list")) ||
          (field.oneofIndex !== undefined && !field.proto3Optional)) throw new TypeError("invalid publication field");
      keys.add(key);
      const type = field.type === "TYPE_MESSAGE" ? visit(messages.get(field.typeName), [...ancestors, message]) :
        scalar.get(field.type);
      if (!type) throw new TypeError("unsupported publication field");
      const nullable = option(field, "nullable");
      const optional = field.proto3Optional || option(field, "absent_list");
      model.push({ key, type, repeated, nullable, optional });
      const value = key.includes("-") ? `value["${key}"]` : "value." + key;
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
    if (option(message, "python_fixture")) continue;
    if (!array && !option(message, "input")) continue;
    if (array && option(message, "input")) throw new TypeError("ambiguous publication input");
    const check = visit(message, []);
    const valid = array ? `Array.isArray(value) && value.every(${check})` : `${check}(value)`;
    if (option(message, "canonical_file")) {
      if (array) throw new TypeError("unsupported publication file");
      readers.push(`export function encode${message.name}(value) {
  if (!${check}(value)) throw new TypeError("invalid ${message.name} record");
  const source = JSON.stringify(value, null, 2) + "\\n";
  if (!${check}(JSON.parse(source))) throw new TypeError("invalid serialized ${message.name} record");
  return source;
}

export function decode${message.name}(source) {
  const value = JSON.parse(source);
  if (encode${message.name}(value) !== source) throw new TypeError("noncanonical ${message.name} record");
  return value;
}`);
      continue;
    }
    readers.push(`export function decode${message.name}${array ? "s" : ""}(source) {
  const value = JSON.parse(source);
  if (!(${valid})) throw new TypeError("invalid ${message.name} record");
  return value;
}`);
  }
  // Read the existing manifest contract directly. The tooling schema
  // must not acquire a parallel definition of the SDK fixture inventory.
  const [vectors] = inventory.file;
  if (vectors?.package !== "reallyme.crypto.vectors.v1") throw new TypeError("missing vector schema");
  for (const message of vectors.messageType) messages.set("." + vectors.package + "." + message.name, message);
  const manifest = visit(messages.get("." + vectors.package + ".Manifest"), []);
  readers.push(`export function decodeVectorManifest(source) {
  const value = JSON.parse(source);
  if (!${manifest}(value)) throw new TypeError("invalid vector manifest");
  return value;
}`);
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
  // Keep native-only fixtures out of the JavaScript publication surface.
  const fixtures = file.messageType.filter(message => option(message, "python_fixture")).map(message => {
    const array = option(message, "array_input");
    const canonical = option(message, "canonical_file");
    if (array === option(message, "input") || (canonical && array)) throw new TypeError("invalid fixture shape");
    visit(message, []);
    return { root: message.name, array, canonical };
  });
  if (!file.messageType.every(message => owners.get("is" + message.name) === message)) throw new TypeError("unreachable publication schema");
  return {
    javascript,
    reference: referenceBinding(file),
    fixtures: pythonReaders(models, fixtures, "publication", "fixture"),
    python: pythonReaders(models, ["CargoMetadata"], "publication"),
    external: pythonReaders(models, ["ExternalProvenance"], "publication", "external provenance"),
  };
}

// The reference crate owns the serde implementation. Its archive is
// digest-pinned by the conformance harness, and the Python projection
// checks both documents against the schema at the subprocess boundary.
function referenceBinding(file) {
  const selection = "[" + namespace + ".reference_array_element]";
  const rows = file.messageType.filter(message => message.options?.[selection] !== undefined);
  const row = rows[0];
  const element = row?.options?.[selection];
  if (rows.length !== 1 || row.name !== "ScheduleRow" || !option(row, "array_input") ||
      !option(row, "python_fixture") || element !== "hpke_ref::test_vectors::TestVector") {
    throw new TypeError("invalid reference fixture binding");
  }
  return format([
    "// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited",
    "//",
    "// SPDX-License-Identifier: MIT OR Apache-2.0",
    "",
    `// Generated from publication.proto (${row.name}) by generate_publication.mjs.`,
    `use ${element} as Row;`,
    "pub(super) fn decode(source: &[u8]) -> Result<Vec<Row>, serde_json::Error> {",
    "    serde_json::from_slice(source)",
    "}",
    "pub(super) fn encode(rows: &[Row]) -> Result<Vec<u8>, serde_json::Error> {",
    "    let mut output = serde_json::to_vec_pretty(rows)?;",
    "    output.push(b'\\n');",
    "    Ok(output)",
    "}",
  ]);
}
