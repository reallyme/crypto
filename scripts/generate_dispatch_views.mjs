// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { dispatchProofs } from "./generate_dispatch_proofs.mjs";
import { format, header } from "./generate_rust_views.mjs";

const traits = ["#[derive(Debug, Clone, Copy, PartialEq, Eq)]", "#[non_exhaustive]"];

function selection(type, entries) {
  const prefix = type.replace(/([a-z])([A-Z])/gu, "$1_$2").toUpperCase() + "_";
  if (!entries?.length || entries[0].name !== prefix + "UNSPECIFIED" || entries[0].number !== 0) {
    throw new TypeError("invalid provider sentinel");
  }
  const lines = ["/// Validated " + type + " selection without the unspecified sentinel.", ...traits, "pub enum " + type + " {"];
  for (const entry of entries.slice(1)) {
    if (!entry.name.startsWith(prefix) || entry.number <= 0) throw new TypeError("unknown provider selection");
    const words = entry.name.slice(prefix.length).toLowerCase().split("_");
    const variant = words.map(word => word[0].toUpperCase() + word.slice(1)).join("");
    lines.push("/// " + words.join(" ") + ".", variant + ",");
  }
  lines.push("}");
  return lines;
}

export function dispatchViews(document) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const enums = new Map(files.flatMap(file => file.enumType ?? []).map(type => [type.name, type.value]));
  const records = new Map(files.flatMap(file => file.messageType ?? []).map(type => [type.name, type.field]));
  function project(name) {
    const fields = records.get(name);
    if (!fields?.length) throw new TypeError("missing provider message");
    return fields.map((field, i) => {
      const type = field.typeName?.replace(/^\.reallyme\.crypto\.v1\./u, "");
      if (field.number !== i + 1 || field.label !== "LABEL_OPTIONAL" || field.oneofIndex !== undefined ||
          field.proto3Optional || (field.type !== "TYPE_ENUM" || !enums.has(type)) &&
          !(field.type === "TYPE_MESSAGE" && type === "ProviderDecision")) {
        throw new TypeError("incompatible provider field");
      }
      return [field.name, type === "KeyAlgorithm" ? "Algorithm" : type];
    });
  }
  const fields = project("ProviderDecision");
  const inputs = project("ProviderDecisionRequest");
  const outputs = project("ProviderDecisionResult");
  if (inputs.length !== 2 || inputs.some(([key, type], i) => key !== fields[i]?.[0] || type !== fields[i]?.[1]) ||
      outputs.length !== 1 || outputs[0][1] !== "ProviderDecision") throw new TypeError("invalid provider query");
  const lines = [...header];
  const selections = new Set(fields.map(([, type]) => type));
  for (const type of enums.keys()) {
    if (selections.has(type)) lines.push(...selection(type, enums.get(type)));
  }
  lines.push("/// Non-secret decision computed from the compiled provider policy.", ...traits, "pub struct ProviderDecision {");
  for (const [key, type] of fields) lines.push("/// " + key.replaceAll("_", " ") + ".", "pub " + key + ": " + type + ",");
  lines.push("}", "impl ProviderDecision {", "/// True only when the provider was selected.", "#[must_use]",
    "pub fn is_selected(self) -> bool { self.disposition == ProviderDisposition::Selected } }",
    "/// Resolve policy without executing cryptographic work.", "#[must_use]",
    "pub fn provider_decision(" + inputs.map(([key, type]) => key + ": " + type).join(", ") + ") -> ProviderDecision {",
    "provider_decision_for_lane(" + inputs.map(([key]) => key).join(", ") + ", compiled_lane()) }");
  return new Map([["provider.rs", format(lines)], ...dispatchProofs(document)]);
}
