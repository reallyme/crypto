// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { typescriptIdentifier } from "./generate_algorithm_views.mjs";

const lower = name => name[0].toLowerCase() + name.slice(1);

// The facade owns copies of decoded fields. protobuf-es may retain slices of
// its input so never wipe or transfer ownership of the caller's buffer.
export function valueAdapters(profiles, records) {
  const selectors = new Set();
  const payloads = new Set();
  const types = new Set();
  const identifiers = new Set();
  const methods = [];
  for (const [name, message, selector, payload] of profiles) {
    const data = records.get(message);
    const fields = data.filter(f => f.kind === "BYTES").map(f => f.key);
    const identity = data.find(f => f.kind === "CryptoAlgorithmIdentifier").key;
    const key = selector === "HpkeSuite" ? "suite" : identity;
    const id = lower(selector);
    const fn = lower(name);
    const args = key + ": ReallyMe" + selector + ", " + payload + ": ReallyMe" + name;
    const result = "ReallyMe" + name + "ProtoValue";
    selectors.add("ReallyMe" + selector);
    payloads.add("ReallyMe" + name);
    payloads.add(result);
    types.add("type " + message);
    types.add(message + "Schema");
    identifiers.add(id + "FromIdentifier");
    identifiers.add(id + "IdentifierToProto");
    const admit = source => [
      '  if (' + source + ' == null) throw new ReallyMeCryptoError("invalid-input");',
      ...fields.map(field => "  const " + field + " = " + source + "." + field + ";"),
      ...fields.map(field => "  ensureByteArrayAtMost(" + field + ", MAX_CRYPTO_INPUT_LENGTH);"),
    ];
    methods.push(
      "export const " + fn + "ToProto = (" + args + "): " + message + " => {",
      ...admit(payload), "  return create(" + message + "Schema, {",
      "    " + identity + ": " + id + "IdentifierToProto(" + key + "),",
      ...fields.map(f => "    " + f + ","), "  });", "};", "",
      "export const " + fn + "ToProtoBytes = (" + args + "): Uint8Array =>",
      "  encodeValue(" + message + "Schema, " + fn + "ToProto(" + key + ", " + payload + "));", "",
      "export const " + fn + "FromProto = (value: " + message + "): " + result + " => {",
      ...admit("value"), "  return {",
      "    " + key + ": " + id + "FromIdentifier(value." + identity + "),", "    " + payload + ": {",
      ...fields.map(f => "      " + f + ": new Uint8Array(" + f + "),"), "    },", "  };", "};", "",
      "export const " + fn + "FromProtoBytes = (bytes: Uint8Array): " + result + " =>",
      "  decodeValue(" + message + "Schema, bytes, " + fn + "FromProto);", "",
    );
  }
  const imports = (names, path, kind = "") => ["import " + kind + "{",
    ...[...names].map(name => "  " + name + ","), '} from "' + path + '.js";'];
  return [
    'import { create, fromBinary, toBinary, type DescMessage, type MessageShape } from "@bufbuild/protobuf";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import { bestEffortClear, ensureByteArrayAtMost, MAX_CRYPTO_INPUT_LENGTH } from "../validateBytes.js";',
    ...imports(selectors, "./algorithms", "type "), ...imports(payloads, "./sdk-models", "type "),
    ...imports(identifiers, "./protoIdentifiers"), ...imports(types, "../proto/generated/reallyme/crypto/v1/crypto_pb"), "",
    "function encodeValue<D extends DescMessage>(schema: D, value: MessageShape<D>): Uint8Array {",
    "  const bytes = toBinary(schema, value);",
    "  if (bytes.length > MAX_CRYPTO_INPUT_LENGTH) {",
    "    // Only the serializer's new output is ours to clear. The message borrows caller buffers.",
    "    bestEffortClear(bytes);", '    throw new ReallyMeCryptoError("invalid-input");', "  }",
    "  return bytes;", "}", "",
    "function decodeValue<D extends DescMessage, T>(", "  schema: D,", "  bytes: Uint8Array,", "  project: (value: MessageShape<D>) => T,", "): T {",
    "  try {", "    ensureByteArrayAtMost(bytes, MAX_CRYPTO_INPUT_LENGTH);", "    return project(fromBinary(schema, bytes));",
    "  } catch (error) {", "    if (error instanceof ReallyMeCryptoError) throw error;",
    '    throw new ReallyMeCryptoError("invalid-input");', "  }", "}", "", ...methods,
  ].join("\n");
}

export function swiftValueAdapter({name, message, selector, payload, fields, wireFields, algorithm, group}) {
  const fn = lower(name);
  const id = lower(selector);
  const key = group.find(([, type]) => type === "ReallyMe" + selector)[0];
  const type = "ReallyMeCryptoProto.ReallyMeProto" + message;
  const result = "ReallyMe" + name + "ProtoValue";
  const args = "    " + key + ": ReallyMe" + selector + ",\n    " + payload + ": ReallyMe" + name;
  const identifier = id + "IdentifierToProto(" + key + ")";
  const encode = message === "CryptoKeyPair"
    ? ["    keyPairToProto(", "      algorithm: " + identifier + ",",
       fields.map(f => "      " + f.key + ": " + payload + "." + f.key).join(",\n") + ")"]
    : ["    var proto = " + type + "()", "    proto." + algorithm.key + " = " + identifier,
       ...wireFields.map(f => "    proto." + f.key + " = Data(" + payload + "." + f.key + ")"), "    return proto"];
  const values = group.map(([field, model]) => {
    if (field === payload) {
      return "      " + field + ": " + model + "(\n" +
        fields.map(f => "        " + f.key + ": Array(value." + f.key + ")").join(",\n") + ")";
    }
    return "      " + field + ": try " + id + "(\n        fromIdentifier: value." + algorithm.key +
      ", isPresent: value.hasAlgorithm)";
  });
  return [
    "  public static func " + fn + "ToProto(", args, "  ) -> " + type + " {", ...encode, "  }", "",
    "  public static func " + fn + "ToProtoBytes(", args, "  ) throws(ReallyMeCryptoError) -> [UInt8] {",
    ...fields.map(f => "    guard " + payload + "." + f.key + ".count <= maxProtoMessageBytes else { throw .invalidInput }"),
    "    return try serialized(" + fn + "ToProto(" + key + ": " + key + ", " + payload + ": " + payload + "))", "  }", "",
    "  public static func " + fn + "(", "    fromProto value: " + type,
    "  ) throws(ReallyMeCryptoError) -> " + result + " {",
    ...fields.map(f => "    guard value." + f.key + ".count <= maxProtoMessageBytes else { throw .invalidInput }"),
    "    return " + result + "(",
    values.join(",\n"), "    )", "  }", "",
    "  public static func " + fn + "(fromProtoBytes bytes: [UInt8]) throws(ReallyMeCryptoError)",
    "    -> " + result, "  {", "    try " + fn + "(fromProto: decoded(bytes))", "  }", "",
  ];
}

// Compute wire size before copying secrets into immutable ByteStrings. Empty
// proto3 bytes fields are omitted and the identifier is always present.
// Keep all Kotlin emitters on the repository's 120-column declaration style.
export function kotlinMethod(name, parameters, result, body = null) {
  const start = "    public fun " + name + "(";
  const end = "): " + result + (body === null ? " {" : " =");
  const compact = start + parameters.join(", ") + end;
  const lines = compact.length <= 120 ? [compact] :
    [start, ...parameters.map(parameter => "        " + parameter + ","), "    " + end];
  if (!body) return lines;
  if (body.length === 1 && lines.at(-1).length + 1 + body[0].length <= 120) {
    lines[lines.length - 1] += " " + body[0];
  } else if (body.length === 1 && body[0].length > 112) {
    const dot = body[0].indexOf(".");
    if (dot < 1) throw new Error("expected a qualified Kotlin provider call");
    lines.push("        " + body[0].slice(0, dot), "            " + body[0].slice(dot));
  } else {
    lines.push(...body.map(line => "        " + line));
  }
  return lines;
}

export function kotlinValueAdapter({name, message, selector, payload, fields, wireFields, algorithm}) {
  const key = selector === "HpkeSuite" ? "suite" : algorithm.key;
  const id = lower(selector);
  const fn = lower(name);
  const upper = key => key[0].toUpperCase() + key.slice(1);
  const number = field => message + "." + field.name.toUpperCase() + "_FIELD_NUMBER";
  const args = [key + ": ReallyMe" + selector, payload + ": ReallyMe" + name];
  const result = "ReallyMe" + name + "ProtoValue";
  return [
    ...kotlinMethod(fn + "ToProto", args, message),
    "        val identifier = " + id + "IdentifierToProto(" + key + ")",
    "        val size =",
    "            CodedOutputStream.computeMessageSize(" + number(algorithm) + ", identifier).toLong() +",
    ...wireFields.map((f, i) => "                encodedSize(" + number(f) + ", " + payload + "." + f.key + ")" +
      (i + 1 < wireFields.length ? " +" : "")),
    "        checkSize(size)",
    "        return " + message, "            .newBuilder()",
    "            .set" + upper(algorithm.key) + "(identifier)",
    ...wireFields.map(f => "            .set" + upper(f.key) + "(ByteString.copyFrom(" + payload + "." + f.key + "))"),
    "            .build()",
    "    }", "",
    ...kotlinMethod(fn + "ToProtoBytes", args, "ByteArray", [fn + "ToProto(" + key + ", " + payload + ").toByteArray()"]), "",
    "    public fun " + fn + "FromProto(value: " + message + "): " + result + " {",
    "        checkSize(value.serializedSize.toLong())",
    "        val " + key + " = " + id + "FromIdentifier(value." + algorithm.key + ", value.has" + upper(algorithm.key) + "())",
    "        return " + result + "(",
    "            " + key + " = " + key + ",",
    "            " + payload + " =", "                ReallyMe" + name + "(",
    ...fields.map(f => "                    " + f.key + " = value." + f.key + ".toByteArray(),"),
    "                ),",
    "        )",
    "    }", "",
    "    public fun " + fn + "FromProtoBytes(bytes: ByteArray): " + result + " =",
    "        try {",
    "            " + fn + "FromProto(" + message + ".parseFrom(checkedProtoBytes(bytes)))",
    "        } catch (_: InvalidProtocolBufferException) {",
    "            throw ReallyMeCryptoException.InvalidInput()",
    "        }", "",
  ];
}

export function kotlinKeyAdapters(imports, methods) {
  return [
    "package me.really.crypto.proto", "",
    "import com.google.protobuf.ByteString",
    "import com.google.protobuf.CodedOutputStream",
    "import com.google.protobuf.InvalidProtocolBufferException",
    ...[...imports, "import me.really.crypto.ReallyMeCryptoException"].sort(), "",
    "private fun checkSize(size: Long) {",
    "    if (size !in 0L..MAX_CRYPTO_PROTO_MESSAGE_BYTES.toLong()) throw ReallyMeCryptoException.InvalidInput()",
    "}", "",
    "private fun encodedSize(number: Int, bytes: ByteArray): Long {",
    "    if (bytes.isEmpty()) return 0L",
    "    checkSize(bytes.size.toLong())",
    "    return CodedOutputStream.computeByteArraySize(number, bytes).toLong()",
    "}", "",
    "public interface ReallyMeCryptoProtoKeyAdapters {",
    ...methods.slice(0, -1),
    "}", "",
  ].join("\n");
}

// A selected oneof can still contain an unknown enum number. Validate each
// leaf through the runtime enum, including the three independent HPKE IDs.
export function selectorChecks(records, document, statuses) {
  const families = document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.enumType ?? []).find(type => type.name === "CryptoAlgorithmFamily");
  const assignments = new Set(families.value.filter(entry => entry.number !== 0).map(entry => entry.name));
  const ktFamily = ["internal fun matchesFamily(value: CryptoAlgorithmIdentifier, family: CryptoAlgorithmFamily): Boolean =",
    "    when (value.algorithmCase) {"];
  const swiftFamily = ["func matchesFamily(",
    "  _ value: ReallyMeProtoCryptoAlgorithmIdentifier, _ family: ReallyMeProtoCryptoAlgorithmFamily",
    ") -> Bool {", "  switch value.algorithm {"];
  const branches = [];
  const ts = [
    "", "export const matchesFamily = (value: CryptoAlgorithmIdentifier, family: CryptoAlgorithmFamily): boolean => {",
    "  switch (value.algorithm.case) {"];
  const kt = ["internal fun declaredIdentifier(value: CryptoAlgorithmIdentifier): Boolean =",
    "    when (value.algorithmCase) {"];
  const swift = ["import ReallyMeCryptoProto", "",
    "func declaredIdentifier(_ value: ReallyMeProtoCryptoAlgorithmIdentifier) -> Bool {",
    "  switch value.algorithm {"];
  for (const field of records.get("CryptoAlgorithmIdentifier")) {
    const suite = field.kind === "HpkeSuiteIdentifier";
    // A multicodec key identifies a representation, not an operation family.
    if (field.kind !== "MulticodecKeyAlgorithm") {
      const name = suite ? "hpke" : field.name;
      const suffix = name.toUpperCase();
      const constant = "CRYPTO_ALGORITHM_FAMILY_" + suffix;
      if (!assignments.delete(constant)) throw new TypeError("missing or repeated provider family " + name);
      ktFamily.push("        CryptoAlgorithmIdentifier.AlgorithmCase." + field.name.toUpperCase() + " ->",
        "            family == CryptoAlgorithmFamily." + constant);
      swiftFamily.push("  case ." + field.key + ": return family == ." + (suite ? "hpke" : field.key));
      ts.push('    case "' + field.key + '": return family === CryptoAlgorithmFamily.' + suffix + ';');
    }
    const leaves = suite ? records.get(field.kind) : [field];
    branches.push({ field, suite, leaves });
    const checks = leaves.map(leaf => {
      const path = "value." + field.key + (suite ? "." + leaf.key : "") + "Value";
      const selected = "selected" + (suite ? "." + leaf.key : "");
      return {
        kt: path + " != 0 &&\n                me.really.crypto.v1." + leaf.kind + "\n                    .forNumber(" + path + ") != null",
        swift: selected + ".rawValue != 0 && ReallyMeProto" + leaf.kind + ".allCases.contains(" + selected + ")",
      };
    });
    kt.push("        CryptoAlgorithmIdentifier.AlgorithmCase." + field.name.toUpperCase() + " ->",
      "            " + checks.map(c => c.kt).join(" &&\n                "));
    swift.push("  case ." + field.key + "(let selected):",
      "    return " + checks.map(c => c.swift).join("\n      && "));
  }
  kt.push("        else -> false", "    }", "");
  swift.push("  case nil: return false", "  }", "}", "");
  kt.push(...ktFamily, "        else -> false", "    }", "");
  swift.push(...swiftFamily, "  default: return false", "  }", "}", "");
  ts.push("    default: return false;", "  }", "};", "");
  const verification = verificationChecks(statuses);
  return {kt: kt.concat(verification.kt), swift: swift.concat(verification.swift), ts: typescriptIdentifier(branches).concat(ts, verification.ts)};
}

// Mirror the wire contract in both directions. A new status needs an
// explicit decision about the presence of a structured error.
function verificationChecks(statuses) {
  const requiresError = new Map([["VALID", false], ["INVALID", false], ["ERROR", true]]);
  if (statuses.size !== requiresError.size || [...statuses.keys()].some(key => !requiresError.has(key))) {
    throw new TypeError("review verification status error presence");
  }
  const kt = ["internal fun consistentVerification(value: CryptoVerificationResult): Boolean =",
    "    when (value.status) {"];
  const swift = ["func consistentVerification(_ value: ReallyMeProtoCryptoVerificationResult) -> Bool {",
    "  switch value.status {"];
  const ts = ["export function consistentVerification(value: CryptoVerificationResult): boolean {",
    "  switch (value.status) {"];
  for (const [key, member] of statuses) {
    const present = requiresError.get(key);
    kt.push("        CryptoVerificationStatus." + member + " -> " + (present ? "" : "!") + "value.hasError()");
    swift.push("  case ." + key.toLowerCase() + ": return " + (present ? "" : "!") + "value.hasError");
    ts.push("    case CryptoVerificationStatus." + key + ": return value.error " + (present ? "!==" : "===") + " undefined;");
  }
  kt.push("        else -> false", "    }", "");
  swift.push("  default: return false", "  }", "}", "");
  ts.push("    default: return false;", "  }", "}", "");
  return {kt, swift, ts};
}

// Pair each binary decoder with its encoder and the same admission step.
// Verification retains a structured error. Capability sets project each
// member independently through the reviewed SDK status mapping.
export function statusAdapters(records) {
  const [set] = records.get("CryptoProviderCapabilitySet");
  const [algorithm, status, error] = records.get("CryptoVerificationResult");
  const [identifier, family, support, names, rust] = records.get(set.kind);
  const item = set.kind.replace(/^Crypto/u, "ReallyMe");
  const lines = [
    'import { create, fromBinary, toBinary } from "@bufbuild/protobuf";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import { ensureByteArrayAtMost, MAX_CRYPTO_INPUT_LENGTH } from "../validateBytes.js";',
    'import { checkedList } from "../validateList.js";',
    'import { consistentVerification, matchesFamily, requireIdentifier } from "./providerFamily.js";',
    'import { cryptoErrorToProto, cryptoWireErrorToProto, validatedWireError } from "./wireErrors.js";',
    'import { providerSupportStatusFromProto, providerSupportStatusToProto, type ' + item + ' } from "./sdk-models.js";',
    "import {",
    "  type " + algorithm.kind + ", " + status.kind + ",",
    ...[set.kind, set.kind + "Set", "CryptoVerificationResult"].map(name => "  type " + name + ", " + name + "Schema,"),
    '} from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";', "",
    "// Validate and serialize one owned snapshot. Never read a caller's status twice.",
    "function validateVerification(value: CryptoVerificationResult): CryptoVerificationResult {",
    "  const { " + [algorithm.key, status.key, error.key].join(", ") + ", $unknown } = value;",
    '  if ($unknown?.length) throw new ReallyMeCryptoError("invalid-input");',
    "  const result = create(CryptoVerificationResultSchema, {",
    "    " + algorithm.key + ": requireIdentifier(" + algorithm.key + "), " + status.key + ",",
    "  });",
    "  if (" + error.key + " !== undefined) {",
    "    const wire = validatedWireError(" + error.key + ");",
    '    if (!wire) throw new ReallyMeCryptoError("invalid-input");',
    "    result." + error.key + " = cryptoWireErrorToProto(wire);",
    "  }",
    '  if (!consistentVerification(result)) throw new ReallyMeCryptoError("invalid-input");',
    "  return result;", "}", "",
  ];
  for (const failure of [false, true]) {
    const parameter = failure ? "error: ReallyMeCryptoError" : "valid: boolean";
    const outcome = failure ? status.kind + ".ERROR" : "valid ? " + status.kind + ".VALID : " + status.kind + ".INVALID";
    lines.push("export function verification" + (failure ? "Error" : "Result") + "ToProto(",
      "  algorithm: " + algorithm.kind + ", " + parameter + ",", "): CryptoVerificationResult {",
      ...(failure ? [] : ['  if (typeof valid !== "boolean") throw new ReallyMeCryptoError("invalid-input");']),
      "  return create(CryptoVerificationResultSchema, {",
      "    " + algorithm.key + ": requireIdentifier(algorithm),", "    " + status.key + ": " + outcome + ",",
      ...(failure ? ["    " + error.key + ": cryptoErrorToProto(error),"] : []), "  });", "}", "");
  }
  lines.push("// Read each supplied field once. Even an SDK error thrown by a caller's getter",
    "// is untrusted and must not determine the reported status.",
    "function capabilityInput<T>(read: () => T): T {",
    '  try { return read(); } catch { throw new ReallyMeCryptoError("invalid-input"); }', "}", "");
  for (const encode of [true, false]) {
    const direction = encode ? "ToProto" : "FromProto";
    const [input, output] = encode ? [item, set.kind] : [set.kind, item];
    const collection = type => type === item ? "ReadonlyArray<" + item + ">" : set.kind + "Set";
    lines.push("export function providerCapability" + direction + "(value: " + input + "): " + output + " {",
      "  return capabilityInput(() => {",
      "    const algorithm = requireIdentifier(value." + identifier.key + ");",
      "    const { " + [family, rust, names, support].map(field => field.key).join(", ") + " } = value;",
      "    if (!matchesFamily(algorithm, " + family.key + ") || typeof " + rust.key + ' !== "boolean") {',
      '      throw new ReallyMeCryptoError("invalid-input");', "    }",
      "    return " + (encode ? "create(" + output + "Schema, " : "") + "{",
      "      " + identifier.key + ": algorithm, " + family.key + ", " + rust.key + ",",
      "      " + names.key + ": checkedList(" + names.key + ", name => {",
      '        if (typeof name !== "string") throw new ReallyMeCryptoError("invalid-input");',
      "        return name;", "      }),",
      "      " + support.key + ": providerSupportStatus" + direction + "(" + support.key + "),",
      "    }" + (encode ? ");" : ";"), "  });", "}", "",
      "export function providerCapabilitySet" + direction + "(value: " + collection(input) + "): " + collection(output) + " {",
      ...(encode ? ["  return capabilityInput(() => create(" + collection(output) + "Schema, {",
        "    " + set.key + ": checkedList(value, providerCapabilityToProto),", "  }));"] :
        ["  return capabilityInput(() => checkedList(value?." + set.key + ", providerCapabilityFromProto));"]), "}", "");
  }
  appendBinaryAdapters(lines, [
    ["verificationResult", "CryptoVerificationResult", "CryptoVerificationResult", "validateVerification", "validateVerification"],
    ["providerCapabilitySet", "ReadonlyArray<" + item + ">", set.kind + "Set", "providerCapabilitySetToProto", "providerCapabilitySetFromProto"],
  ]);
  return lines.join("\n");
}

export function jwkValueAdapters(records) {
  const [keys] = records.get("JsonWebKeySet");
  const single = keys.kind;
  const set = single + "Set";
  const lines = [
    'import { create, fromBinary, toBinary } from "@bufbuild/protobuf";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import { ensureByteArrayAtMost, MAX_CRYPTO_INPUT_LENGTH } from "../validateBytes.js";',
    'import { projectJwkSet, withJwkBoundaryErrors } from "./jwkOperations.js";',
    'import { jwkWire } from "../protoJwk.js";',
    'import type { ReallyMeJwkKey, ReallyMeJwksKeySet } from "./sdk-models.js";',
    'import { type ' + single + ', type ' + set + ', ' + single + 'Schema, ' + set + 'Schema } from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";', "",
    "export function jsonWebKeyToProto(key: ReallyMeJwkKey): " + single + " {",
    "  return withJwkBoundaryErrors(() => jwkWire.encode(key));", "}", "",
    "export function jsonWebKeyFromProto(value: " + single + "): ReallyMeJwkKey {",
    "  return withJwkBoundaryErrors(() => jwkWire.decode(value));", "}", "",
    "export function jsonWebKeySetToProto(keySet: ReallyMeJwksKeySet): " + set + " {",
    "  return withJwkBoundaryErrors(() => create(" + set + "Schema, {",
    "    " + keys.key + ": projectJwkSet(keySet, jwkWire.encode),", "  }));", "}", "",
    "export function jsonWebKeySetFromProto(value: " + set + "): ReallyMeJwksKeySet {",
    "  return withJwkBoundaryErrors(() => ({",
    "    " + keys.key + ": projectJwkSet(value, jwkWire.decode),", "  }));", "}", "",
  ];
  appendBinaryAdapters(lines, [
    [lower(single), "ReallyMeJwkKey", single, "jsonWebKeyToProto", "jsonWebKeyFromProto"],
    [lower(set), "ReallyMeJwksKeySet", set, "jsonWebKeySetToProto", "jsonWebKeySetFromProto"],
  ]);
  return lines.join("\n");
}

function appendBinaryAdapters(lines, adapters) {
  for (const [fn, type, wire, encode, decode] of adapters) {
    lines.push("export function " + fn + "ToProtoBytes(value: " + type + "): Uint8Array {",
      "  try {", "    const bytes = toBinary(" + wire + "Schema, " + encode + "(value));",
      "    ensureByteArrayAtMost(bytes, MAX_CRYPTO_INPUT_LENGTH);", "    return bytes;",
      '  } catch (error) {', '    if (error instanceof ReallyMeCryptoError) throw error;',
      '    throw new ReallyMeCryptoError("invalid-input");', "  }", "}", "",
      "export function " + fn + "FromProtoBytes(bytes: Uint8Array): " + type + " {", "  try {",
      "    ensureByteArrayAtMost(bytes, MAX_CRYPTO_INPUT_LENGTH);",
      "    return " + decode + "(fromBinary(" + wire + "Schema, bytes));",
      '  } catch (error) {', '    if (error instanceof ReallyMeCryptoError) throw error;',
      '    throw new ReallyMeCryptoError("invalid-input");', "  }", "}", "");
  }
}

// Each native envelope has one admission function for both wire directions.
function nativeEnvelopes(records) {
  const [items] = records.get("CryptoProviderCapabilitySet");
  return [
    ["CryptoVerificationResult", "checkedVerification", "verificationResult"],
    [items.kind + "Set", "checkedCapabilities", "providerCapabilitySet"],
  ];
}

// Keep each binary decoder paired with its encoder and the same checked projection.
// Java's generated field constant includes the actual tag in the JWKS byte budget.
export function kotlinBoundaryAdapters(records, statuses) {
  const [keys] = records.get("JsonWebKeySet");
  const [[verification], [providers]] = nativeEnvelopes(records);
  const [algorithm, status] = records.get("CryptoVerificationResult");
  const set = keys.kind + "Set";
  const sdk = "ReallyMeJwkKey";
  const lines = [
    "package me.really.crypto.proto", "",
    "import com.google.protobuf.CodedOutputStream",
    "import com.google.protobuf.InvalidProtocolBufferException",
    "import me.really.crypto.JwkLimits",
    "import me.really.crypto.ReallyMeCryptoException",
    "import me.really.crypto." + sdk,
    ...[algorithm.kind, providers, verification, status.kind, keys.kind, set].sort().map(type => "import me.really.crypto.v1." + type),
    "", "public object ReallyMeCryptoProtoAdapters :",
    "    ReallyMeCryptoProtoErrorAdapters,", "    ReallyMeCryptoProtoAlgorithmAdapters,",
    "    ReallyMeCryptoProtoKeyAdapters {",
    "    public fun fromProto(value: " + keys.kind + "): " + sdk + " = decodeJwk(value)", "",
    "    public fun toProto(value: " + sdk + "): " + keys.kind + " = encodeJwk(value)", "",
    "    public fun fromProto(value: " + set + "): List<" + sdk + "> {",
    "        if (value." + keys.key + "Count > JwkLimits.MAX_KEYS || value.serializedSize !in 0..MAX_CRYPTO_PROTO_MESSAGE_BYTES) {",
    "            throw ReallyMeCryptoException.InvalidInput()", "        }",
    "        return value." + keys.key + "List.map { fromProto(it) }", "    }", "",
    "    public fun toProto" + set + "(values: List<" + sdk + ">): " + set + " {",
    "        if (values.size !in 0..JwkLimits.MAX_KEYS) throw ReallyMeCryptoException.InvalidInput()",
    "        val builder = " + set + ".newBuilder()",
    "        var size = 0L", "        for (value in values) {",
    "            if (builder." + keys.key + "Count >= JwkLimits.MAX_KEYS) throw ReallyMeCryptoException.InvalidInput()",
    "            val key = toProto(value)",
    "            size += CodedOutputStream.computeMessageSize(" + set + "." + keys.name.toUpperCase() + "_FIELD_NUMBER, key).toLong()",
    "            if (size > MAX_CRYPTO_PROTO_MESSAGE_BYTES) throw ReallyMeCryptoException.InvalidInput()",
    "            builder.addKeys(key)", "        }", "        return builder.build()", "    }", "",
  ];
  const member = name => status.kind + "." + statuses.get(name);
  for (const failure of [false, true]) {
    lines.push("    @JvmStatic", "    public fun verification" + (failure ? "Error" : "Result") + "ToProto(",
      "        algorithm: " + algorithm.kind + ",", failure ? "        error: ReallyMeCryptoException," : "        valid: Boolean,",
      "    ): " + verification + " =", "        " + verification, "            .newBuilder()",
      "            .setAlgorithm(checkedIdentifier(algorithm))",
      ...(failure ? ["            .setStatus(" + member("ERROR") + ")", "            .setError(toProto(error))", "            .build()"]
        : ["            .setStatus(", "                if (valid) {", "                    " + member("VALID"),
          "                } else {", "                    " + member("INVALID"), "                },", "            ).build()"]), "");
  }
  for (const [wire, type, encode, decode, name] of [
    [keys.kind, sdk, "toProto", "fromProto", ""],
    [set, "List<" + sdk + ">", "toProto" + set, "fromProto", ""],
    ...nativeEnvelopes(records).map(([wire, check, name]) => [wire, wire, check, check, name]),
  ]) {
    const annotation = name ? ["    @JvmStatic"] : [];
    const parameter = wire === set ? "values" : "value";
    lines.push(...annotation, ...kotlinMethod(name ? name + "ToProtoBytes" : encode + "Bytes",
      [parameter + ": " + type], "ByteArray", [encode + "(" + parameter + ").toByteArray()"]), "",
      ...annotation, "    public fun " + (name ? name + "FromProto" : "fromProto" + wire) + "Bytes(bytes: ByteArray): " + type + " =",
      "        try {", "            " + decode + "(" + wire + ".parseFrom(checkedProtoBytes(bytes)))",
      "        } catch (_: InvalidProtocolBufferException) {", "            throw ReallyMeCryptoException.InvalidInput()", "        }", "");
  }
  return [...lines.slice(0, -1), "}", ""].join("\n");
}

export function swiftEnvelopeAdapters(records, statuses) {
  const [algorithm, status, error] = records.get("CryptoVerificationResult");
  const [[verification]] = nativeEnvelopes(records);
  const prefix = "ReallyMeProto";
  const lines = [];
  const member = key => "." + statuses.get(key).split("_").at(-1).toLowerCase();
  for (const failure of [false, true]) {
    const outcome = failure ? member("ERROR") : "valid ? " + member("VALID") + " : " + member("INVALID");
    lines.push("  public static func verification" + (failure ? "Error" : "Result") + "ToProto(",
      "    algorithm: " + prefix + algorithm.kind + ",", failure ? "    error: ReallyMeCryptoError" : "    valid: Bool",
      "  ) throws(ReallyMeCryptoError) -> " + prefix + verification + " {",
      "    var value = " + prefix + verification + "()", "    value." + algorithm.key + " = algorithm",
      "    value." + status.key + " = " + outcome,
      ...(failure ? ["    value." + error.key + " = toProto(error)"] : []),
      "    return try checkedVerification(value)", "  }", "");
  }
  for (const [wire, check, name] of nativeEnvelopes(records)) {
    lines.push("  public static func " + name + "ToProtoBytes(_ value: " + prefix + wire + ")",
      "    throws(ReallyMeCryptoError) -> [UInt8]", "  {",
      "    try serialized(" + check + "(value))", "  }", "",
      "  public static func " + name + "(fromProtoBytes bytes: [UInt8])",
      "    throws(ReallyMeCryptoError) -> " + prefix + wire, "  {",
      "    try " + check + "(decoded(bytes))", "  }", "");
  }
  return lines;
}
