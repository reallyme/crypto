// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { message } from "./generate_argon_views.mjs";

// JSON presence must be checked before projecting optional protobuf strings.
// Explicit null is allowed only on the three optional metadata members.
export function nativeJwkOperations(document, notice, entries) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const fields = message(files, "JsonWebKey", "algorithm:CryptoAlgorithmIdentifier public_key:BYTES canonical_jcs:BYTES");
  const members = entries.slice(0, -1);
  const [keys] = entries.at(-1);
  const set = files.flatMap(file => file.messageType ?? []).find(type => type.name === "JsonWebKeySet");
  if (set?.field?.length !== 1 || set.field[0].number !== 1 || set.field[0].name !== keys ||
      set.field[0].label !== "LABEL_REPEATED" || set.field[0].typeName !== ".reallyme.crypto.v1.JsonWebKey") {
    throw new TypeError("incompatible public key set");
  }
  const names = fields.slice(0, 2).map(field => field.name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
  const args = bytes => names.map((name, index) => name + ": " + (index ? bytes : "ReallyMeJwkAlgorithm")).join(", ");
  const swiftCall = names.map(name => name + ": " + name).join(", ");
  const assign = members.map(([key]) => "      case JwkNames." + key + ": fields." + key + " = text").join("\n");
  const allowed = members.map(([key]) => {
    const line = "    if fields.has" + key[0].toUpperCase() + key.slice(1) +
      " && !allowed.contains(JwkNames." + key + ") { throw ReallyMeCryptoError.invalidInput }";
    return line.length > 100
      ? "    if fields.has" + key[0].toUpperCase() + key.slice(1) +
        " && !allowed.contains(JwkNames." + key + ") {\n      throw ReallyMeCryptoError.invalidInput\n    }"
      : line;
  }).join("\n");
  const typescript = notice + `import { ReallyMeCryptoError } from "../errors.js";
import { jwkProvider } from "../jwk.js";
import { checkedList } from "../validateList.js";
import { jwkNames, makeJwks, MAX_JWK_MEMBER_COUNT, MAX_JWKS_KEYS, type ReallyMeJwkAlgorithm } from "./jwk-contract.js";
import type { ReallyMeJwkKey, ReallyMeJwks, ReallyMeJwksKeySet } from "./sdk-models.js";

export type ReallyMeJwk = import("./jwk-contract.js").ReallyMeJwk;
export const { withJwkBoundaryErrors } = jwkProvider;

// RFC 7517 permits extra set members. Only an own data property can supply keys.
export function projectJwkSet<T, U>(value: { readonly ${keys}: readonly T[] }, project: (key: T) => U): U[];
export function projectJwkSet<U>(value: unknown, project: (key: unknown) => U): U[];
export function projectJwkSet<T, U>(value: unknown, project: (key: T) => U): U[] {
  if (typeof value !== "object" || value === null || Array.isArray(value) ||
      Reflect.ownKeys(value).length > MAX_JWK_MEMBER_COUNT) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const descriptor: TypedPropertyDescriptor<readonly T[]> | undefined =
    Object.getOwnPropertyDescriptor(value, jwkNames.${keys});
  if (!descriptor || !Object.hasOwn(descriptor, "value") || descriptor.value === undefined) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  return projectJwkKeys(descriptor.value, project);
}

function projectJwkKeys<T, U>(keys: readonly T[], project: (key: T) => U): U[] {
  return checkedList(keys, project, MAX_JWKS_KEYS);
}

export const ReallyMeJwk = Object.freeze({
  toJwk(${args("Uint8Array")}): ReallyMeJwk {
    return withJwkBoundaryErrors(() => jwkProvider.toJwk(${names.join(", ")}));
  },

  fromJwk(value: unknown): ReallyMeJwkKey {
    return jwkProvider.fromJwk(value);
  },

  toJwks(keys: ReadonlyArray<ReallyMeJwk>): ReallyMeJwks {
    return withJwkBoundaryErrors(() =>
      makeJwks(projectJwkKeys(keys, (key) => ReallyMeJwk.fromJwk(key).jwk)),
    );
  },

  fromJwks(value: unknown): ReallyMeJwksKeySet {
    return withJwkBoundaryErrors(() => ({
      ${keys}: projectJwkSet(value, (key: unknown) => ReallyMeJwk.fromJwk(key)),
    }));
  },

  publicKeyBytes(jwk: ReallyMeJwk): Uint8Array {
    return ReallyMeJwk.fromJwk(jwk).publicKey;
  },

  toJcs(jwk: ReallyMeJwk): string {
    return jwkProvider.canonicalJwkKey(jwk).jcs;
  },
});
`;
  const swift = notice + `import Foundation
import ReallyMeCryptoProto
import SwiftProtobuf

/// Public JWK conversion. JSON and typed documents share the same key admission checks.
public enum ReallyMeJwk {
  public static func toJwk(
    ${args("[UInt8]").replace(", ", ",\n    ")}
  ) throws(ReallyMeCryptoError) -> ReallyMeJwkDocument {
    try JwkProvider.toJwk(${swiftCall})
  }

  public static func toJcs(_ jwk: ReallyMeJwkDocument) throws(ReallyMeCryptoError) -> String {
    try JwkProvider.toJcs(jwk)
  }

  public static func publicKeyBytes(
    from jwk: ReallyMeJwkDocument
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try JwkProvider.read(JwkProvider.checkedFields(jwk)).publicKey
  }

  public static func fromJwkJson(_ data: Data) throws(ReallyMeCryptoError) -> ReallyMeJwkKey {
    try decode(JwkProvider.canonicalJsonObject(data))
  }

  public static func fromJwksJson(_ data: Data) throws(ReallyMeCryptoError) -> [ReallyMeJwkKey] {
    let object = try JwkProvider.canonicalJsonObject(data)
    guard object.count <= JwkLimits.maxMembers,
      case .listValue(let keys) = object[JwkNames.${keys}]?.kind,
      keys.values.count <= JwkLimits.maxKeys
    else { throw ReallyMeCryptoError.invalidInput }
    var result: [ReallyMeJwkKey] = []
    result.reserveCapacity(keys.values.count)
    for key in keys.values {
      guard case .structValue(let entry) = key.kind else { throw ReallyMeCryptoError.invalidInput }
      result.append(try decode(entry.fields))
    }
    return result
  }

  private static func decode(
    _ object: [String: Google_Protobuf_Value]
  ) throws(ReallyMeCryptoError) -> ReallyMeJwkKey {
    guard object.count <= JwkLimits.maxMembers,
      JwkNames.privateMembers.isDisjoint(with: object.keys)
    else { throw ReallyMeCryptoError.invalidInput }
    var fields = ReallyMeProtoPublicJwkJsonFields()
    for (name, value) in object {
      if name.utf8.starts(with: JwkNames.extensionPrefix.utf8) { continue }
      if case .nullValue = value.kind,
        name == JwkNames.alg || name == JwkNames.usage || name == JwkNames.kid
      {
        continue
      }
      guard case .stringValue(let text) = value.kind else { throw ReallyMeCryptoError.invalidInput }
      switch name {
${assign}
      default: throw ReallyMeCryptoError.invalidInput
      }
    }
    return try JwkProvider.read(fields)
  }

  static func checkMembers(
    _ fields: ReallyMeProtoPublicJwkJsonFields,
    allowed: Set<String>
  ) throws(ReallyMeCryptoError) {
${allowed}
  }
}
`;
  const kotlin = notice + `package me.really.crypto

/** Typed documents and admitted public JSON share one protobuf reader. */
public object ReallyMeJwk {
    public fun toJwk(${args("ByteArray")}): ReallyMeJwkDocument =
        JwkProvider.toJwk(${names.join(", ")})

    public fun toJcs(jwk: ReallyMeJwkDocument): String = JwkProvider.toJcs(jwk)

    public fun publicKeyBytes(jwk: ReallyMeJwkDocument): ByteArray =
        JwkProvider.read(JwkProvider.checkedFields(jwk)).publicKey

    public fun fromJwkJson(json: String): ReallyMeJwkKey =
        JwkProvider.read(JwkProtoJson.decode(JwkProvider.canonicalInput(json)))

    public fun fromJwksJson(json: String): List<ReallyMeJwkKey> =
        JwkProtoJson.decodeSet(JwkProvider.canonicalInput(json), JwkLimits.MAX_KEYS).${keys}List.map(JwkProvider::read)
}
`;
  return [
    ["packages/ts/src/jwkOperations.ts", typescript],
    ["packages/swift/Sources/ReallyMeCrypto/JwkOperations.swift", swift],
    ["packages/kotlin/src/main/kotlin/me/really/crypto/JwkOperations.kt", kotlin],
  ];
}

export function swiftJwkAdapters(records) {
  const [keys] = records.get("JsonWebKeySet");
  const set = keys.kind + "Set";
  const sdk = "ReallyMeJwkKey";
  const prefix = "ReallyMeCryptoProto.ReallyMeProto";
  const [algorithm, publicKey, canonical] = records.get(keys.kind).map(field => field.key);
  const lines = [
    "  public static func fromProto(_ value: " + prefix + keys.kind + ")",
    "    throws(ReallyMeCryptoError) -> " + sdk, "  {",
    "    guard value.hasAlgorithm, value." + canonical + ".count <= JwkLimits.maxCanonicalJcsBytes else {",
    "      throw ReallyMeCryptoError.invalidInput", "    }",
    "    let algorithm = try jwkAlgorithm(fromProto: value." + algorithm + ")",
    "    // Reject an invalid width before copying untrusted protobuf storage.",
    "    guard value." + publicKey + ".count == algorithm.publicKeyLength else {",
    "      throw ReallyMeCryptoError.invalidInput",
    "    }",
    "    let publicKey = Array(value." + publicKey + ")",
    "    let jwk = try ReallyMeJwk.toJwk(algorithm: algorithm, publicKey: publicKey)",
    "    if !value." + canonical + ".isEmpty {",
    "      guard value." + canonical + " == Data(try ReallyMeJwk.toJcs(jwk).utf8) else {",
    "        throw ReallyMeCryptoError.invalidInput", "      }", "    }",
    "    return " + sdk + "(algorithm: algorithm, publicKey: publicKey, jwk: jwk)", "  }", "",
    "  public static func toProto(_ value: " + sdk + ")",
    "    throws(ReallyMeCryptoError) -> " + prefix + keys.kind, "  {",
    "    let derived = try ReallyMeJwk.toJwk(algorithm: value.algorithm, publicKey: value.publicKey)",
    "    guard derived == value.jwk else { throw ReallyMeCryptoError.invalidInput }",
    "    var key = " + prefix + keys.kind + "()",
    "    key." + algorithm + " = jwkAlgorithmToProto(value.algorithm)",
    "    key." + publicKey + " = Data(value.publicKey)",
    "    key." + canonical + " = Data(try ReallyMeJwk.toJcs(derived).utf8)",
    "    guard key." + canonical + ".count <= JwkLimits.maxCanonicalJcsBytes else {",
    "      throw ReallyMeCryptoError.invalidInput",
    "    }",
    "    return key", "  }", "",
    "  public static func fromProto(", "    _ value: " + prefix + set,
    "  ) throws(ReallyMeCryptoError) -> [" + sdk + "] {",
    "    guard value." + keys.key + ".count <= JwkLimits.maxKeys else { throw ReallyMeCryptoError.invalidInput }",
    "    var result: [" + sdk + "] = []", "    result.reserveCapacity(value." + keys.key + ".count)",
    "    for key in value." + keys.key + " {", "      result.append(try fromProto(key))", "    }",
    "    return result", "  }", "",
    "  public static func toProto(", "    _ values: [" + sdk + "]",
    "  ) throws(ReallyMeCryptoError) -> " + prefix + set + " {",
    "    guard values.count <= JwkLimits.maxKeys else { throw ReallyMeCryptoError.invalidInput }",
    "    var result = " + prefix + set + "()", "    var keys: [" + prefix + keys.kind + "] = []",
    "    keys.reserveCapacity(values.count)", "    for value in values {", "      keys.append(try toProto(value))",
    "    }", "    result." + keys.key + " = keys", "    return result", "  }", "",
  ];
  for (const [wire, type, name] of [[keys.kind, sdk, ""], [set, "[" + sdk + "]", set]]) {
    lines.push("  public static func fromProto" + wire + "Bytes(_ bytes: [UInt8])",
      "    throws(ReallyMeCryptoError) -> " + type, "  {",
      "    let value: " + prefix + wire + " = try decoded(bytes)",
      "    return try fromProto(value)", "  }", "",
      "  public static func toProto" + name + "Bytes(_ value: " + type + ")",
      "    throws(ReallyMeCryptoError) -> [UInt8]", "  {",
      "    try serialized(toProto(value))", "  }", "");
  }
  return lines;
}
