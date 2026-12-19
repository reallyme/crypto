// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { swiftProto } from "./generate_native_adapters.mjs";

// Qualify each selector by its oneof branch. Different algorithm families
// deliberately reuse the same numbers.
export function jwkIdentifiers(document, profiles, notice) {
  const schema = document.file.find(file => file.name === "reallyme/crypto/v1/crypto.proto");
  const identifier = schema.messageType.find(message => message.name === "CryptoAlgorithmIdentifier");
  const branches = new Map();
  const seen = new Set();
  for (const profile of profiles) {
    const { type, member } = profile;
    const field = identifier.field.find(entry => entry.typeName === ".reallyme.crypto.v1." + type);
    if (!field || field.type !== "TYPE_ENUM" || identifier.oneofDecl[field.oneofIndex]?.name !== "algorithm" ||
        field.jsonName !== field.name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()) || seen.has(member)) {
      throw new TypeError("invalid JWK algorithm selector");
    }
    seen.add(member);
    const key = field.jsonName;
    const prefix = field.name.toUpperCase() + "_ALGORITHM_";
    if (!member.startsWith(prefix)) throw new TypeError("unexpected JWK selector family");
    if (!branches.has(key)) branches.set(key, []);
    branches.get(key).push({...profile, variant: member.slice(prefix.length), branch: field.name.toUpperCase()});
  }
  const swift = ["import ReallyMeCrypto", "import ReallyMeCryptoProto", "",
    "extension ReallyMeCryptoProtoAdapters {",
    "  static func jwkAlgorithmToProto(",
    "    _ key: ReallyMeJwkAlgorithm",
    "  ) -> ReallyMeProtoCryptoAlgorithmIdentifier {",
    "    var result = ReallyMeProtoCryptoAlgorithmIdentifier()", "    switch key {"];
  const kotlin = ["package me.really.crypto.proto", "", "import me.really.crypto.ReallyMeCryptoException",
    "import me.really.crypto.ReallyMeJwkAlgorithm", "import me.really.crypto.v1.CryptoAlgorithmIdentifier",
    ...[...new Set(profiles.map(p => p.type))].sort().map(type => "import me.really.crypto.v1." + type), "",
    "internal fun jwkAlgorithmToProto(key: ReallyMeJwkAlgorithm): CryptoAlgorithmIdentifier =",
    "    when (key) {"];
  const ts = ['import { create } from "@bufbuild/protobuf";', 'import { ReallyMeCryptoError } from "../errors.js";',
    'import type { ReallyMeJwkAlgorithm } from "./jwk-contract.js";', "import {",
    "  type CryptoAlgorithmIdentifier,", "  CryptoAlgorithmIdentifierSchema,",
    ...[...new Set(profiles.map(p => p.type))].sort().map(type => "  " + type + ","),
    '} from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";', "",
    "export function jwkAlgorithmToProto(key: ReallyMeJwkAlgorithm): CryptoAlgorithmIdentifier {", "  switch (key) {"];
  for (const [key, entries] of branches) {
    const setter = "set" + key[0].toUpperCase() + key.slice(1);
    for (const p of entries) {
      swift.push("    case ." + p.swift + ": result." + key + " = ." + swiftProto(p.variant));
      kotlin.push("        ReallyMeJwkAlgorithm." + p.id + " ->",
        "            CryptoAlgorithmIdentifier", "                .newBuilder()",
        "                ." + setter + "(" + p.type + "." + p.member + ")", "                .build()");
      ts.push("    case " + JSON.stringify(p.name) + ":",
        '      return create(CryptoAlgorithmIdentifierSchema, { algorithm: { case: "' + key + '", value: ' + p.type + "." + p.variant + " } });");
    }
  }
  swift.push("    }", "    return result", "  }", "",
    "  static func jwkAlgorithm(",
    "    fromProto value: ReallyMeProtoCryptoAlgorithmIdentifier",
    "  ) throws(ReallyMeCryptoError) -> ReallyMeJwkAlgorithm {",
    "    switch value.algorithm {");
  kotlin.push("    }", "", "internal fun jwkAlgorithmFromProto(value: CryptoAlgorithmIdentifier): ReallyMeJwkAlgorithm =",
    "    when (value.algorithmCase) {");
  ts.push('    default: throw new ReallyMeCryptoError("unsupported-algorithm");', "  }", "}", "",
    "export function jwkAlgorithmFromProto(identifier: CryptoAlgorithmIdentifier): ReallyMeJwkAlgorithm {",
    "  const selected = identifier.algorithm;", "  switch (selected.case) {");
  for (const [key, entries] of branches) {
    kotlin.push("        CryptoAlgorithmIdentifier.AlgorithmCase." + entries[0].branch + " ->",
      "            when (value." + key + ") {");
    ts.push('    case "' + key + '":', "      switch (selected.value) {");
    for (const p of entries) {
      swift.push("    case ." + key + "(." + swiftProto(p.variant) + "): return ." + p.swift);
      kotlin.push("                " + p.type + "." + p.member + " -> ReallyMeJwkAlgorithm." + p.id);
      ts.push("        case " + p.type + "." + p.variant + ": return " + JSON.stringify(p.name) + ";");
    }
    kotlin.push("                else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()", "            }");
    ts.push('        default: throw new ReallyMeCryptoError("unsupported-algorithm");', "      }");
  }
  swift.push("    case nil: throw ReallyMeCryptoError.invalidInput",
    "    default: throw ReallyMeCryptoError.unsupportedAlgorithm", "    }", "  }", "}", "");
  kotlin.push("        CryptoAlgorithmIdentifier.AlgorithmCase.ALGORITHM_NOT_SET -> throw ReallyMeCryptoException.InvalidInput()",
    "        else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()", "    }", "");
  ts.push('    default: throw new ReallyMeCryptoError("unsupported-algorithm");', "  }", "}", "");
  return [
    ["packages/swift/Sources/ReallyMeCryptoProtoAdapters/JwkIdentifiers.swift", notice + swift.join("\n")],
    ["packages/kotlin/src/main/kotlin/me/really/crypto/proto/JwkIdentifiers.kt", notice + kotlin.join("\n")],
    ["packages/ts/src/jwkIdentifiers.ts", notice + ts.join("\n")],
  ];
}
