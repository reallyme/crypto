// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { nativeName, values } from "./generate_algorithm_views.mjs";
import { header } from "./generate_rust_views.mjs";

export function swiftCase(id) {
  return nativeName(id).replace(/^X?ChaCha20/u, word => word.toLowerCase()).replace(/^./u, c => c.toLowerCase());
}

// SwiftProtobuf uppercases suffixes following digits. Preserve the package's
// established raw-value spelling independently of generator naming.
export function swiftProto(id) {
  return swiftCase(id).replaceAll("_", "").replace("256k1", "256K1")
    .replace("1v15", "1V15").replace("argon2id", "argon2ID").replace(/(\d)(s|f)$/u, (_, n, suffix) => n + suffix.toUpperCase());
}

export function nativeAdapters(document, groups, codecs) {
  const swift = [...header, "", "import ReallyMeCrypto", "import ReallyMeCryptoProto", "",
    "extension ReallyMeCryptoProtoAdapters {"];
  const imports = new Set(["ReallyMeCryptoException", "v1.HpkeKemId", "v1.HpkeKdfId", "v1.HpkeAeadId"]);
  const kt = ["public interface ReallyMeCryptoProtoAlgorithmAdapters {"];
  for (const [type, entries] of [...groups, ["MulticodecKeyAlgorithm", codecs]]) {
    const hpke = type === "HpkeSuite";
    const wire = hpke ? "HpkeSuiteIdentifier" : type;
    const api = "ReallyMe" + type;
    const proto = "ReallyMeCryptoProto.ReallyMeProto" + wire;
    const enumNames = hpke ? undefined : values(document, type);
    imports.add(api);
    imports.add("v1." + wire);
    for (const decode of [true, false]) {
      const method = decode ? "fromProto" : "toProto";
      const source = decode ? proto : api;
      const target = decode ? api : proto;
      swift.push("  public static func " + method + "(", "    _ value: " + source,
        "  )" + (decode ? " throws(ReallyMeCryptoError)" : "") + " -> " + target + " {");
      kt.push("    public fun " + method + "(value: " + (decode ? wire : api) + "): " + (decode ? api : wire) + " =",
        hpke && decode ? "        when {" : "        when (value) {");
      const sharedSignature = !decode && type === "SignatureAlgorithm";
      if (sharedSignature) swift.push("    value.protobufSignatureAlgorithm");
      else if (!hpke || !decode) swift.push("    switch value {");
      for (const {id, parts} of entries) {
        const local = id.replace(/_PUB$/u, "_PUBLIC_KEY");
        const member = swiftCase(local);
        const kotlin = api + "." + local.replace("KMAC_256", "KMAC256");
        if (!hpke) {
          const value = wire + "." + enumNames.get(id);
          if (!sharedSignature) swift.push("    case ." + (decode ? swiftProto(id) : member) + ":", "      ." + (decode ? member : swiftProto(id)));
          const lhs = decode ? value : kotlin;
          const rhs = decode ? kotlin : value;
          const line = "            " + lhs + " -> " + rhs;
          kt.push(line.length <= 120 ? line : "            " + lhs + " ->\n                " + rhs);
          continue;
        }
        const reference = part => {
          const [kind] = part.constant.split(".");
          return kind + "." + values(document, kind).get(part.id);
        };
        if (decode) {
          const conditions = parts.map(part => "value." + part.field + " == ." + swiftProto(part.id));
          swift.push("    if " + conditions[0] + (conditions.length > 1 ? "," : ""),
            ...conditions.slice(1).map((c, i) => "      " + c + (i + 1 < conditions.length - 1 ? "," : "")),
            "    {", "      return ." + member, "    }");
          kt.push("            " + parts.map(p => "value." + p.field + " == " + reference(p)).join(" &&\n                ") + " ->",
            "                " + kotlin);
        } else {
          swift.push("    case ." + member + ":", "      var result = " + proto + "()",
            ...parts.map(p => "      result." + p.field + " = ." + swiftProto(p.id)), "      return result");
          kt.push("            " + kotlin + " ->", "                HpkeSuiteIdentifier", "                    .newBuilder()",
            ...parts.map(p => "                    .set" + p.field[0].toUpperCase() + p.field.slice(1) + "(" + reference(p) + ")"),
            "                    .build()");
        }
      }
      if (decode) {
        kt.push("            else -> throw ReallyMeCryptoException.UnsupportedAlgorithm()");
        if (hpke) swift.push("    throw ReallyMeCryptoError.unsupportedAlgorithm");
        else swift.push("    default:", "      throw ReallyMeCryptoError.unsupportedAlgorithm");
      }
      if (!sharedSignature && (!hpke || !decode)) swift.push("    }");
      kt.push("        }", "");
      swift.push("  }", "");
    }
  }
  swift.pop();
  kt.pop();
  return {
    swift: [...swift, "}", ""].join("\n"),
    kotlin: [...header, "", "package me.really.crypto.proto", "", ...[...imports].sort().map(i => "import me.really.crypto." + i),
      "", ...kt, "}", ""].join("\n"),
  };
}

// A managed view can be overwritten in place. Never promise erasure of
// historical copies or turn a borrowed cleanup into an owned byte result.
export function managedCleanup(options, lane) {
  const policy = options["[reallyme.crypto.sdk.v1.managed_cleanup]"];
  if (policy?.owner !== "BUFFER_OWNER_CALLER" || policy.sensitivity !== "SECRET_SENSITIVITY_SECRET" ||
      policy.retention !== "RETENTION_POLICY_BORROWED_FOR_CALL" || policy.export !== "EXPORT_POLICY_NON_EXPORTABLE" ||
      policy.zeroization !== "ZEROIZATION_POLICY_MANAGED_RUNTIME_BEST_EFFORT" ||
      policy.destruction !== "DESTRUCTION_POLICY_MANAGED_RUNTIME_BEST_EFFORT") {
    throw new TypeError("invalid managed cleanup policy");
  }
  const lines = [...header, "// policy: reallyme/crypto/sdk/v1/selectors.proto", ""];
  const summary = "Overwrite caller-owned bytes in place. Copies retained by runtimes or providers may survive.";
  if (lane === "swift") {
    lines.push("public enum ReallyMeCryptoMemory {", "  /// " + summary,
      "  public static func bestEffortClear(_ bytes: inout [UInt8]) {",
      "    bytes.withUnsafeMutableBytes(clearBuffer)", "  }", "}", "");
    return ["ManagedCleanup.swift", lines.join("\n")];
  }
  if (lane === "kotlin") {
    lines.push("package me.really.crypto", "", "public object ReallyMeCryptoMemory {",
      "    /** " + summary + " */", "    @JvmStatic", "    public fun bestEffortClear(bytes: ByteArray) {",
      "        bytes.fill(0)", "    }", "}", "");
    return ["ManagedCleanup.kt", lines.join("\n")];
  }
  if (lane !== "typescript") throw new TypeError("unsupported cleanup lane");
  lines.push('import { bestEffortClear as clearView } from "../validateBytes.js";', "",
    "/** " + summary + " */", "export const bestEffortClear: (value: Uint8Array) => void = clearView;", "");
  return ["managedCleanup.ts", lines.join("\n")];
}
