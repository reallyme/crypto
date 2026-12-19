// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Native callers select a parameter set before any output is allocated.
// The suite owns the function pointers and their matching byte widths.
export function swiftSeedOperations(methods, shapes, algorithm, wing = false) {
  const signature = algorithm !== "ReallyMeKemAlgorithm";
  const pair = signature ? "ReallyMeSignatureKeyPair" : "ReallyMeKemKeyPair";
  const results = {
    generateKeyPair: pair, deriveKeyPair: pair, sign: "[UInt8]", verify: null,
    encapsulate: "ReallyMeKemEncapsulation", decapsulate: "[UInt8]",
  };
  const lines = [];
  for (const {field, key} of methods) {
    const {inputs, outputs} = shapes[key];
    const args = inputs.map(name => name.replace(/_([a-z])/gu, (_, c) => c.toUpperCase()));
    const params = args.map(arg => arg + ": [UInt8]");
    if (algorithm) params.unshift("_ algorithm: " + algorithm);
    const result = results[field];
    lines.push("", "  public func " + field + "(" + params.join(", ") + ")",
      "    throws(ReallyMeCryptoError)" + (result ? " -> " + result : ""), "  {");
    if (algorithm) lines.push("    let suite = try rustSuite(for: algorithm)");
    if (result !== pair) {
      const call = args.map(arg => arg + ": " + arg).join(", ");
      lines.push("    " + (result ? "return " : "") + "try suite." + field + "(" + call + ")", "  }");
      continue;
    }
    const derive = field === "deriveKeyPair";
    if (outputs.join() !== "public_key,secret_key" || inputs.join() !== (derive ? "secret_key" : "")) {
      throw new TypeError("inconsistent seeded key-pair projection");
    }
    if (derive) lines.push(
      "    guard secretKey.count == suite.secretKeyLength else {",
      "      throw ReallyMeCryptoError.invalidInput", "    }");
    if (wing && derive) {
      lines.push("    return try suite.importSeed(secretKey)", "  }");
      continue;
    }
    lines.push("    return try rustKeyPair(",
      "      publicKeyLength: suite.publicKeyLength, secretKeyLength: suite.secretKeyLength,",
      "      result: " + pair + ".init(publicKey:secretKey:)",
      "    ) { publicBuffer, secretBuffer in");
    if (derive) lines.push("      secretKey.withUnsafeBufferPointer { seed in");
    const indent = derive ? "        " : "      ";
    lines.push(indent + "suite." + field + "Function(");
    if (derive) lines.push(indent + "  seed.baseAddress, seed.count,");
    lines.push(indent + "  publicBuffer.baseAddress, publicBuffer.count,",
      indent + "  secretBuffer.baseAddress, secretBuffer.count", indent + ")");
    if (derive) lines.push("      }");
    lines.push("    }", "  }");
  }
  return lines;
}

export function swiftEd25519(methods, shapes) {
  return [
    "/// Deterministic RFC 8032 signing through the explicit Rust C ABI provider.",
    "public struct ReallyMeRustCAbiEd25519: Sendable {",
    "  private let suite: RustCAbiSignatureSuite", "",
    "  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {",
    "    suite = RustCAbiSignatureSuite(",
    "      publicKeyLength: CurveWidths.ed25519PublicKeyLength,",
    "      secretKeyLength: CurveWidths.ed25519SecretKeyLength,",
    "      signatureLength: CurveWidths.ed25519SignatureLength,",
    methods.map(({field, loader}) => "      " + field + "Function: try library.loadEd25519" + loader + "()").join(",\n"),
    "    )", "  }", ...swiftSeedOperations(methods, shapes, null), "}", "",
  ];
}
