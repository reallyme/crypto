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
    const args = inputs.map(camel);
    const params = args.map(arg => arg + ": [UInt8]");
    if (algorithm) params.unshift("_ algorithm: " + algorithm);
    const result = results[field];
    const headerLine = "  public func " + field + "(" + params.join(", ") + ")";
    if (headerLine.length > 100) {
      lines.push("", "  public func " + field + "(",
        params.map(p => "    " + p).join(",\n"),
        "  ) throws(ReallyMeCryptoError)" + (result ? " -> " + result : "") + " {");
    } else {
      lines.push("", headerLine,
        "    throws(ReallyMeCryptoError)" + (result ? " -> " + result : ""), "  {");
    }
    if (algorithm) lines.push("    let suite = try rustSuite(for: algorithm)");
    if (signature && result !== pair) {
      lines.push(...signatureCall(field, args, inputs.toReversed(), false));
      continue;
    }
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

const camel = field => field.replace(/_([a-z])/gu, (_, c) => c.toUpperCase());
const labels = args => args.map(arg => arg + ": " + arg).join(", ");
const pointer = arg => arg + ".baseAddress, " + arg + ".count";

function signatureCall(field, args, inputs, slh) {
  const buffers = inputs.map(camel);
  if (field === "sign") buffers.push("signature");
  const length = key => slh ? "parameters." + key : "suite." + key + "Length";
  return [
    "    let buffers = RustSignatureBuffers(",
    "      publicKeyLength: " + length("publicKey") + ", secretKeyLength: " + length("secretKey") + ",",
    "      signatureLength: " + length("signature"), "    )",
    "    " + (field === "sign" ? "return " : "") + "try buffers." + field + "(" + labels(args) + ") {",
    "      " + buffers.join(", ") + " in",
    "      " + (slh ? "" : "suite.") + field + "Function(",
    ...(slh ? ["        suite,"] : []),
    buffers.map(arg => "        " + pointer(arg)).join(",\n"), "      )", "    }", "  }",
  ];
}

// Project both the Swift labels and the C argument positions from the
// same FIPS 205 view. The three seed components all have identical types.
export function swiftSlhProvider(operations, signature) {
  const names = { generate_keypair: "GenerateKeyPair", derive_keypair: "DeriveKeyPair", sign: "Sign", verify: "Verify" };
  const fields = [];
  const loads = [];
  const methods = [];
  const facade = [];
  for (const {method, inputs} of operations) {
    const name = names[method];
    if (!name) throw new TypeError("unknown SLH operation");
    const field = name[0].toLowerCase() + name.slice(1);
    const fn = field + "Function";
    fields.push("  private let " + fn + ": SlhDsaSuite" + name + "Function");
    loads.push("    " + fn + " = try library.loadSlhDsaSuite" + name + "()");
    const pair = name.endsWith("KeyPair");
    const args = (pair ? inputs : signature[method].inputs).map(camel);
    const params = ["_ algorithm: ReallyMeSignatureAlgorithm", ...args.map(arg => arg + ": [UInt8]")];
    const result = pair ? " -> ReallyMeSignatureKeyPair" : field === "sign" ? " -> [UInt8]" : "";
    const decl = items => items.map(item => "    " + item).join(",\n") + "\n  ) throws(ReallyMeCryptoError)" + result + " {";
    methods.push("", "  public func " + field + "(", decl(params),
      "    let parameters = try SlhDsaParameters(algorithm)", "    let suite = Int32(parameters.suite.rawValue)");
    if (!pair) {
      methods.push(...signatureCall(field, args, inputs, true));
      continue;
    }
    if (field === "deriveKeyPair") {
      methods.push("    guard " + args.map(arg => arg + ".count == parameters.seed").join(",\n      "),
        "    else {", "      throw ReallyMeCryptoError.invalidInput", "    }");
      facade.push("extension ReallyMeCrypto {",
        "  /// Derive a key pair from the three exact-width FIPS 205 seed components.",
        "  public static func deriveSlhDsaKeyPair(", decl([...params, "rustCAbiLibrary: ReallyMeRustCAbiLibrary"]),
        "    try ReallyMeRustCAbiSlhDsa(library: rustCAbiLibrary).deriveKeyPair(",
        "      algorithm, " + labels(args), "    )", "  }", "",
        "  public func deriveSlhDsaKeyPair(", decl(params),
        "    try Self.deriveSlhDsaKeyPair(", "      algorithm, " + labels(args) + ",",
        "      rustCAbiLibrary: requireRustCAbiLibrary()", "    )", "  }", "}", "");
    }
    methods.push("    return try rustKeyPair(",
      "      publicKeyLength: parameters.publicKey, secretKeyLength: parameters.secretKey,",
      "      result: ReallyMeSignatureKeyPair.init(publicKey:secretKey:)",
      "    ) { publicBuffer, secretBuffer in");
    let indent = "      ";
    for (const arg of args) {
      methods.push(indent + arg + ".withUnsafeBufferPointer { " + arg + "Buffer in");
      indent += "  ";
    }
    methods.push(indent + fn + "(", indent + "  suite,",
      ...args.map(arg => indent + "  " + pointer(arg + "Buffer") + ","),
      indent + "  " + pointer("publicBuffer") + ",", indent + "  " + pointer("secretBuffer"), indent + ")");
    for (let i = 0; i < args.length; i++) {
      indent = indent.slice(2);
      methods.push(indent + "}");
    }
    methods.push("    }", "  }");
  }
  return ["/// Pure FIPS 205 SLH-DSA operations backed by the Rust C ABI.",
    "public struct ReallyMeRustCAbiSlhDsa: Sendable {", ...fields, "",
    "  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {",
    ...loads, "  }", ...methods, "}", "", ...facade];
}
