// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// The generator emits each top-level declaration at column zero. Read only
// that declaration, never a neighboring provider or its diagnostic strings.
function declaration(source, header, fail) {
  const lines = source.split(/\r?\n/u);
  const start = lines.indexOf(header);
  if (start < 0 || start !== lines.lastIndexOf(header)) {
    fail("expected one Swift declaration for " + header);
    return "";
  }
  const body = [];
  for (const line of lines.slice(start + 1)) {
    if (line === "}") return body.join("\n");
    if (line && !line.startsWith("  ")) break;
    body.push(line);
  }
  fail("invalid Swift declaration for " + header);
  return "";
}

export function swiftProviderNames(source, fail) {
  const body = declaration(source, "public enum ReallyMeCryptoProvider: String, CaseIterable, Sendable {", fail);
  const providers = new Set();
  for (const line of body.split("\n")) {
    const entry = /^  case \w+ = "([^"\\]+)"$/u.exec(line);
    if (!entry || providers.has(entry[1])) fail("invalid or repeated Swift provider case");
    else providers.add(entry[1]);
  }
  return providers;
}

// Follow both generated facade overloads. Derive the forwarding arguments
// from the signature so equal-width buffers cannot silently swap positions.
export function swiftFacadeBinds(source, owner, member) {
  for (const [modifier, target] of [["static ", "try " + owner], ["", "return try Self"]]) {
    const signatures = source.split("\n  public " + modifier + "func " + member + "(");
    if (signatures.length !== 2) return false;
    const end = signatures[1].indexOf("\n  }");
    if (end < 0) return false;
    const method = signatures[1].slice(0, end);
    const parameters = method.slice(0, method.indexOf(")")).split(",").map(arg => arg.trim());
    if (!/^_ algorithm: \w+$/u.test(parameters[0])) return false;
    const args = ["algorithm"];
    for (const parameter of parameters.slice(1)) {
      const match = /^(\w+): (?:\w+|\[\w+\])$/u.exec(parameter);
      if (!match) return false;
      args.push(match[1] + ":" + match[1]);
    }
    const body = method.slice(method.indexOf("{") + 1).trim();
    if (!body.startsWith(target + "." + member + "(")) return false;
    const forwarded = body.slice(body.indexOf("(") + 1).replace(/\s+/gu, "");
    if (forwarded !== args.join(",") + ")") return false;
  }
  return true;
}

// Native and explicit Rust AEAD providers share generated output. Check the
// public native entry points together with the handwritten CryptoKit extension.
export function swiftChaChaRoute(source, files, fail) {
  const provider = declaration(source, "public enum ReallyMeChaCha20Poly1305 {", fail);
  const extensions = files.filter(file => /\bextension\s+ReallyMeChaCha20Poly1305\b/u.test(file.source));
  if (extensions.length !== 1) {
    fail("expected one Swift ChaCha20-Poly1305 implementation");
    return provider;
  }
  const implementation = extensions[0].source;
  for (const method of ["seal", "open"]) {
    const parts = provider.split("  public static func " + method + "(");
    const entry = parts[1]?.split("\n  }")[0];
    const methods = implementation.split("  static func " + method + "Validated(");
    const body = methods[1]?.split("\n  }")[0];
    if (parts.length !== 2 || !entry?.includes("return try " + method + "Validated(") ||
        methods.length !== 2 || !body?.includes("try ChaChaPoly." + method + "(")) {
      fail("missing Swift CryptoKit ChaCha20-Poly1305 binding for " + method);
    }
  }
  return provider + "\n" + implementation;
}
