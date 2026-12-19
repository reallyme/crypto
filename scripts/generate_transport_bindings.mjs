// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { format, header, origin } from "./generate_rust_views.mjs";
import { message } from "./generate_argon_views.mjs";
import { signingOwner } from "./generate_signing_owners.mjs";
import { contract } from "./generate_dispatch_proofs.mjs";
import { responseTransports, sdkOperations } from "./generate_sdk_operations.mjs";

// Derive FFI and Rust names from the same transport bindings. Bytes handed
// back to an adapter must retain their wipe owner until the adapter copies them.
function* responseRoutes(document) {
  for (const [method, parameter] of responseTransports(document)) {
    const snake = value => value.replace(/[A-Z]/gu, c => "_" + c.toLowerCase());
    yield {process: snake(method), inputName: snake(parameter), json: parameter === "requestJson",
      symbol: method[0].toUpperCase() + method.slice(1)};
  }
}

export function responseSignatures(document) {
  const lines = [...header];
  for (const {process} of responseRoutes(document)) {
    lines.push("const _: fn(&[u8]) -> Zeroizing<Vec<u8>> = self::" + process + ";",
      "const _: fn(&[u8]) -> CryptoOperationResponse = self::" + process + "_output;");
  }
  return new Map([["response_signatures.rs", format(lines)]]);
}

// The same ordered slots define the exported function, private Rust inputs,
// Swift loader type and linked declaration. A named Rust record avoids
// repeating positional calls with several identical raw pointer types.
const types = {
  input: ["*const u8", "UnsafePointer<UInt8>?"],
  output: ["*mut u8", "UnsafeMutablePointer<UInt8>?"],
  used: ["*mut usize", "UnsafeMutablePointer<Int>?"],
  length: ["usize", "Int"],
  selector: ["u32", "UInt32"],
};
function input(name) {
  return [[name, "input"], [name + "_len", "length"]];
}
function output(name, variable = false) {
  const slots = [[name + "_out", "output"], [name + "_out_len", "length"]];
  if (variable) slots.push([name + "_len_out", "used"]);
  return slots;
}

function emit(files, swift, module, id, name, slots, purpose, process) {
  const symbol = "rm_crypto_" + id;
  const parameters = slots.map(([field, kind]) => field + ": " + types[kind][0]).join(", ");
  const args = slots.map(([field]) => field).join(", ");
  const file = module + ".rs";
  const rust = files.get(file) ?? [...header];
  if (!process) rust.push("struct " + name + "Args { " + parameters + " }");
  const call = process ? "process_request(" + args + ", " + process + ")" :
    "run_" + id + "(" + name + "Args { " + args + " })";
  rust.push("/// " + purpose, "///", "/// # Safety",
    "/// The caller retains all allocations for the duration of the call. Nonempty",
    "/// inputs must be initialized and readable. Outputs must be exclusively",
    "/// writable for their stated capacities and disjoint from all other ranges.",
    "/// Only empty byte ranges may be null. Length destinations must be aligned",
    "/// and writable for one usize.",
    '#[no_mangle]', 'pub unsafe extern "C" fn ' + symbol + "(" + parameters + ") -> CryptoStatus {",
    "ffi_guard(|| {",
    "// SAFETY: Forward the caller's live, disjoint buffers with their original",
    "// lengths inside the guard's pointer-validation scope. Ownership stays with the caller.",
    "unsafe { " + call + " }", "})", "}");
  files.set(file, rust);
  if (module === "hkdf") return;
  const argsSwift = slots.map(([, kind]) => types[kind][1]);
  const alias = process ? "ReallyMeCryptoOperationResponseFunction" : name + "Function";
  swift.push({symbol, name, alias, fields: slots, slots: argsSwift.map(type => [type])});
}

export function transportBindings(document, registry = []) {
  const files = new Map(), swift = [];
  const bind = (...args) => emit(files, swift, ...args);
  const schema = document.file.find(file => file.name === origin);
  const operations = new Map(Array.from(sdkOperations(document), op => [op.key, op]));
  function fields(name, expected) {
    const members = [...schema.messageType.find(m => m.name === name).field].sort((a,b) => a.number - b.number);
    const shape = members.map((f, index) => {
      if (f.label !== "LABEL_OPTIONAL" || f.number !== index + 1 ||
          (f.oneofIndex !== undefined) !== Boolean(f.proto3Optional)) throw new TypeError("invalid field " + name);
      const prefix = ".reallyme.crypto.v1.";
      const kind = f.type === "TYPE_MESSAGE" || f.type === "TYPE_ENUM"
        ? f.type.slice(5) + "." + (f.typeName.startsWith(prefix) ? f.typeName.slice(prefix.length) : f.typeName)
        : f.type.slice(5);
      return f.name + (f.proto3Optional ? "?" : "") + ":" + kind;
    });
    if (shape.join(" ") !== expected) throw new TypeError("incompatible transport message " + name);
    return members.map(f => f.name);
  }
  function buffers(key) {
    const operation = operations.get(key);
    const bytes = operation.inputs.filter(f => f.type === "TYPE_BYTES").map(f => f.name);
    const outputs = operation.outputs.filter(f => f.type === "TYPE_BYTES").map(f => f.name);
    return {bytes, outputs};
  }

  const argon = buffers("argon2id_derive");
  if (argon.outputs.join() !== "derived_key") throw new TypeError("invalid Argon2id result");
  bind("argon2id", "argon2id_derive_key", "Argon2idDeriveKey",
    [["kdf_version", "selector"], ...argon.bytes.flatMap(input), ...output(argon.outputs[0])],
    "Derive a 32-byte key from secret and salt using the selected Argon2id cost profile.");

  fields("CryptoHkdfNativeDeriveRequest", "inputs:MESSAGE.CryptoHkdfDeriveInputs output_length:UINT32");
  const hkdf = fields("CryptoHkdfDeriveInputs", "suite:MESSAGE.CryptoHkdfSuiteIdentifier input_key_material:BYTES salt?:BYTES info:BYTES");
  fields("CryptoHkdfNativeDeriveResult", "suite:MESSAGE.CryptoHkdfSuiteIdentifier derived_key:BYTES");
  bind("hkdf", "hkdf_derive", "HkdfDerive",
    [[hkdf[0], "selector"], ...hkdf.slice(1).flatMap(field => input(field === "input_key_material" ? "ikm" : field)), ...output("output")],
    "Derive exactly output_out_len bytes. The C ABI treats empty salt as absent.");

  for (const action of ["seal", "open"]) {
    const {bytes, outputs} = buffers("hpke_" + action);
    if (action === "open") {
      // The C ABI precedes the wire contract and puts the encapsulation first.
      const [secret, encapsulation] = bytes;
      if (secret !== "recipient_secret_key" || encapsulation !== "encapsulated_key" || outputs.join() !== "plaintext") {
        throw new TypeError("invalid HPKE open buffers");
      }
      bytes.splice(0, 2, encapsulation, "recipient_private_key");
    }
    bind("hpke", "hpke_" + action + "_base", action === "seal" ? "HpkeSealBase" : "HpkeOpenBase",
      [["suite", "selector"], ...bytes.flatMap(input), ...outputs.flatMap(field => output(field, true))],
      action === "seal" ? "Seal in HPKE Base mode. Allow space for the encapsulation and the plaintext plus its tag."
        : "Open in HPKE Base mode. Plaintext is released only after authentication.");
  }

  const rsa = buffers("rsa_verify");
  const [signature, message, key] = rsa.bytes;
  const pss = fields("CryptoRsaPssParams", "message_hash:ENUM.RsaHashAlgorithm mgf1_hash:ENUM.RsaHashAlgorithm salt_length?:UINT32");
  const publicKey = [...input(key), ["public_key_encoding", "selector"]];
  const signed = [...input(message), ...input(signature)];
  bind("rsa", "rsa_verify_pkcs1v15", "RsaVerifyPkcs1v15", [...publicKey, ["hash_suite", "selector"], ...signed],
    "Verify an RSASSA-PKCS1-v1_5 signature.");
  bind("rsa", "rsa_verify_pss", "RsaVerifyPss", [...publicKey,
    ...pss.slice(0, 2).map(field => [field + "_suite", "selector"]), ["salt_len", "length"], ...signed],
    "Verify an RSASSA-PSS signature with explicit digest, MGF1 digest and salt length.");

  for (const {process, inputName, json, symbol} of responseRoutes(document)) {
    bind("operation_response", process, symbol,
      [...input(inputName), ["output", "output"], ["output_len", "length"], ["len_out", "used"]],
      "Process a " + (json ? "ProtoJSON" : "binary") + " request. ABI success returns a binary CryptoOperationResponse including operation failures.", process);
  }
  return {rust: new Map(Array.from(files, ([name, lines]) => [name, format(lines)])),
    providers: swift.filter(item => /^(Hpke|Rsa)/u.test(item.name)),
    swift: swiftBufferBindings(swift, registry)};
}

// A dynamic lookup has no linker to check its pointer type. Keep the symbol
// and type together and derive both from the linked function's ordered slots.
export function swiftBufferBindings(bindings, registry) {
  const linked = [], loaders = [], aliases = new Map(), symbols = new Set();
  for (const {symbol, name, slots, alias} of bindings) {
    if (symbols.has(symbol)) throw new TypeError("duplicate Swift buffer binding");
    symbols.add(symbol);
    const family = name.replace(/^(MlKem|MlDsa|XWing)\d+/u, "$1").replaceAll("Keypair", "KeyPair");
    const operation = family.replace(/^P(?:256|384|521)(?=GenerateKeyPair|SignDerPrehash|VerifyDerPrehash)/u, "PrimeSignature");
    const type = alias ?? (family.endsWith("Encrypt") || family.endsWith("Decrypt")
      ? "RustCAbiAeadFunction" : operation + "Function");
    const signature = slots.map(slot => slot.join(", ")).join(",\n    ");
    if (aliases.has(type) && aliases.get(type) !== signature) {
      throw new TypeError("inconsistent Swift buffer signatures");
    }
    aliases.set(type, signature);
    registry.push({symbol, name, type: type + "Address", parameters: slots.flat()});
    const method = "load" + name.replaceAll("Keypair", "KeyPair");
    const sig = "  func " + method + "() throws(ReallyMeCryptoError) -> " + type + " {";
    const call = '    try loadFunction("' + symbol + '", as: ' + type + 'Address.self)';
    loaders.push(
      ...(sig.length > 100
        ? ["  func " + method + "() throws(ReallyMeCryptoError)", "    -> " + type, "  {"]
        : [sig]),
      ...(call.length > 100
        ? ['    try loadFunction(', '      "' + symbol + '",', "      as: " + type + "Address.self)"]
        : [call]),
      "  }",
    );
    linked.push('  @_silgen_name("' + symbol + '")', "  func rmCrypto" + name + "Linked(",
      slots.map(slot => "    _: " + slot.join(", _: ")).join(",\n"), "  ) -> Int32");
  }
  const declarations = [...aliases].flatMap(([type, signature]) => {
    const bindingAlias = "typealias " + type + " = RustCAbiBinding<" + type + "Address>";
    return [
      ...(bindingAlias.length > 100
        ? ["typealias " + type + " = RustCAbiBinding<", "  " + type + "Address", ">"]
        : [bindingAlias]),
      ...(type === "ReallyMeCryptoOperationResponseFunction"
        ? [
          "typealias OperationResponseCallback =",
          "  @Sendable (",
          "    " + signature,
          "  ) -> Int32",
        ]
        : []),
      "typealias " + type + "Address =", "  @convention(c) (", "    " + signature, "  ) -> Int32", "",
    ];
  });
  return [...header, "", ...declarations, "extension ReallyMeRustCAbiLibrary {", ...loaders, "}", "",
    "#if REALLYME_CRYPTO_LINKED_FFI", ...linked, "#endif", ""].join("\n");
}

// Swift aliases with identical parameter lists are the same type. Emit one
// invocation per ABI shape so that a raw address never escapes its owner.
function swiftOwnedCalls(registry) {
  const shapes = new Set(), calls = [];
  for (const {type, parameters} of registry) {
    const signature = parameters.join(",");
    if (shapes.has(signature)) continue;
    shapes.add(signature);
    const names = parameters.map((_, index) => "arg" + index);
    const invoke = "      address(" + names.join(", ") + ")";
    const wrappedInvoke = [];
    if (invoke.length > 100) {
      wrappedInvoke.push("      address(");
      let row = "        ";
      names.forEach((arg, idx) => {
        const piece = arg + (idx + 1 < names.length ? "," : ")");
        if (row.length > 8 && row.length + 1 + piece.length > 100) {
          wrappedInvoke.push(row);
          row = "        " + piece;
        } else {
          row += (row.length > 8 ? " " : "") + piece;
        }
      });
      wrappedInvoke.push(row);
    } else {
      wrappedInvoke.push(invoke);
    }
    calls.push("extension RustCAbiBinding where Function == " + type + " {",
      "  func callAsFunction(",
      parameters.map((parameter, index) => "    _ " + names[index] + ": " + parameter).join(",\n"),
      "  ) -> Int32 {", "    withExtendedLifetime(library) {",
      ...wrappedInvoke,
      "    }", "  }", "}", "");
  }
  return [
    "// A dynamic library may be unloaded as soon as its last reference dies.",
    "struct RustCAbiBinding<Function: Sendable>: Sendable {",
    "  private let library: ReallyMeRustCAbiLibrary",
    "  private let address: Function", "",
    "  init(library: ReallyMeRustCAbiLibrary, address: Function) {",
    "    self.library = library", "    self.address = address", "  }", "}", "", ...calls,
  ];
}

export function swiftSymbolRegistry(registry) {
  const symbols = new Set(), names = new Set();
  const cases = [], types = [], functions = [];
  for (const {symbol, name, type} of registry) {
    const key = name[0].toLowerCase() + name.slice(1);
    if (symbols.has(symbol) || names.has(key)) throw new TypeError("ambiguous Swift ABI symbol");
    symbols.add(symbol);
    names.add(key);
    cases.push("  case " + key + ' = "' + symbol + '"');
    const typeCase = "    case ." + key + ": return " + type + ".self";
    types.push(...(typeCase.length > 100
      ? ["    case ." + key + ":", "      return " + type + ".self"]
      : [typeCase]));
    const fnReturn = "        return rmCrypto" + name + "Linked as " + type;
    functions.push("      case ." + key + ":",
      ...(fnReturn.length > 100
        ? ["        return rmCrypto" + name + "Linked", "          as " + type]
        : [fnReturn]));
  }
  if (!cases.length) throw new TypeError("empty Swift symbol registry");
  return [...header, "", ...swiftOwnedCalls(registry), "enum LinkedRustCAbiSymbol: String, CaseIterable {", ...cases, "",
    "  init?(_ symbol: StaticString) {", "    self.init(rawValue: symbol.description)", "  }", "",
    "  var functionType: Any.Type {", "    switch self {", ...types, "    }", "  }", "",
    "  #if REALLYME_CRYPTO_LINKED_FFI", "    var linkedFunction: Any {", "      switch self {",
    ...functions, "      }", "    }", "  #endif", "}", ""].join("\n");
}

// Only operations bound to the owner can contribute to its descriptor.
// A borrowed signer cannot inherit software key agreement or cleanup rights.
function keyDescriptors(document, service, owner) {
  if (!["EcdsaService", "Ed448Service", "PrimeGroupService"].includes(service.name)) return [];
  const scalar = owner === "GroupScalar";
  const family = service.name.slice(0, -7);
  const descriptor = "Crypto" + family + (scalar ? "ScalarDescriptor" : "KeyDescriptor");
  const field = scalar ? "public_element" : "public_key";
  const publicType = "Crypto" + family + (scalar ? "Element" : "PublicKey");
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  message(files, descriptor, field + ":" + publicType + " capabilities:CryptoNativeKeyCapabilities");
  message(files, "CryptoNativeKeyCapabilities",
    "source:NativeKeySource supports_signing:BOOL supports_agreement:BOOL exposes_private_bytes:BOOL " +
    "supports_explicit_zeroize:BOOL zeroizes_private_storage_on_drop:BOOL provider_managed_cleanup:BOOL");
  const bound = new Map(service.method.filter(method => method.options?.["[reallyme.crypto.sdk.v1.borrow_key]"])
    .map(method => [method.name, method.outputType]));
  const returns = (method, type) => bound.get(method) === ".reallyme.crypto.v1." + type;
  const signing = returns("Sign", "CryptoNativeSignatureResult");
  const agreement = scalar ? returns("Multiply", publicType) : returns("Agree", "CryptoNativeAgreementResult");
  if (!returns(scalar ? "PublicElement" : "PublicKey", publicType) ||
      signing !== !scalar || agreement !== (scalar || family === "Ecdsa")) {
    throw new TypeError("invalid native provider boundary for " + descriptor);
  }
  const lines = [];
  for (const opaque of signing ? [false, true] : [false]) {
    const argument = opaque ? "provider" : scalar ? "scalar" : "key";
    const method = opaque ? "opaque" : scalar ? "scalar" : "software";
    const type = opaque ? "impl Opaque" + family + "Signer" : owner;
    const source = opaque ? "OPAQUE_SIGNER" : "SOFTWARE_OWNER";
    lines.push(opaque ? "/// Report provider-managed signing. Association is checked when signing." :
      "/// Describe the public association and cleanup guarantees. Operations still validate key state.",
      "pub fn describe_" + method + "(" + argument + ": &" + type + ") -> Result<" + descriptor + ", CryptoError> {");
    if (!opaque) {
      lines.push("fn require_cleanup<T: zeroize::ZeroizeOnDrop" + (scalar ? "" : " + zeroize::Zeroize") + ">(_: &T) {}",
        "require_cleanup(" + argument + ");");
    }
    const output = scalar ? "CryptoPrimeGroupElement::try_from(&scalar.public_element()?)" :
      method + "_public_output(" + argument + ")";
    lines.push("Ok(" + descriptor + " {", field + ": MessageField::some(" + output + "?),",
      "capabilities: MessageField::some(CryptoNativeKeyCapabilities {",
      "source: NativeKeySource::NATIVE_KEY_SOURCE_" + source + ".into(),",
      "supports_signing: " + signing + ", supports_agreement: " + (!opaque && agreement) + ",",
      "exposes_private_bytes: false, supports_explicit_zeroize: " + (!opaque && !scalar) + ",",
      "zeroizes_private_storage_on_drop: " + !opaque + ", provider_managed_cleanup: " + opaque + ",",
      "}), }) }");
  }
  return lines;
}

// Resolve both halves against the published descriptor. A native key belongs
// to the provider context and must never be reconstructed from a byte field.
export function nativeSignatures(document, metadata) {
  const file = metadata.file.find(item => item.name === "reallyme/crypto/sdk/v1/native_operations.proto");
  const keys = new Map([["Ed448Service", "Ed448Key"], ["EcdsaService", "EcdsaKey"],
    ["EcdsaFormatService", "EcdsaKey"], ["EcdsaDigestService", null], ["PrimeGroupService", "GroupScalar"],
    ["KeyAgreementService", null], ["KeyIdentifierService", null],
    ["LegacyAeadService", null], ["KemConformanceService", null]]);
  const messages = new Map(document.file.find(item => item.name === "reallyme/crypto/v1/crypto.proto")
    .messageType.map(type => [".reallyme.crypto.v1." + type.name, type.name]));
  const outputs = new Map();
  const snake = name => name.replace(/([a-z0-9])([A-Z])/gu, "$1_$2").toLowerCase();
  for (const service of file?.service ?? []) {
    if (!keys.has(service.name) || !service.method?.length) throw new TypeError("unknown native provider");
    const owner = keys.get(service.name);
    keys.delete(service.name);
    const lines = [...header, "// bindings: " + file.name];
    for (const method of service.method) {
      const input = messages.get(method.inputType);
      const output = messages.get(method.outputType);
      const borrow = method.options?.["[reallyme.crypto.sdk.v1.borrow_key]"];
      // The canonical field value is both the reduction result and the input
      // to encoding. Do not copy it into another wire message.
      const fieldInput = service.name === "PrimeGroupService" && method.name === "EncodeField" &&
        input === "CryptoPrimeGroupFieldValue";
      if ((!input?.endsWith("Request") && !fieldInput) || !output || method.clientStreaming || method.serverStreaming ||
          (borrow && !owner)) throw new TypeError("invalid native provider boundary");
      // GroupElement enforces domain membership and clears its backing bytes.
      // Its protobuf representation is produced only at the explicit boundary.
      const result = service.name === "PrimeGroupService" && output === "CryptoPrimeGroupElement"
        ? "GroupElement" : output;
      const args = (borrow ? "&" + owner + ", " : "") + "&" + input;
      lines.push("const _: fn(" + args + ") -> Result<" + result + ", CryptoError> = self::" + snake(method.name) + ";");
    }
    lines.push(...keyDescriptors(document, service, owner));
    if (owner === "GroupScalar") primeOwners(document, outputs, lines);
    signingOwner(document, service, owner, outputs);
    outputs.set(snake(service.name.slice(0, -7)) + "_contract.rs", format(lines));
  }
  if (keys.size) throw new TypeError("missing native provider");
  const verify = contract(document);
  // These native APIs accept adjacent byte slices. Check field order as
  // well as the Rust types, since identical slice types can be interchanged.
  for (const [request, order, result, field, method, owner, alias] of [
    ["LegacyAes256SivOpenRequest", "secret_key nonce associated_data ciphertext",
      "LegacyAes256SivOpenResult", "plaintext", "open_legacy_aes256_siv", "Zeroizing<Vec<u8>>", "PlaintextResult"],
    ["SubjectKeyIdentifierRequest", "subject_public_key_bits",
      "SubjectKeyIdentifierResult", "identifier", "subject_key_identifier_sha1", "SubjectKeyIdentifier", null],
  ]) {
    const inputs = verify(request, order);
    verify(result, field);
    const args = inputs.map(() => alias ? "&ByteSlice" : "&[u8]").join(", ");
    const lines = [...header];
    if (alias) {
      lines.push("type ByteSlice = [u8];", "type " + alias + " = Result<" + owner + ", CryptoError>;");
    }
    lines.push("const _: fn(" + args + ") -> " + (alias ?? "Result<" + owner + ", CryptoError>") + " = self::" + method + ";");
    outputs.set(method + ".rs", format(lines));
  }
  return outputs;
}

// The scalar is import-only. Only elements may lend their encoding or
// transfer a copy to a clearing protobuf owner.
function primeOwners(document, outputs, lines) {
  const read = contract(document);
  const domain = "group:PrimeGroupIdentifier";
  const [selector] = read("PrimeGroupScalarGenerateRequest", domain);
  fieldAndParameterBindings(document, outputs, lines, read, domain);
  for (const scalar of [true, false]) {
    const kind = scalar ? "Scalar" : "Element";
    const owner = "Group" + kind;
    const record = "PrimeGroup" + kind + (scalar ? "ImportRequest" : "");
    const [group, bytes] = read(record, domain + (scalar ? " scalar" : " encoding"));
    const wire = "Crypto" + record;

    const doc = scalar ? "Protected nonzero private scalar, bound to one standard subgroup." :
      "Canonical, validated, nonidentity subgroup element with an erasing owner.";
    const denied = scalar ? ["key.clone()", "key.encoding()"] : [];
    denied.push('format!("{key:?}")');
    const storage = [...header, "/// " + doc, "///",
      ...denied.flatMap(expression => ["/// ```compile_fail",
        "/// use reallyme_crypto::prime_groups::" + owner + ";",
        "/// fn disclose(key: " + owner + ") { let _ = " + expression + "; }", "/// ```"]),
      "pub struct " + owner + " {", "group: PrimeGroup,", "bytes: SecretSlice<u8>,",
      "}", "impl ZeroizeOnDrop for " + owner + " {}", "impl " + owner + " {",
      "/// Domain identity retained across group operations.", "#[must_use]",
      "pub const fn group(&self) -> PrimeGroup { self.group }"];
    if (!scalar) storage.push("/// Borrow the canonical encoding. Intermediate elements can be secret.",
      "#[must_use]", "pub fn " + bytes.name + "(&self) -> &[u8] { self.bytes.expose_secret() }");
    const method = kind.toLowerCase();
    storage.push("}", "impl PrimeGroup {",
      scalar ? "/// Import an exact-width nonzero scalar below the order without reduction." :
        "/// Import a canonical nonidentity subgroup element after domain validation.",
      "pub fn " + method + "(self, " + bytes.name + ": &[u8]) -> Result<" + owner + ", CryptoError> {",
      "if " + bytes.name + ".len() != self." + method + "_len() { return Err(CryptoError::PRIMITIVE_INVALID_LENGTH); }",
      "self.validate_" + method + "(" + bytes.name + ")?;",
      "Ok(" + owner + " { group: self, bytes: secret::copy(" + bytes.name + ")? }) }");
    if (scalar) storage.push("/// Bounded rejection sampling with a fallible cryptographic entropy source.",
      "pub fn random_scalar(self, rng: &mut impl SecureRandom) -> Result<GroupScalar, CryptoError> {",
      "self.sample_scalar(rng) } }");
    else storage.push(...elementBindings(read, domain, lines));
    outputs.set("prime_group_" + method + ".rs", format(storage));
    lines.push("impl TryFrom<&" + wire + "> for " + owner + " {", "type Error = CryptoError;",
      "fn try_from(request: &" + wire + ") -> Result<Self, Self::Error> {",
      "group(request." + group.name + ".as_option())?." + kind.toLowerCase() + "(&request." + bytes.name + ") } }");
    if (!scalar) lines.push("impl TryFrom<&GroupElement> for " + wire + " {", "type Error = CryptoError;",
      "fn try_from(value: &GroupElement) -> Result<Self, Self::Error> {", "let mut output = Self {",
      group.name + ": MessageField::some(identifier(value.group())),", bytes.name + ": Vec::new().into(), };",
      "copy_bytes(&mut output." + bytes.name + ", value." + bytes.name + "())?;", "Ok(output) } }");
  }
  lines.push("/// Generate a scalar in protected storage using OS entropy.",
    "pub fn generate_scalar(request: &CryptoPrimeGroupScalarGenerateRequest) -> Result<GroupScalar, CryptoError> {",
    "generate_scalar_with_rng(request, &mut crate::key_random::OsSecureRandom) }",
    "/// Generate with an injected cryptographic entropy source.",
    "pub fn generate_scalar_with_rng(request: &CryptoPrimeGroupScalarGenerateRequest,",
    "rng: &mut impl crate::key_random::SecureRandom) -> Result<GroupScalar, CryptoError> {",
    "group(request." + selector.name + ".as_option())?.random_scalar(rng) }");
}

// Only the element module can construct an output. Even successful backend
// operations must supply the exact registered width for the selected domain.
function elementBindings(read, domain, lines) {
  const [base] = read("PrimeGroupMultiplyRequest", "base:PrimeGroupElement");
  const [, ...inputs] = read("PrimeGroupLinearCombinationRequest",
    domain + " coefficient base:PrimeGroupElement offset:PrimeGroupElement");
  read("PrimeGroupDomainRequest", domain);
  read("NativePublicKeyRequest", "");
  const [secret] = read("NativeAgreementResult", "shared_secret");
  lines.push("impl TryFrom<&GroupElement> for CryptoNativeAgreementResult {", "type Error = CryptoError;",
    "fn try_from(element: &GroupElement) -> Result<Self, Self::Error> {",
    "Ok(Self { " + secret.name + ": crypto_proto::SecretBytes::try_from_slice(element.agreement_bytes()?)? }) } }");
  const argumentsList = inputs.map(field => field.name + (field.typeName ? ": &GroupElement" : ": &[u8]"));
  const checks = inputs.filter(field => field.typeName).map(field => field.name + ".group() != self");
  return [
    "/// Validated standard generator.",
    "pub fn generator(self) -> Result<GroupElement, CryptoError> { self.element(self.domain().generator) }",
    "/// Combine a bounded coefficient and two elements in this domain. The final identity is forbidden.",
    "pub fn linear_combination(self, " + argumentsList.join(", ") + ") -> Result<GroupElement, CryptoError> {",
    "if " + checks.join(" || ") + " { return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER); }",
    "GroupElement::from_backend(self, self.combine_elements(" + inputs.map(field => field.name).join(", ") + ")?) } }",
    "impl GroupScalar {",
    "/// Multiply a validated base in the scalar's domain, returning the complete element.",
    "pub fn multiply(&self, " + base.name + ": &GroupElement) -> Result<GroupElement, CryptoError> {",
    "GroupElement::from_backend(self.group(), self.product(" + base.name + ")?) }",
    "/// Derive the public element with the standard generator.",
    "pub fn public_element(&self) -> Result<GroupElement, CryptoError> { self.multiply(&self.group().generator()?) } }",
    "impl GroupElement {",
    "fn from_backend(group: PrimeGroup, bytes: SecretSlice<u8>) -> Result<Self, CryptoError> {",
    "if bytes.expose_secret().len() != group.element_len() { return Err(CryptoError::BACKEND_INTERNAL); }",
    "Ok(Self { group, bytes }) }",
    "/// Fixed-width x coordinate for EC or the complete DH encoding, in clearing storage.",
    "pub fn agreement_secret(&self) -> Result<SecretSlice<u8>, CryptoError> { secret::copy(self.agreement_bytes()?) } }",
  ];
}

// Preserve optional parameter presence and wire order across both interfaces.
// In particular, a present empty q or j must reach the native validator.
function fieldAndParameterBindings(document, outputs, lines, read, domain) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const request = "CryptoPrimeGroupDhParametersValidationRequest";
  const [group, ...parameters] = message(files, request,
    "group:CryptoPrimeGroupIdentifier p:BYTES g:BYTES q:?BYTES j:?BYTES");
  const [result] = read("PrimeGroupDhParametersValidationResult", domain);
  const args = parameters.map(field => field.name + (field.proto3Optional ? ": Option<&[u8]>" : ": &[u8]"));
  const values = parameters.map(field => field.proto3Optional ? "request." + field.name + ".as_deref()" : "&request." + field.name);
  outputs.set("prime_group_parameters.rs", format([...header, "impl PrimeGroup {",
    "/// Validate minimal unsigned big-endian DH parameters for this built-in group.",
    "///",
    "/// Exact `p` and `g` identify the registered subgroup even when `q` is absent.",
    "/// A supplied `q` must match; a supplied `j` must equal `(p - 1) / q`, using",
    "/// the built-in order whether or not `q` was supplied. Present-empty values,",
    "/// sign padding and elliptic-curve groups are rejected. Protocol strength",
    "/// and acceptance remain caller policy; no caller-defined group is admitted.",
    "pub fn validate_dh_parameters(self, " + args.join(", ") + ") -> Result<(), CryptoError> {",
    "self.validate_parameters(" + parameters.map(field => field.name).join(", ") + ") } }"]));
  lines.push("/// Validate explicit parameters against a built-in domain, preserving optional inputs.",
    "pub fn validate_dh_parameters(request: &" + request + ") -> Result<CryptoPrimeGroupDhParametersValidationResult, CryptoError> {",
    "let group = group(request." + group.name + ".as_option())?;",
    "group.validate_dh_parameters(" + values.join(", ") + ")?;",
    "Ok(CryptoPrimeGroupDhParametersValidationResult { " + result.name + ": MessageField::some(identifier(group)) }) }");
  const [source, input] = read("PrimeGroupReduceToFieldRequest", domain + " input");
  const [target, value] = read("PrimeGroupFieldValue", domain + " value");
  outputs.set("prime_group_field.rs", format([...header, "impl PrimeGroup {",
    "/// Reduce a bounded unsigned input into an exact-width clearing owner.",
    "pub fn reduce_to_field(self, " + input.name + ": &[u8]) -> Result<SecretSlice<u8>, CryptoError> {",
    "self.reduce_into(" + input.name + ", secret::copy) }",
    "/// Encode a canonical nonzero field value. Exceptional inputs and identity outputs are rejected.",
    "pub fn encode_field(self, " + value.name + ": &[u8]) -> Result<GroupElement, CryptoError> {",
    "self.encode_canonical_field(" + value.name + ") } }"]));
  lines.push("/// Reduce directly into the clearing output field.",
    "pub fn reduce_to_field(request: &CryptoPrimeGroupReduceToFieldRequest) -> Result<CryptoPrimeGroupFieldValue, CryptoError> {",
    "let group = group(request." + source.name + ".as_option())?;",
    "Ok(CryptoPrimeGroupFieldValue { " + target.name + ": MessageField::some(identifier(group)),",
    value.name + ": group.reduce_into(&request." + input.name + ", crypto_proto::SecretBytes::try_from_slice)?, }) }",
    "/// Consume the same canonical field representation emitted by reduction.",
    "pub fn encode_field(request: &CryptoPrimeGroupFieldValue) -> Result<GroupElement, CryptoError> {",
    "group(request." + target.name + ".as_option())?.encode_field(&request." + value.name + ") }");
}
