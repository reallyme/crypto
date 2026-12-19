// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { hkdfProvider } from "./generate_hkdf_views.mjs";
import { contract } from "./generate_dispatch_proofs.mjs";
import { suiteFields } from "./generate_hpke_constants.mjs";
import { format, header } from "./generate_rust_views.mjs";

// Native consumers can disable operation-response and its protobuf runtime.
// Keep the closed Rust enums separate from the feature-gated conversions.
function projection(document, name, {hash = false, identifier, error, rejection, wire = name, subset, description, proto = "Proto" + name}) {
  const file = document.file.find(f => f.package === "reallyme.crypto.v1" &&
    f.enumType?.some(type => type.name === wire));
  if (!file) throw new TypeError("missing native enum " + name);
  const index = file.enumType.findIndex(type => type.name === wire);
  const entries = file.enumType[index].value;
  const prefix = wire.replace(/([a-z0-9])([A-Z])/gu, "$1_$2").toUpperCase() + "_";
  if (!entries?.length || entries[0].number !== 0 || entries[0].name !== prefix + "UNSPECIFIED") {
    throw new TypeError("invalid policy sentinel");
  }
  // FileDescriptorProto.enum_type is field 5 and EnumDescriptorProto.value is field 2.
  const comments = new Map(file.sourceCodeInfo.location.filter(l => l.path?.[0] === 5 &&
    l.path[1] === index && l.leadingComments).map(l => [l.path.join("."), l.leadingComments.trim()]));
  const docs = key => {
    const text = comments.get(key);
    if (!text) throw new TypeError("missing enum documentation " + name);
    return text.split("\n").map(line => "/// " + line.trim());
  };
  if (subset && (!Array.isArray(subset) || !subset.length || new Set(subset).size !== subset.length)) {
    throw new TypeError("invalid native selector subset");
  }
  let input = "EnumValue<" + proto + ">";
  let field;
  if (identifier) {
    const fields = file.messageType.find(m => m.name === identifier)?.field;
    if (fields?.length !== 1 || fields[0].typeName !== "." + file.package + "." + wire ||
        fields[0].type !== "TYPE_ENUM" || fields[0].number !== 1 || fields[0].label !== "LABEL_OPTIONAL" ||
        fields[0].oneofIndex !== undefined || fields[0].proto3Optional) throw new TypeError("invalid identity message");
    input = "&" + identifier;
    field = fields[0].name;
  }
  const value = field ? "value." + field : "value";
  const enums = ["", ...(description ? ["/// " + description] : docs("5." + index)),
    hash ? "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]" : "#[derive(Debug, Clone, Copy, PartialEq, Eq)]"];
  if (file.name.endsWith("/policy.proto") || name === "OperationFamily") enums.push("#[non_exhaustive]");
  enums.push("#[repr(i32)]", "pub enum " + name + " {");
  const from = [], to = [], variants = [];
  const numbers = new Set();
  for (const [i, entry] of entries.entries()) {
    if (!i) continue;
    if (!entry.name.startsWith(prefix) || !Number.isInteger(entry.number) ||
        entry.number <= 0 || numbers.has(entry.number)) throw new TypeError("invalid policy discriminant");
    numbers.add(entry.number);
    if (subset && !subset.includes(entry.name)) continue;
    const suffix = entry.name.slice(prefix.length);
    const native = name === "EcdsaCurve" ? suffix.replace(/^NIST_/u, "") :
      name === "EcdsaHash" ? suffix.replace(/^SHA2_/u, "SHA") : suffix;
    const variant = native.split("_").map(word => /^\d/u.test(word) ? "_" + word :
      word[0] + word.slice(1).toLowerCase()).join("");
    variants.push({suffix, variant});
    let details;
    if (name === "DomainKeyPurpose") {
      details = ["/// Domain separation for the " + suffix.toLowerCase().replaceAll("_", " ").replace("aead", "AEAD") + "."];
    } else if (name === "OperationFamily" || name === "HpkeComponentSupport") {
      details = ["/// Protocol identifier `" + entry.name + "`."];
    } else if (subset) {
      const algorithm = suffix.replace(/^SHA2_/u, "SHA-").replace(/^SHA3_/u, "SHA3-").replace(/^HMAC_SHA/u, "HMAC-SHA-");
      details = ["/// " + algorithm + "."];
    } else {
      details = docs("5." + index + ".2." + i);
    }
    enums.push(...details, variant + " = " + entry.number + ",");
    from.push("            Some(" + proto + "::" + entry.name + ") => {\n                Ok(Self::" + variant + ")\n            }");
    to.push(name + "::" + variant + " => Self::" + entry.name + ",");
  }
  if (subset && variants.length !== subset.length) throw new TypeError("unregistered native selector");
  enums.push("}");
  const rejected = subset ? "_" : "Some(" + proto + "::" + entries[0].name + ") | None";
  const conversions = ["", "impl TryFrom<" + input + "> for " + name + " {",
    "type Error = " + error + ";", "fn try_from(value: " + input + ") -> Result<Self, Self::Error> {",
    "match " + value + ".as_known() {", ...from,
    rejected + " => Err(" + rejection + "),", "}", "}", "}",
    "", "impl From<" + name + "> for " + proto + " {", "fn from(value: " + name + ") -> Self {",
    "match value {", ...to, "}", "}", "}"];
  return {source: file.name, enums, conversions, variants, field};
}

// Enumerate every branch so a new provider operation requires a reviewed
// handle and output classification before code generation can succeed.
export function platformKeyPolicy(variants, metadata) {
  const entries = metadata.file.find(file => file.name === "reallyme/crypto/sdk/v1/selectors.proto")
    ?.options?.["[reallyme.crypto.sdk.v1.platform_key_contract]"];
  if (!Array.isArray(entries) || entries.length !== variants.length) throw new TypeError("incomplete platform key policy");
  const handles = [], secrets = [];
  for (const {suffix, variant} of variants) {
    const matches = entries.filter(entry => entry.operation === "PLATFORM_KEY_OPERATION_" + suffix);
    const item = matches[0];
    if (matches.length !== 1 || typeof item.requiresExistingKey !== "boolean" ||
        typeof item.producesSecretMaterial !== "boolean") {
      throw new TypeError("invalid platform key policy " + suffix);
    }
    handles.push("Self::" + variant + " => " + item.requiresExistingKey + ",");
    secrets.push("Self::" + variant + " => " + item.producesSecretMaterial + ",");
  }
  return ["impl PlatformKeyOperation {",
    "/// Semantic operation family used by policy and telemetry.", "#[must_use]",
    "pub const fn family(self) -> OperationFamily { OperationFamily::PlatformKey }",
    "/// Whether the provider needs an existing key handle.", "#[must_use]",
    "pub const fn requires_existing_key(self) -> bool { match self {", ...handles, "} }",
    "/// Whether a successful result requires a clearing owner for secret material.", "#[must_use]",
    "pub const fn produces_secret_material(self) -> bool { match self {", ...secrets, "} }", "}"];
}

export function policyEnums(document, metadata) {
  const policy = document.file.find(f => f.name === "reallyme/crypto/v1/policy.proto");
  const names = new Set(["SecretMaterialOperation"]);
  for (const type of ["MaterialPolicy", "OperationSecretMaterialPolicy"]) {
    for (const field of policy.messageType.find(message => message.name === type).field) {
      if (field.type === "TYPE_ENUM") names.add(field.typeName.split(".").at(-1));
    }
  }
  const output = new Map();
  function emit(folder, file, types, options) {
    const items = types.map(type => projection(document, type, options));
    const banner = [...header.slice(0, -1), "// source: " + items[0].source];
    if (file === "prime_group") items[0].enums.push(...groupDomains(document, items[0].variants));
    if (file === "platform_key") items[0].enums.push(...platformKeyPolicy(items[0].variants, metadata));
    output.set(folder + "/" + file + ".rs", format([...banner, ...items.flatMap(item => item.enums)]));
    output.set(folder + "/convert_" + file + ".rs", format([...banner, ...items.flatMap(item => item.conversions)]));
  }
  const invalid = {error: "CryptoError", rejection: "CryptoError::PRIMITIVE_INVALID_PARAMETER"};
  const unsupported = {error: "UnsupportedProtoAlgorithm", rejection: "UnsupportedProtoAlgorithm"};
  emit("secret_material", "enums", [...names], invalid);
  emit("operations", "family", ["OperationFamily"], {...invalid, hash: true,
    wire: "CryptoAlgorithmFamily", proto: "CryptoAlgorithmFamily"});
  emit("operations", "platform_key", ["PlatformKeyOperation"], {...invalid, hash: true});
  emit("operations", "ed448", ["Ed448Operation"], {error: "CryptoError", rejection: "CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM"});
  emit("operations", "ecdsa_encoding", ["EcdsaEncoding"], unsupported);
  emit("operations", "ecdsa_curve", ["EcdsaCurve"], {...unsupported, identifier: "CryptoEcdsaCurveIdentifier"});
  emit("operations", "prime_group", ["PrimeGroup"], {...unsupported, identifier: "CryptoPrimeGroupIdentifier"});
  return output;
}

// The RSA C ABI has its own numeric registry. Bind it by name so a sparse
// protobuf number can never be interpreted as a C selector.
export function rsaEnums(document) {
  const enums = [...header], conversions = [...header];
  for (const [name, wire, ffi] of [
    ["RsaHash", "RsaHashAlgorithm", "RSA_HASH_"],
    ["RsaPublicKeyDerEncoding", "RsaPublicKeyDerEncoding", "RSA_DER_"],
  ]) {
    const identifier = "Crypto" + name + "Identifier";
    const item = projection(document, name, {wire, identifier,
      error: "UnsupportedProtoAlgorithm", rejection: "UnsupportedProtoAlgorithm"});
    const key = item.field;
    const selectors = item.variants.map(({suffix, variant}) =>
      [variant, "crypto_core::contract_constants::rsa_ffi::" + ffi + suffix + "_FFI_ID"]);
    enums.push(...item.enums, "impl " + name + " {",
      "/// Numeric identifier used by the C ABI.", "pub const fn ffi_id(self) -> u32 {", "match self {",
      ...selectors.map(([variant, id]) => "Self::" + variant + " => " + id + ","), "}", "}",
      "/// Reject unassigned C identifiers.", "pub const fn from_ffi_id(value: u32) -> Option<Self> {", "match value {",
      ...selectors.map(([variant, id]) => id + " => Some(Self::" + variant + "),"),
      "_ => None,", "}", "}", "}");
    conversions.push(...item.conversions, "impl From<" + name + "> for " + identifier + " {",
      "fn from(value: " + name + ") -> Self {", "Self { " + key + ": Proto" + name + "::from(value).into() }", "}", "}");
  }
  return new Map([...rsaOwners(document), ["identities.rs", format(enums)], ["convert_identities.rs", format(conversions)]]);
}

// These native types select a subset of a broader wire enum. In particular,
// the optional HKDF SHA3 profile is not a dispatchable KdfAlgorithm.
export function primitiveSelectors(document, metadata, target) {
  const options = metadata.file.find(file => file.name === "reallyme/crypto/sdk/v1/selectors.proto")?.options;
  const output = new Map();
  const render = (path, item) => {
    const banner = [...header.slice(0, -1), "// source: " + item.source];
    const folder = target === "crypto" ? "operations/" : "";
    output.set(folder + path + ".rs", format([...banner, ...item.enums]));
    output.set(folder + "convert_" + path + ".rs", format([...banner, ...item.conversions]));
  };
  function selected(option, name, wire, description, identifier) {
    const subset = options?.["[reallyme.crypto.sdk.v1." + option + "]"];
    if (!Array.isArray(subset)) throw new TypeError("missing native selector subset");
    const item = projection(document, name, {subset, wire, identifier, description,
      hash: name === "HkdfSuite", proto: wire, error: "UnsupportedProtoAlgorithm", rejection: "UnsupportedProtoAlgorithm"});
    if (identifier) {
      item.conversions.push("", "impl From<" + name + "> for " + identifier + " {",
        "fn from(value: " + name + ") -> Self {", "Self { " + item.field + ": " + wire + "::from(value).into() }", "}", "}");
    }
    render(option, item);
    return item.variants;
  }
  if (target === "hkdf") {
    const suites = selected("hkdf_hash", "HkdfSuite", "HashAlgorithm", "Hash function backing an HKDF operation.", "CryptoHkdfSuiteIdentifier");
    output.set("provider.rs", hkdfProvider(document, suites));
    render("domain_key_purpose", projection(document, "DomainKeyPurpose", {
      hash: true, wire: "HkdfDomainKeyPurpose", proto: "ProtoPurpose",
      error: "CryptoError", rejection: "CryptoError::PRIMITIVE_INVALID_PARAMETER",
    }));
  } else if (target === "pbkdf2") {
    selected("pbkdf2_prf", "Pbkdf2Prf", "MacAlgorithm", "PRF used by PBKDF2.", "CryptoPbkdf2PrfIdentifier");
  } else if (target === "crypto") {
    selected("ecdsa_hash", "EcdsaHash", "HashAlgorithm", "Explicit ECDSA hash, selected from validated signature parameters.");
  } else throw new TypeError("unknown primitive selector target");
  return output;
}

// Every capability identifies exactly one suite component. Reject a schema
// where the oneof and the independently registered suite IDs diverge.
function componentCapabilities(document, components) {
  const messages = document.file.filter(file => file.package === "reallyme.crypto.v1")
    .flatMap(file => file.messageType ?? []).filter(message => message.name === "CryptoHpkeComponentCapability");
  const [message] = messages;
  if (messages.length !== 1 || message.oneofDecl?.length !== 1 || message.oneofDecl[0].name !== "component" ||
      message.field?.length !== components.length + 1) throw new TypeError("invalid HPKE capability shape");
  const lines = [];
  for (const [i, {name, type}] of [...components, {name: "support", type: "HpkeComponentSupport"}].entries()) {
    const field = message.field.find(item => item.number === i + 1);
    const support = name === "support";
    if (field?.name !== name || field.type !== "TYPE_ENUM" || field.typeName !== ".reallyme.crypto.v1." + type ||
        field.label !== "LABEL_OPTIONAL" || field.proto3Optional || field.oneofIndex !== (support ? undefined : 0)) {
      throw new TypeError("changed HPKE capability component " + name);
    }
    if (support) continue;
    const variant = name[0].toUpperCase() + name.slice(1);
    lines.push("/// Report registered " + name.toUpperCase() + " support in the current build.",
      "pub fn " + name + "_capability(value: " + type + ") -> Result<CryptoHpkeComponentCapability, HpkeError> {",
      "let wire = EnumValue::<Proto" + variant + ">::from(i32::from(value as u16));",
      "if wire.as_known().is_none() { return Err(HpkeError::PROVIDER_UNSUPPORTED_ALGORITHM); }",
      "Ok(CryptoHpkeComponentCapability { component: Some(Component::" + variant + "(wire)),",
      "support: ProtoSupport::from(value.support()).into(), }) }");
  }
  return lines;
}

export function hpkeSupport(document) {
  const item = projection(document, "HpkeComponentSupport", {
    proto: "ProtoSupport", error: "HpkeError", rejection: "HpkeError::PRIMITIVE_INVALID_PARAMETER",
  });
  const banner = [...header.slice(0, -1), "// source: " + item.source];
  const fields = suiteFields(document);
  const params = fields.map(({name, type}) => name + ": " + type);
  const names = fields.map(field => field.name);
  const known = variable => names.map(name => variable + "." + name + ".as_known().is_none()").join(" || ");
  const reject = "{ return Err(HpkeError::PROVIDER_UNSUPPORTED_ALGORITHM); }";
  return new Map([
    ["suite.rs", format([...header,
      "/// Registered suite identity. Provider availability is checked separately.",
      "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
      "pub struct HpkeSuite {",
      ...params.flatMap((param, i) => ["/// Registered " + names[i].toUpperCase() + " component.", "pub " + param + ","]),
      "}", "impl HpkeSuite {",
      "/// Construct a suite from registered components.",
      "pub const fn new(" + params.join(", ") + ") -> Self { Self { " + names.join(", ") + " } }",
      ...names.flatMap(name => ["/// Numeric " + name.toUpperCase() + " identifier.",
        "pub const fn " + name + "_id(self) -> u16 { self." + name + " as u16 }"]),
      "}",
    ])],
    ["convert_suite.rs", format([...header,
      "impl TryFrom<&HpkeSuiteIdentifier> for HpkeSuite { type Error = HpkeError;",
      "fn try_from(value: &HpkeSuiteIdentifier) -> Result<Self, Self::Error> {",
      "if " + known("value") + " " + reject,
      "Ok(Self {",
      ...fields.map(({name, type}) => name + ": " + type + "::try_from(component_number(value." + name + ".to_i32())?)?,"),
      "}) } }",
      "impl TryFrom<HpkeSuite> for HpkeSuiteIdentifier { type Error = HpkeError;",
      "fn try_from(value: HpkeSuite) -> Result<Self, Self::Error> {",
      "let wire = Self {",
      ...names.map(name => name + ": i32::from(value." + name + "_id()).into(),"),
      "};", "if " + known("wire") + " " + reject, "Ok(wire) } }",
    ])],
    ["support.rs", format([...banner, ...item.enums])],
    ["convert_support.rs", format([...banner, "// source: reallyme/crypto/v1/crypto.proto", ...item.conversions, ...componentCapabilities(document, fields)])],
  ]);
}

// The borrowed XOF operates on an existing slice. Only the wire operation
// admits an untrusted optional length and allocates the clearing destination.
export function shakeBindings(document) {
  const file = document.file.find(item => item.name === "reallyme/crypto/v1/crypto.proto");
  const messages = new Map(file.messageType.map(message => [message.name, message.field]));
  const selector = ".reallyme.crypto.v1.ShakeAlgorithm";
  const profile = file.enumType.find(item => item.name === "ShakeAlgorithm").value;
  const names = new Set(profile.map(item => item.name));
  if (profile.length !== 3 || names.size !== 3 ||
      profile[0].name !== "SHAKE_ALGORITHM_UNSPECIFIED" || profile[0].number !== 0 ||
      !names.has("SHAKE_ALGORITHM_SHAKE128") || !names.has("SHAKE_ALGORITHM_SHAKE256") ||
      new Set(profile.map(item => item.number)).size !== profile.length) {
    throw new TypeError("unsupported SHAKE algorithm profile");
  }
  for (const [name, expected] of [
    ["CryptoShakeExpandRequest", [["algorithm", "TYPE_ENUM"], ["input", "TYPE_BYTES"], ["output_length", "TYPE_UINT32"]]],
    ["CryptoShakeExpandResult", [["algorithm", "TYPE_ENUM"], ["output", "TYPE_BYTES"]]],
  ]) {
    const fields = messages.get(name);
    if (fields?.length !== expected.length || fields.some((field, index) =>
      field.name !== expected[index][0] || field.type !== expected[index][1] ||
      field.number !== index + 1 || field.label !== "LABEL_OPTIONAL" ||
      (index === 0 && field.typeName !== selector) ||
      Boolean(field.proto3Optional) !== (index === 2) || (index !== 2 && field.oneofIndex !== undefined))) {
      throw new TypeError("invalid SHAKE request or result");
    }
  }
  const leaf = [...header], operations = [...header], dispatch = [...header,
    "pub(super) fn process_shake_expand(request: &CryptoShakeExpandRequest)",
    "-> Result<CryptoShakeExpandResult, CryptoWireError> { match request.algorithm.as_known() {"];
  for (const {name} of profile.slice(1)) {
    const bits = name.slice("SHAKE_ALGORITHM_SHAKE".length);
    const method = "shake" + bits + "_expand";
    const doc = "/// Expand SHAKE" + bits + " directly into caller-owned storage. Clear secret output after use.";
    leaf.push(doc, "pub fn " + method + "(input: &[u8], output: &mut [u8]) {",
      "expand::<shake::Shake" + bits + ">(input, output); }");
    operations.push('#[cfg(feature = "sha3")]', doc,
      "pub fn " + method + "_into(input: &[u8], output: &mut [u8]) {",
      "let _policy = bind_operation_policy(SecretMaterialOperation::ShakeExpand);",
      "crypto_sha3::" + method + "(input, output); }");
    dispatch.push("Some(ShakeAlgorithm::" + name + ") => expand_request(request, crate::operations::hash::" + method + "_into),");
  }
  dispatch.push("_ => Err(unsupported_algorithm()), } }");
  return {leaf: format(leaf), operations: format(operations), dispatch: format(dispatch)};
}

// Native RSA callers need clearing, non-serializable owners even without
// the protobuf runtime. Bind their positional arguments to the checked
// request fields, retaining independent hash parameters and exact DER.
export function rsaOwners(document) {
  const read = contract(document);
  const prefix = "public_key_der public_key_encoding:.reallyme.crypto.v1.RsaPublicKeyDerEncoding ";
  const result = read("RsaPublicRepresentativesResult", "ordinary complement");
  read("NativeVerificationResult", "status:VerificationStatus");
  const files = new Map(signingViews(read));
  for (const [suffix, native, shape, route, fn] of [
    ["PublicRepresentatives", "PublicRepresentativesInputs", "signature", "representatives", "rsa_public_representatives"],
    ["PssVerify", "RsaPssVerifyInputs", "params:RsaPssParams message signature", "pss", "verify_rsa_pss"],
  ]) {
    const request = "Rsa" + suffix + "Request";
    const fields = read(request, prefix + shape);
    const stored = [], accessors = [], copies = [], args = [], types = [], wipe = [];
    const selectors = [];
    for (const {name, type} of fields) {
      const bytes = type === "TYPE_BYTES";
      const field = name === "public_key_encoding" ? "encoding" : name;
      const value = bytes ? "&[u8]" : field === "encoding" ? "RsaPublicKeyDerEncoding" : "RsaPssParams";
      types.push(value);
      args.push((bytes ? "&" : "") + "self." + field);
      stored.push(field + ": " + (bytes ? "Zeroizing<Vec<u8>>" : value) + ",");
      accessors.push("/// Access the unmodified " + name.replaceAll("_", " ") + ".",
        "pub fn " + field + "(&self) -> " + value + " { " + (bytes ? "&" : "") + "self." + field + " }");
      if (bytes) {
        wipe.push("self." + field + ".zeroize();");
        copies.push(field + ": copy_bytes(&value." + field + ")?,");
      } else {
        selectors.push(field === "encoding" ?
          "let encoding = RsaPublicKeyDerEncoding::try_from(&CryptoRsaPublicKeyDerEncodingIdentifier {encoding: value.public_key_encoding})?;" :
          "let params = RsaPssParams::try_from(value.params.as_option().ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?)?;");
        copies.push(field + ",");
      }
    }
    const verify = route === "pss";
    const call = "crate::" + fn + "(" + args.join(", ") + ")";
    const lines = [...header, "/// Protected inputs for `Crypto" + request + "`. DER and signatures retain their exact widths.",
      "pub struct " + native + " {", ...stored, "}", "impl " + native + " {", ...accessors];
    if (verify) {
      lines.push("/// Verify with independent message and MGF1 hashes. A mismatch remains a typed error.",
        "pub fn verify(&self) -> Result<CryptoNativeVerificationResult, CryptoError> {", call + "?;",
        "Ok(CryptoNativeVerificationResult { status: CryptoVerificationStatus::CRYPTO_VERIFICATION_STATUS_VALID.into() }) }");
    } else {
      lines.push("/// Recover both representatives. Neither establishes validity or trust.",
        "pub fn recover(&self) -> Result<RsaPublicRepresentatives, CryptoError> {", call, "}",
        "/// Copy the recovered values into protected protobuf storage.",
        "pub fn result(&self) -> Result<CryptoRsaPublicRepresentativesResult, CryptoError> {",
        "CryptoRsaPublicRepresentativesResult::try_from(&self.recover()?) }");
    }
    lines.push("}", "impl TryFrom<&Crypto" + request + "> for " + native + " {",
      "type Error = CryptoError;", "fn try_from(value: &Crypto" + request + ") -> Result<Self, Self::Error> {",
      ...selectors, "super::admit_inputs::" + route + "(&value.public_key_der, encoding, &value.signature)?;",
      "Ok(Self {", ...copies, "}) } }", "impl Zeroize for " + native + " { fn zeroize(&mut self) {", ...wipe, "} }",
      "impl ZeroizeOnDrop for " + native + " {}");
    if (!verify) {
      lines.push("impl TryFrom<&RsaPublicRepresentatives> for CryptoRsaPublicRepresentativesResult {",
        "type Error = CryptoError;", "fn try_from(value: &RsaPublicRepresentatives) -> Result<Self, Self::Error> {",
        "Ok(Self {", ...result.map(({name}) => name + ": crypto_proto::SecretBytes::try_from_slice(value." + name + "())?,"),
        "}) } }");
    }
    files.set(route + "_inputs.rs", format(lines));
    const signature = "fn(" + types.join(", ") + ") -> ";
    const proof = verify
      ? [...header, "type PssVerifier = " + signature + "Result<(), CryptoError>;",
        "const _: PssVerifier = self::" + fn + ";"]
      : [...header, "type RsaPublicRepresentativesResult = Result<RsaPublicRepresentatives, CryptoError>;",
        "const _: " + signature + "RsaPublicRepresentativesResult = self::" + fn + ";"];
    if (!verify) {
      proof.push("/// Exact-width public representatives. Neither result establishes validity or trust.",
        "/// Recovered identity or session evidence is wiped on drop.",
        "pub struct RsaPublicRepresentatives {", ...result.map(({name}) => name + ": SecretSlice<u8>,"), "}",
        "impl RsaPublicRepresentatives {", ...result.flatMap(({name}) => [
          name === "ordinary" ? "/// RFC 8017 RSAVP1 output in the exact key width." :
            "/// Modulus complement for protocols that explicitly specify its use.",
          "pub fn " + name + "(&self) -> &[u8] { self." + name + ".expose_secret() }"]),
        "}", "impl zeroize::ZeroizeOnDrop for RsaPublicRepresentatives {}");
    }
    files.set(route + "_binding.rs", format(proof));
  }
  return files;
}

function signingViews(read) {
  const [importKey] = read("RsaSigningKeyImportRequest", "secret_key");
  const components = read("RsaSigningKeyImportResult", "public_key_spki_der modulus exponent");
  const [key, message] = read("RsaPkcs1v15Sha256SignRequest", "secret_key message");
  const [signature] = read("RsaPkcs1v15Sha256SignResult", "signature");
  const field = name => name === "public_key_spki_der" ? "spki_der" : name;
  const publicKey = [...header, "/// Canonical public RSA components for SPKI and JWK publication.",
    "#[derive(Debug, Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]",
    "pub struct RsaSigningPublicKey {",
    ...components.flatMap(({name}) => [
      name === "public_key_spki_der" ? "/// DER SubjectPublicKeyInfo with rsaEncryption and a NULL parameter." :
        "/// Minimal unsigned big-endian " + name + " without a DER sign octet.",
      "pub " + field(name) + ": Vec<u8>,"]),
    "}", "const _: fn(&[u8]) -> Result<RsaSigningKey, CryptoError> = RsaSigningKey::from_pkcs8_der;",
    "const _: fn(&RsaSigningKey) -> Result<RsaSigningPublicKey, CryptoError> = RsaSigningKey::public_key;",
    "const _: fn(&RsaSigningKey, &[u8]) -> Result<Vec<u8>, CryptoError> = RsaSigningKey::sign_rs256;"];
  const signing = [...header,
    "impl TryFrom<&CryptoRsaSigningKeyImportRequest> for RsaSigningKey {",
    "type Error = CryptoError;",
    "fn try_from(request: &CryptoRsaSigningKeyImportRequest) -> Result<Self, Self::Error> {",
    "Self::from_pkcs8_der(&request." + importKey.name + ") } }",
    "impl RsaSigningKey {",
    "/// Transfer the validated public components without copying the buffers.",
    "pub fn public_key_proto(&self) -> Result<CryptoRsaSigningKeyImportResult, CryptoError> {",
    "let mut public = self.public_key()?;", "Ok(CryptoRsaSigningKeyImportResult {",
    ...components.map(({name}) => name + ": core::mem::take(&mut public." + field(name) + ").into(),"),
    "}) } }",
    "/// Import consumes the request so encoded private material is cleared immediately.",
    "/// The message retains its original clearing allocation through signing.",
    "pub struct RsaPkcs1v15Sha256SignInputs { key: RsaSigningKey, message: crypto_proto::SecretBytes }",
    "impl ZeroizeOnDrop for RsaPkcs1v15Sha256SignInputs {}",
    "impl TryFrom<CryptoRsaPkcs1v15Sha256SignRequest> for RsaPkcs1v15Sha256SignInputs {",
    "type Error = CryptoError;",
    "fn try_from(mut request: CryptoRsaPkcs1v15Sha256SignRequest) -> Result<Self, Self::Error> {",
    "let key = RsaSigningKey::from_pkcs8_der(&request." + key.name + ")?;",
    "Ok(Self { key, message: core::mem::take(&mut request." + message.name + ") }) } }",
    "impl RsaPkcs1v15Sha256SignInputs {",
    "/// Execute RS256 with mandatory entropy-backed blinding.",
    "pub fn sign(&self) -> Result<CryptoRsaPkcs1v15Sha256SignResult, CryptoError> {",
    "Ok(CryptoRsaPkcs1v15Sha256SignResult { " + signature.name + ": self.key.sign_rs256(&self.message)?.into() }) } }"];
  return [["signing_binding.rs", format(publicKey)], ["signing_inputs.rs", format(signing)]];
}

// Bind each selector to a single reviewed parameter family. Derive widths
// from those same bytes, so a change cannot update metadata independently.
function groupDomains(document, variants) {
  const read = contract(document);
  read("PrimeGroupDomainRequest", "group:PrimeGroupIdentifier");
  read("PrimeGroupCurveCoefficients", "a b");
  read("PrimeGroupDomainResult", "group:PrimeGroupIdentifier field_length:TYPE_UINT32 " +
    "scalar_length:TYPE_UINT32 element_length:TYPE_UINT32 modulus subgroup_order " +
    "standard_generator curve_coefficients:PrimeGroupCurveCoefficients");
  const legacy = new Map([["NIST_P192", "nistp192"], ["BRAINPOOL_P192R1", "bp192"], ["BRAINPOOL_P224R1", "bp224"]]);
  const lines = ["", "impl PrimeGroup {", "pub(super) const fn domain(self) -> Domain {", "match self {"];
  for (const {suffix, variant} of variants) {
    const dh = /^RFC5114_DH[0-9]+_[0-9]+$/u.test(suffix);
    if (!dh && !/^(?:NIST_P[0-9]+|BRAINPOOL_P[0-9]+R1)$/u.test(suffix)) {
      throw new TypeError("unreviewed prime group family");
    }
    if (legacy.has(suffix)) {
      lines.push("Self::" + variant + " => super::legacy_curves::" + legacy.get(suffix) + "::DOMAIN,");
      continue;
    }
    const parameter = "parameters::" + variant.toUpperCase() + "_";
    lines.push("Self::" + variant + " => Domain {",
      "p: " + parameter + "P,", "q: " + parameter + "Q,", "generator: " + parameter + "G,",
      dh ? "coefficients: None," : "coefficients: Some((" + parameter + "A, " + parameter + "B)),", "},");
  }
  lines.push("}", "}");
  for (const [method, field, description] of [
    ["field_len", "p", "Canonical field width including leading padding bits."],
    ["scalar_len", "q", "Canonical scalar width."],
    ["element_len", "generator", "Fixed-width DH value or uncompressed SEC1 point width."],
    ["modulus", "p", "Public prime modulus as an unsigned big-endian integer."],
    ["order", "q", "Public prime subgroup order as an unsigned big-endian integer."],
    ["standard_generator_encoding", "generator", "Public standard generator encoding."],
  ]) {
    const width = method.endsWith("_len");
    lines.push("", "/// " + description, "#[must_use]",
      "pub const fn " + method + "(self) -> " + (width ? "usize" : "&'static [u8]") + " {",
      "self.domain()." + field + (width ? ".len()" : ""), "}");
  }
  lines.push("", "/// Public coefficients (a, b) when the group is an elliptic curve.", "#[must_use]",
    "pub const fn curve_coefficients(self) -> Option<(&'static [u8], &'static [u8])> {",
    "self.domain().coefficients", "}",
    "", "/// Whether elements use uncompressed SEC1 encoding.", "#[must_use]",
    "pub const fn is_elliptic_curve(self) -> bool { self.curve_coefficients().is_some() }", "}");
  return lines;
}
