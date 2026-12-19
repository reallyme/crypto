// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { format, header } from "./generate_rust_views.mjs";

// A missing budget is a policy error, while zero is a real, restrictive limit.
// Validate presence as well as shape before emitting the native projections.
export function message(files, name, shape) {
  const record = files.flatMap(file => file.messageType ?? []).find(item => item.name === name);
  if (!record) throw new TypeError("missing native message " + name);
  const fields = record.field ?? [];
  const signature = fields.map((field, i) => {
    if (field.number !== i + 1 || field.label !== "LABEL_OPTIONAL" ||
        (field.oneofIndex !== undefined) !== Boolean(field.proto3Optional)) {
      throw new TypeError("incompatible native message field");
    }
    const kind = field.typeName?.replace(/^\.reallyme\.crypto\.v1\./u, "") ?? field.type.slice(5);
    return field.name + ":" + (field.proto3Optional ? "?" : "") + kind;
  });
  if (shape !== signature.join(" ")) throw new TypeError("incompatible native message " + name);
  return fields;
}

function variants(files, name, prefix) {
  const values = files.flatMap(file => file.enumType ?? []).find(type => type.name === name)?.value;
  if (values?.[0]?.name !== prefix + "UNSPECIFIED" || values[0].number !== 0) {
    throw new TypeError("invalid Argon2 enum default");
  }
  return values.slice(1).map(entry => {
    if (!entry.name.startsWith(prefix) || entry.number <= 0) throw new TypeError("invalid Argon2 enum member");
    const variant = entry.name.slice(prefix.length).split("_").map(word => word[0] + word.slice(1).toLowerCase()).join("");
    return { variant, number: entry.number };
  });
}

export function profileVersions(files) {
  const versions = variants(files, "Argon2idKdfVersion", "ARGON2ID_KDF_VERSION_");
  if (versions.map(v => v.variant + "=" + v.number).join() !== "V1=1,V2=2") {
    throw new TypeError("review Argon2 profile versions");
  }
  return versions;
}

function profileTypes(files) {
  const versions = profileVersions(files);
  const platforms = variants(files, "Argon2PlatformClass", "ARGON2_PLATFORM_CLASS_");
  if (platforms.map(v => v.variant).join() !== "MobileModern,DesktopModern") {
    throw new TypeError("review Argon2 fixed profile selection");
  }
  const lines = [...header];
  const derive = "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]";
  for (const [name, values] of [["Argon2Profile", versions], ["Argon2KdfVersion", versions], ["Argon2PlatformClass", platforms]]) {
    lines.push("/// Validated " + name + " without the unspecified sentinel.", derive, "pub enum " + name + " {");
    for (const {variant, number} of values) {
      lines.push("/// " + variant + " selection.", variant + (name === "Argon2KdfVersion" ? " = " + number : "") + ",");
    }
    lines.push("}");
  }
  lines.push("impl TryFrom<u32> for Argon2KdfVersion { type Error = CryptoError;",
    "fn try_from(value: u32) -> Result<Self, Self::Error> { match value {",
    ...versions.map(v => v.number + " => Ok(Self::" + v.variant + "),"),
    "_ => Err(CryptoError::PRIMITIVE_INVALID_PARAMETER), } } }");
  for (const [name, shape] of [
    ["Argon2Caps", "mem_cap_kib:UINT32 time_cost_cap:UINT32 lanes_cap:UINT32"],
    ["Argon2ParamsProfile", "mem_kib:UINT32 time_cost:UINT32 lanes:UINT32"],
  ]) {
    lines.push("/// Resource " + (name === "Argon2Caps" ? "limits." : "costs of a fixed profile."), derive, "pub struct " + name + " {");
    for (const field of message(files, name, shape)) {
      const detail = field.name.startsWith("mem") ? "Memory in KiB." : field.name.startsWith("time") ? "Pass count." : "Parallel lanes.";
      lines.push("/// " + detail, "pub " + field.name + ": u32,");
    }
    lines.push("}");
  }
  lines.push("impl Argon2Caps { /// Platform-specific resource limits.",
    "pub const fn for_platform(platform: Argon2PlatformClass) -> Self { Self::limits(platform) } }");
  return lines;
}

function owners(fields) {
  const material = [...header];
  const inputs = [...header, "/// Protected inputs backing a borrowed fixed-profile request.",
    "pub struct Argon2DeriveInputs {"];
  const borrowed = [];
  for (const field of fields) {
    const name = field.name;
    const type = "Argon2" + name[0].toUpperCase() + name.slice(1);
    inputs.push(name + ": " + type + ",");
    borrowed.push(name + ": " + (field.type === "TYPE_BYTES" ? "&" : "") + "self." + name + ",");
    if (field.type !== "TYPE_BYTES") continue;
    material.push("/// Validated Argon2 " + name + " cleared on drop.",
      "#[derive(Zeroize, ZeroizeOnDrop)]", "pub struct " + type + " { bytes: Vec<u8> }",
      "impl " + type + " {", "/// Check the input against the profile bounds before copying.",
      "pub fn from_slice(input: &[u8], profile: Argon2Profile) -> Result<Self, CryptoError> { Self::checked(input, profile) }",
      "/// Borrow the protected bytes.", "pub fn as_bytes(&self) -> &[u8] { &self.bytes } }");
  }
  inputs.push("}", "impl Argon2DeriveInputs {", "/// Borrow the request without copying the secret or salt.",
    "pub fn as_request(&self) -> DeriveKeyRequest<'_> { DeriveKeyRequest {", ...borrowed, "} } }");
  material.push("/// Fixed-width derived key cleared on drop.", "#[derive(Zeroize, ZeroizeOnDrop)]",
    "pub struct Argon2idDerivedKey { bytes: [u8; ARGON2ID_DERIVED_KEY_LENGTH] }",
    "impl Argon2idDerivedKey {", "/// Borrow the key in its final clearing owner.",
    "pub fn as_bytes(&self) -> &[u8; ARGON2ID_DERIVED_KEY_LENGTH] { &self.bytes } }");
  return { inputs, material };
}

function operation(lines, name, args, output) {
  const result = output === "Argon2idDerivedKey" ? "DerivationResult" : "Result<" + output + ", CryptoError>";
  lines.push("const _: fn(" + args.join(", ") + ") -> " + result + " = self::" + name + ";");
}

export function argonViews(document) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const profile = profileTypes(files);
  message(files, "CryptoArgon2idProfileIdentifier", "kdf_version:Argon2idKdfVersion");
  const fields = message(files, "CryptoArgon2FixedDeriveRequest", "profile:CryptoArgon2idProfileIdentifier secret:BYTES salt:BYTES");
  const { inputs, material } = owners(fields);
  const raw = message(files, "CryptoArgon2idDeriveRequest", "algorithm:CryptoAlgorithmIdentifier kdf_version:Argon2idKdfVersion secret:BYTES salt:BYTES");
  message(files, "CryptoKdfDeriveKeyResult", "algorithm:CryptoAlgorithmIdentifier derived_key:BYTES");
  const derive = [...header, "type DerivationResult = Result<Argon2idDerivedKey, CryptoError>;"];
  operation(derive, "derive_key", ["&DeriveKeyRequest<'_>"], "Argon2idDerivedKey");
  operation(derive, "derive_key_for_version", raw.slice(1).map(field => field.type === "TYPE_BYTES" ? "&[u8]" : "u32"),
    "Argon2idDerivedKey");
  const queries = [...header];
  for (const [contract, shape, query, native, extra] of [
    ["PlatformResolve", "profile:CryptoArgon2idProfileIdentifier platform:Argon2PlatformClass", "resolve_platform", "resolve_profile_params_for_platform", "Argon2PlatformClass"],
    ["BudgetFit", "profile:CryptoArgon2idProfileIdentifier memory_limit_kib:?UINT32 time_cost_limit:?UINT32 lanes_limit:?UINT32", "resolve_budget", "resolve_profile_params_with_caps", "Argon2Caps"],
    ["MobileUnlock", "", "select_mobile_unlock", "resolve_mobile_profile_for_unlock", null],
  ]) {
    const request = "CryptoArgon2" + contract + "Request";
    message(files, request, shape);
    operation(queries, query, ["&" + request], extra ? "ProtoParams" : "CryptoArgon2idProfileIdentifier");
    operation(profile, native, extra ? ["u32", extra] : [], extra ? "Argon2ParamsProfile" : "Argon2KdfVersion");
  }
  return new Map(Object.entries({profile, derive, inputs, material, queries}).map(([name, lines]) => [name + ".rs", format(lines)]));
}

// The generic facade and direct methods have the same version admission,
// byte bounds and output ownership, including when a provider is injected.
export function typescriptArgon(document) {
  const files = document.file.filter(file => file.package === "reallyme.crypto.v1");
  const versions = profileVersions(files).map(({variant}) => "Argon2idKdfVersion." + variant);
  const fields = message(files, "CryptoArgon2idDeriveRequest",
    "algorithm:CryptoAlgorithmIdentifier kdf_version:Argon2idKdfVersion secret:BYTES salt:BYTES");
  message(files, "CryptoKdfDeriveKeyResult", "algorithm:CryptoAlgorithmIdentifier derived_key:BYTES");
  const inputs = fields.slice(2).map(field => field.name);
  const limits = inputs.flatMap(name => ["MIN", "MAX"].map(bound => "ARGON2ID_" + name.toUpperCase() + "_" + bound + "_LENGTH"));
  const args = ["kdfVersion", ...inputs].join(", ");
  const checks = inputs.map(name => {
    const prefix = "ARGON2ID_" + name.toUpperCase();
    return "    ensureByteArrayInRange(" + name + ", " + prefix + "_MIN_LENGTH, " + prefix + "_MAX_LENGTH);";
  });
  return [...header, "",
    'import { Argon2idKdfVersion } from "../proto/generated/reallyme/crypto/v1/crypto_pb.js";',
    'import { ReallyMeCryptoError } from "../errors.js";',
    'import { ensureByteArrayInRange, readIndependentProviderBytes } from "../validateBytes.js";',
    'import { requireReallyMeWasmProvider, requireTrustedReallyMeWasmProvider, type ReallyMeWasmProvider } from "../wasmProvider.js";',
    'import type { SymmetricOperations } from "./operations.js";',
    'import { ARGON2ID_DERIVED_KEY_LENGTH, ' + limits.join(", ") + ' } from "./primitiveWidths.js";', "",
    'type Derive = SymmetricOperations["deriveArgon2id"];', "",
    "export function bindArgon2id(resolve: () => ReallyMeWasmProvider): Derive {",
    "  return (" + args + ") => {",
    "    if (" + versions.map(value => "kdfVersion !== " + value).join(" && ") + ") {",
    '      throw new ReallyMeCryptoError("invalid-input");', "    }", ...checks,
    "    const provider = resolve();", "    requireTrustedReallyMeWasmProvider(provider);",
    "    return readIndependentProviderBytes(",
    "      provider.argon2idDeriveKey(" + args + "), ARGON2ID_DERIVED_KEY_LENGTH, [" + inputs.join(", ") + "],",
    "    );", "  };", "}", "",
    "export const ReallyMeArgon2id = Object.freeze({",
    "  deriveKey: bindArgon2id(requireReallyMeWasmProvider),",
    "  deriveKeyWithProvider(provider: ReallyMeWasmProvider, ...args: Parameters<Derive>): Uint8Array {",
    "    return bindArgon2id(() => provider)(...args);", "  },", "});", ""].join("\n");
}
