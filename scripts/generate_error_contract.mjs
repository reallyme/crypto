#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readDescriptor } from "./generate_descriptor_reader.mjs";
import { spawnSync } from "node:child_process";
import { constants, closeSync, fstatSync, openSync, readSync, realpathSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ContractConstantsGenerationError, parseContractConstantsDescriptor,
  renderContractConstants, validateErrorReasonRanges } from "./generate_contract_constants.mjs";
import { parseHpkeConstantsDescriptor, renderHpkeConstants,
  validateHpkeNativeSources, validateHpkeBackendSources } from "./generate_hpke_constants.mjs";

const PACKAGE = "reallyme.crypto.v1";
const SCHEMA = "reallyme/crypto/v1/crypto.proto";
const PREFIX = "CRYPTO_ERROR_REASON_";
const REASON_TYPE = `.${PACKAGE}.CryptoErrorReason`;
const MAX_DESCRIPTOR_BYTES = 4_194_304;
const MAX_GENERATED_BYTES = 4_194_304;
const MAX_DESCRIPTORS = 128;
const MAX_DECLARATIONS = 4_096;
const MAX_REASONS = 1_024;
const MAX_IDENTIFIER_LENGTH = 160;
const COMMAND_TIMEOUT_MS = 30_000;
const OUTPUT = "crates/proto/src/generated/error_contract.rs";
const WIRE_OUTPUT = "crates/proto/src/generated/wire_error.rs";
const CONSTANTS_OUTPUT = "crates/proto/src/generated/contract_constants.rs";
const HPKE_OUTPUT = "crates/hpke/src/generated/hpke_contract_constants.rs";

/** Fixed diagnostics never contain descriptor values or subprocess output. */
export class ErrorContractGenerationError extends Error {
  constructor(code) {
    super("error contract generation failed");
    this.name = "ErrorContractGenerationError";
    this.code = code;
  }
}
const fail = (code) => { throw new ErrorContractGenerationError(code); };
const record = (value) => {
  if (value === null || typeof value !== "object" || Array.isArray(value)) fail("descriptor-shape");
  return value;
};
const list = (value, maximum, allowEmpty = false) => {
  if (!Array.isArray(value) || (!allowEmpty && value.length === 0) || value.length > maximum) fail("descriptor-shape");
  return value;
};
const identifier = (value, pattern) => {
  if (typeof value !== "string" || value.length > MAX_IDENTIFIER_LENGTH || !pattern.test(value)) {
    fail("descriptor-identifier");
  }
  return value;
};
const integer = (value, minimum, maximum) => {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) fail("descriptor-number");
  return value;
};
const named = (values, name) => {
  const found = list(values, MAX_DECLARATIONS).map(record).filter((value) => value.name === name);
  if (found.length !== 1) fail("descriptor-declaration");
  return found[0];
};
const pascal = (value) => value.toLowerCase().split("_").map((word) =>
  word.charAt(0).toUpperCase() + word.slice(1)).join("");

/** Decode the bounded descriptor once for all maintenance outputs. */
export function parseContractDescriptor(input) {
  if (typeof input !== "string" || Buffer.byteLength(input, "utf8") > MAX_DESCRIPTOR_BYTES) {
    fail("descriptor-size");
  }
  let document;
  try { document = readDescriptor(input); } catch { fail("descriptor-json"); }
  return record(document);
}

/** Read only the descriptor schema needed by the error contract. */
export function parseErrorDescriptor(input) {
  return parseErrorDescriptorDocument(parseContractDescriptor(input));
}

export function parseErrorDescriptorDocument(document) {
  const files = list(record(document).file, MAX_DESCRIPTORS).map(record);
  const matches = files.filter((file) => file.name === SCHEMA);
  if (matches.length !== 1) fail("descriptor-file");
  const file = matches[0];
  if (file.package !== PACKAGE || file.syntax !== "proto3") fail("descriptor-file");
  const enumeration = named(file.enumType, "CryptoErrorReason");
  if (record(enumeration.options ?? {}).allowAlias === true) fail("descriptor-alias");
  const reservedNames = new Set(list(enumeration.reservedName ?? [], MAX_DECLARATIONS, true).map((name) =>
    identifier(name, /^[A-Za-z_][A-Za-z0-9_]*$/u)));
  const reservedRanges = list(enumeration.reservedRange ?? [], MAX_DECLARATIONS, true).map((raw) => {
    const range = record(raw);
    const start = integer(range.start, -2_147_483_648, 2_147_483_647);
    const end = integer(range.end, -2_147_483_648, 2_147_483_647);
    if (start > end) fail("descriptor-reserved");
    return { start, end };
  });
  const envelope = named(file.messageType, "CryptoError");
  const oneofs = list(envelope.oneofDecl, MAX_DECLARATIONS).map(record);
  if (oneofs.length !== 1 || oneofs[0].name !== "error") fail("descriptor-branch");
  const branchNames = new Set();
  const branchNumbers = new Set();
  const branches = list(envelope.field, MAX_DECLARATIONS).map((raw) => {
    const field = record(raw);
    const name = identifier(field.name, /^[a-z]+(?:_[a-z]+)*$/u);
    const number = integer(field.number, 1, 536_870_911);
    if (branchNames.has(name) || branchNumbers.has(number) || (number >= 19_000 && number <= 19_999)) {
      fail("descriptor-branch");
    }
    branchNames.add(name);
    branchNumbers.add(number);
    const rust = pascal(name);
    if (rust === "Self") fail("descriptor-identifier");
    if (field.oneofIndex !== 0 || field.label !== "LABEL_OPTIONAL" ||
        field.type !== "TYPE_MESSAGE" || field.proto3Optional === true ||
        field.typeName !== `.${PACKAGE}.Crypto${rust}Error`) fail("descriptor-branch");
    const message = named(file.messageType, `Crypto${rust}Error`);
    const fields = list(message.field, MAX_DECLARATIONS).map(record);
    const reason = fields[0];
    if (fields.length !== 1 || reason.name !== "reason" || reason.number !== 1 ||
        reason.type !== "TYPE_ENUM" || reason.typeName !== REASON_TYPE ||
        reason.label !== "LABEL_OPTIONAL" || Object.hasOwn(reason, "oneofIndex") ||
        reason.proto3Optional === true || Object.hasOwn(message, "oneofDecl")) fail("descriptor-branch");
    return { name, rust, number, prefix: `${name.toUpperCase()}_` };
  }).sort((left, right) => left.number - right.number);
  const names = new Set();
  const numbers = new Set();
  const aliases = new Set();
  const reasons = list(enumeration.value, MAX_REASONS).map((raw) => {
    const value = record(raw);
    const name = identifier(value.name, /^CRYPTO_ERROR_REASON_[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/u);
    const number = integer(value.number, 0, 2_147_483_647);
    const suffix = name.slice(PREFIX.length);
    const alias = pascal(suffix);
    if (reservedNames.has(name) || reservedRanges.some((range) => number >= range.start && number <= range.end)) {
      fail("descriptor-reserved");
    }
    if (names.has(name) || numbers.has(number) || aliases.has(alias)) fail("descriptor-alias");
    names.add(name); numbers.add(number); aliases.add(alias);
    if (number === 0) {
      if (suffix !== "UNSPECIFIED") fail("descriptor-zero");
      return { name, number, suffix, alias, branch: undefined };
    }
    const owners = branches.filter((branch) => suffix.startsWith(branch.prefix) &&
      suffix.length > branch.prefix.length);
    if (suffix === "UNSPECIFIED" || owners.length !== 1) fail("descriptor-owner");
    return { name, number, suffix, alias, branch: owners[0] };
  }).sort((left, right) => left.number - right.number);
  if (reasons[0].number !== 0) fail("descriptor-zero");
  if (!reasons.some((reason) => reason.suffix === "PRIMITIVE_INVALID_PARAMETER" &&
      reason.branch?.name === "primitive")) fail("descriptor-constructor-reason");
  if (branches.some((branch) => !reasons.some((reason) => reason.branch === branch))) fail("descriptor-owner");
  return { reasons, branches };
}

// The schema enum is the only classification vocabulary. A second native
// thiserror enum would restate every reason; the validated struct instead owns
// exactly one canonical nonzero reason and has no additional variants to map.
/** Generate one shared closed enum and a checked native error owner. */
export function renderErrorContract(contract) {
  const { reasons, branches } = contract;
  const lines = [
    "// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited", "//",
    "// SPDX-License-Identifier: MIT OR Apache-2.0", "",
    "// Generated by protoc-gen-crypto-views. Do not edit.", "// source: reallyme/crypto/v1/crypto.proto", "",
    "/// Error-envelope branch derived from the schema oneof.",
    "#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]", "#[repr(u32)]", "pub enum CryptoErrorBranch {",
    ...branches.flatMap((branch) => [`    /// The ${branch.name} error-envelope field.`,
      `    ${branch.rust} = ${branch.number},`]), "}", "",
    "// Full builds share Buffa's enum and strict ProtoJSON implementation.",
    '#[cfg(feature = "generated")]',
    "pub use crate::generated::raw::reallyme::crypto::v1::CryptoErrorReason;", "",
    "/// Canonical schema reason for standalone consumers without the Buffa runtime.",
    '#[cfg(not(feature = "generated"))]',
    "#[allow(non_camel_case_types)]", "#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]",
    "#[repr(i32)]", "pub enum CryptoErrorReason {",
    ...reasons.flatMap((reason) => [`    /// \`${reason.name}\`.`,
      ...(reason.number === 0 ? ["    #[default]"] : []), `    ${reason.name} = ${reason.number},`]),
    "}", "", "impl CryptoErrorReason {", "    /// All schema values in numeric order.",
    "    pub const VALUES: &[Self] = &[", ...reasons.map((reason) => `        Self::${reason.name},`),
    "    ];", "", "    /// Stable protobuf numeric identity.", "    #[must_use]",
    "    pub const fn code(self) -> i32 { self as i32 }", "",
    "    /// Stable schema name, independent of backend diagnostic text.", "    #[must_use]",
    "    pub const fn name(self) -> &'static str {", "        match self {",
    ...reasons.map((reason) => `            Self::${reason.name} => "${reason.name}",`),
    "        }", "    }", "", "    /// Recognize a schema number, including the protobuf zero sentinel.",
    "    #[must_use]", "    pub const fn from_code(code: i32) -> Option<Self> {", "        match code {",
    ...reasons.map((reason) => `            ${reason.number} => Some(Self::${reason.name}),`),
    "            _ => None,", "        }", "    }", "",
    "    /// The owning wire branch; an unspecified reason has no owner.", "    #[must_use]",
    "    pub const fn branch(self) -> Option<CryptoErrorBranch> {", "        match self {",
    ...reasons.map((reason) => `            Self::${reason.name} => ${reason.branch === undefined ? "None" :
      `Some(CryptoErrorBranch::${reason.branch.rust})`},`), "        }", "    }", "",
    "}", "", '#[cfg(not(feature = "generated"))]', "impl CryptoErrorReason {",
    ...reasons.flatMap((reason) => [`    /// Idiomatic alias for [\`Self::${reason.name}\`].`,
      "    #[allow(non_upper_case_globals)]", `    pub const ${reason.alias}: Self = Self::${reason.name};`]),
    "}", "",
    "impl core::fmt::Display for CryptoErrorReason {",
    "    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {",
    "        formatter.write_str(self.name())", "    }", "}", "",
    "/// Nonzero known reason with fixed diagnostics and no input-bearing fields.",
    "///", "/// ```compile_fail", "/// use reallyme_crypto_proto::error_types::CryptoError;",
    "/// let _: CryptoError = Default::default();", "/// ```", "///", "/// ```compile_fail",
    "/// use reallyme_crypto_proto::error_types::{CryptoError, CryptoErrorReason};",
    "/// let _ = CryptoError { reason: CryptoErrorReason::Unspecified };", "/// ```",
    "#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error)]", "#[error(\"{reason}\")]",
    "pub struct CryptoError {", "    reason: CryptoErrorReason,", "}", "", "impl CryptoError {",
    ...reasons.filter((reason) => reason.number !== 0).flatMap((reason) => [
      `    /// The schema failure \`${reason.name}\`.`, `    pub const ${reason.suffix}: Self = Self {`,
      `        reason: CryptoErrorReason::${reason.name},`, "    };", "",
    ]), "    /// All native failure constants in schema numeric order.",
    "    pub const VALUES: &[Self] = &[",
    ...reasons.filter((reason) => reason.number !== 0).map((reason) => `        Self::${reason.suffix},`),
    "    ];", "", "    /// Validate a reason before constructing a native failure.",
    "    pub const fn try_new(reason: CryptoErrorReason) -> Result<Self, Self> {",
    "        match reason {", "            CryptoErrorReason::CRYPTO_ERROR_REASON_UNSPECIFIED =>",
    "                Err(Self::PRIMITIVE_INVALID_PARAMETER),", "            _ => Ok(Self { reason }),",
    "        }", "    }", "", "    /// The known, nonzero schema reason.", "    #[must_use]",
    "    pub const fn reason(self) -> CryptoErrorReason { self.reason }", "",
    "    /// Stable protobuf numeric identity.", "    #[must_use]",
    "    pub const fn code(self) -> i32 { self.reason.code() }", "}", "",
    "impl TryFrom<CryptoErrorReason> for CryptoError {", "    type Error = Self;",
    "    fn try_from(reason: CryptoErrorReason) -> Result<Self, Self::Error> { Self::try_new(reason) }", "}", "",
    "impl TryFrom<i32> for CryptoError {", "    type Error = Self;",
    "    fn try_from(code: i32) -> Result<Self, Self::Error> {", "        match CryptoErrorReason::from_code(code) {",
    "            Some(reason) => Self::try_new(reason),", "            None => Err(Self::PRIMITIVE_INVALID_PARAMETER),",
    "        }", "    }", "}", "",
  ];
  return lines.join("\n");
}

// Derive the oneof arms and their numeric ownership checks together. A
// newer peer can send an unknown number inside its branch's allocated band.
export function renderWireError({branches, reasons}) {
  const malformed = reasons.find(reason => reason.suffix === "PRIMITIVE_MALFORMED_PROTOBUF");
  if (malformed?.branch?.name !== "primitive") fail("descriptor-malformed-reason");
  const ranges = [], encode = [], decode = [];
  for (const {rust, prefix} of branches) {
    const arm = "CryptoErrorBranch::" + rust;
    const owner = "CryptoWireErrorBranch::" + rust;
    const bound = "limits::" + prefix + "REASON_CODE_";
    ranges.push(owner + " => (" + bound + "MIN..=" + bound + "MAX).contains(&code),");
    encode.push(owner + " => " + arm + "(Box::new(v1::Crypto" + rust + "Error { reason })),");
    decode.push("Some(" + arm + "(error)) => (" + owner + ", error.reason),");
  }
  return `// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated by protoc-gen-crypto-views. Do not edit.
// source: reallyme/crypto/v1/crypto.proto

use crate::contract_constants::proto_wire as limits;
use crate::generated::proto::reallyme::crypto::v1::{
    self, __buffa::oneof::crypto_error::Error as CryptoErrorBranch,
    CryptoError as ProtoCryptoError, CryptoErrorReason,
};

impl CryptoWireErrorBranch {
    fn accepts_code(self, code: i32) -> bool {
        match self {
            ${ranges.join("\n")}
        }
    }
}

/// Schema-defined owning branch of a protobuf crypto failure.
pub use crate::error_types::CryptoErrorBranch as CryptoWireErrorBranch;

/// Lossless, non-secret representation of a protobuf crypto failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoWireError {
    /// Owning branch of the protobuf error.
    branch: CryptoWireErrorBranch,
    /// Exact numeric protobuf reason code received or emitted on the wire.
    reason_code: i32,
}

/// Schema-defined failure returned for an invalid error envelope.
pub use crate::error_types::CryptoError as CryptoWireErrorValidationError;

impl CryptoWireError {
    /// Canonical failure for rejected protobuf envelopes, including oversized inputs.
    pub const fn malformed_protobuf() -> Self {
        Self {
            branch: CryptoWireErrorBranch::${malformed.branch.rust},
            reason_code: CryptoError::${malformed.suffix}.code(),
        }
    }

    /// Decode using the error envelope budget before checking branch ownership.
    pub fn decode(bytes: &[u8]) -> Result<Self, Self> {
        let error = super::codec::decode_protobuf_with_limit::<ProtoCryptoError>(
            bytes,
            limits::CRYPTO_ERROR_ENVELOPE_PROTOBUF_DECODE_LIMIT,
        )
        .map_err(|_| Self::malformed_protobuf())?;
        Self::try_from(&error)
    }

    /// Constructs a public wire error after validating branch/reason pairing.
    pub fn try_new(
        branch: CryptoWireErrorBranch,
        reason: CryptoErrorReason,
    ) -> Result<Self, CryptoWireErrorValidationError> {
        Self::try_from_reason_code(branch, reason.code())
    }

    /// Constructs a wire error from its exact protobuf numeric reason code.
    ///
    /// Unknown values are retained when they are inside the numeric range
    /// reserved for the selected branch. This is the protobuf-compatible path
    /// for forwarding a newer peer's error without weakening branch ownership.
    pub fn try_from_reason_code(
        branch: CryptoWireErrorBranch,
        reason_code: i32,
    ) -> Result<Self, CryptoWireErrorValidationError> {
        if !branch.accepts_code(reason_code)
            || CryptoErrorReason::from_code(reason_code)
                .is_some_and(|reason| reason.branch() != Some(branch))
        {
            return Err(CryptoWireErrorValidationError::PRIMITIVE_MALFORMED_PROTOBUF);
        }
        Ok(Self {
            branch,
            reason_code,
        })
    }

    /// Owning branch of the protobuf error.
    pub const fn branch(self) -> CryptoWireErrorBranch {
        self.branch
    }

    /// Known public protobuf reason code.
    pub fn reason(self) -> CryptoErrorReason {
        match self.known_reason() {
            Some(reason) => reason,
            None => CryptoErrorReason::CRYPTO_ERROR_REASON_UNSPECIFIED,
        }
    }

    /// Returns the known reason, or \`None\` for a forward-compatible code.
    pub const fn known_reason(self) -> Option<CryptoErrorReason> {
        CryptoErrorReason::from_code(self.reason_code)
    }

    /// Exact numeric protobuf reason code carried on the wire.
    pub const fn reason_code(self) -> i32 {
        self.reason_code
    }

    /// Converts this lossless wrapper into the generated protobuf message.
    pub fn to_proto(self) -> ProtoCryptoError {
        let reason = buffa::EnumValue::from(self.reason_code);
        let branch = match self.branch {
            ${encode.join("\n")}
        };
        ProtoCryptoError { error: Some(branch) }
    }
}

impl TryFrom<&ProtoCryptoError> for CryptoWireError {
    type Error = Self;

    fn try_from(value: &ProtoCryptoError) -> Result<Self, Self::Error> {
        let (branch, reason) = match &value.error {
            ${decode.join("\n")}
            None => return Err(Self::malformed_protobuf()),
        };
        Self::try_from_reason_code(branch, reason.to_i32()).map_err(|_| Self::malformed_protobuf())
    }
}
`;
}

function readBounded(path, maximum, allowMissing = false) {
  let descriptor;
  try {
    if (!Number.isInteger(constants.O_NOFOLLOW)) fail("input-file");
    descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const status = fstatSync(descriptor);
    if (!status.isFile() || status.size === 0 || status.size > maximum) fail("input-file");
    const bytes = Buffer.alloc(status.size + 1);
    let length = 0;
    while (length < bytes.length) {
      const count = readSync(descriptor, bytes, length, bytes.length - length, null);
      if (count === 0) break;
      length += count;
      if (length > status.size || length > maximum) fail("input-file");
    }
    if (length !== status.size) fail("input-file");
    return bytes.subarray(0, length).toString("utf8");
  } catch (error) {
    if (error instanceof ErrorContractGenerationError) throw error;
    if (allowMissing && error !== null && typeof error === "object" && error.code === "ENOENT") return undefined;
    fail("input-file");
  } finally { if (descriptor !== undefined) closeSync(descriptor); }
}

/** Preserve incremental-build timestamps when maintenance output is unchanged. */
export function writeErrorContractOutput(path, source) {
  if (typeof source !== "string" || source.length === 0 || Buffer.byteLength(source) > MAX_GENERATED_BYTES) {
    fail("binding-size");
  }
  if (readBounded(path, MAX_GENERATED_BYTES, true) === source) return;
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | constants.O_NOFOLLOW;
  try { writeFileSync(path, source, { flag: flags }); } catch { fail("output-file"); }
}

function command(commandName, args, options = {}) {
  const result = spawnSync(commandName, args, { ...options, encoding: "utf8",
    maxBuffer: MAX_DESCRIPTOR_BYTES, timeout: COMMAND_TIMEOUT_MS });
  if (result.error !== undefined || result.status !== 0 || result.signal !== null ||
      typeof result.stdout !== "string") fail("generation-command");
  return result.stdout;
}

// Runtime requests exclude custom maintenance options. Read the complete
// Buf descriptor so all generated lanes validate the same constant registry.
export function contractOutputs() {
  const root = fileURLToPath(new URL("../", import.meta.url));
  const descriptor = command("buf", ["build", "--exclude-source-info", "--as-file-descriptor-set", "-o", "-#format=json"], { cwd: root });
  const document = parseContractDescriptor(descriptor);
  const contract = parseErrorDescriptorDocument(document);
  const constantsContract = parseContractConstantsDescriptor(document);
  validateErrorReasonRanges(contract, constantsContract);
  const hpkeContract = parseHpkeConstantsDescriptor(document, constantsContract);
  const hpkeRust = command("rustfmt", ["--edition", "2021", "--emit", "stdout"],
    { cwd: root, input: renderHpkeConstants(hpkeContract) });
  const hpkeSources = {
    generated: hpkeRust,
    identifiers: readBounded(resolve(root, "crates/hpke/src/identifiers.rs"), MAX_GENERATED_BYTES),
    constants: readBounded(resolve(root, "crates/hpke/src/constants.rs"), MAX_GENERATED_BYTES),
    baseP256: readBounded(resolve(root, "crates/hpke/src/base_p256.rs"), MAX_GENERATED_BYTES),
  };
  validateHpkeNativeSources(hpkeContract, hpkeSources);
  validateHpkeBackendSources(hpkeSources.constants, {
    mlkem512: readBounded(resolve(root, "crates/hpke/src/mlkem512.rs"), MAX_GENERATED_BYTES),
    mlkem1024p384: readBounded(resolve(root, "crates/hpke/src/mlkem1024p384.rs"), MAX_GENERATED_BYTES),
    secp256k1: readBounded(resolve(root, "crates/hpke/src/secp256k1.rs"), MAX_GENERATED_BYTES),
    x448: readBounded(resolve(root, "crates/hpke/src/x448.rs"), MAX_GENERATED_BYTES),
  });
  const rust = command("rustfmt", ["--edition", "2021", "--emit", "stdout"], { cwd: root, input: renderErrorContract(contract) });
  const wireRust = command("rustfmt", ["--edition", "2021", "--emit", "stdout"],
    { cwd: root, input: renderWireError(contract) });
  const constantsRust = command("rustfmt", ["--edition", "2021", "--emit", "stdout"],
    { cwd: root, input: renderContractConstants(constantsContract) });
  return { rust, wireRust, constantsRust, hpkeRust, constantsContract };
}

function main() {
  const args = process.argv.slice(2);
  if (args.length > 1 || (args.length === 1 && args[0] !== "--check")) fail("arguments");
  const root = fileURLToPath(new URL("../", import.meta.url));
  const { rust, wireRust, constantsRust, hpkeRust } = contractOutputs();
  if (args[0] === "--check") {
    if (readBounded(resolve(root, OUTPUT), MAX_GENERATED_BYTES) !== rust ||
        readBounded(resolve(root, WIRE_OUTPUT), MAX_GENERATED_BYTES) !== wireRust ||
        readBounded(resolve(root, CONSTANTS_OUTPUT), MAX_GENERATED_BYTES) !== constantsRust ||
        readBounded(resolve(root, HPKE_OUTPUT), MAX_GENERATED_BYTES) !== hpkeRust) fail("stale-output");
    return;
  }
  // Validate every output before making any maintenance edit.
  writeErrorContractOutput(resolve(root, OUTPUT), rust);
  writeErrorContractOutput(resolve(root, WIRE_OUTPUT), wireRust);
  writeErrorContractOutput(resolve(root, CONSTANTS_OUTPUT), constantsRust);
  writeErrorContractOutput(resolve(root, HPKE_OUTPUT), hpkeRust);
}

const sourcePath = fileURLToPath(import.meta.url);
const entryPath = process.argv[1] === undefined ? undefined : resolve(process.argv[1]);
let isEntry = entryPath === sourcePath;
if (!isEntry && entryPath !== undefined) {
  // A symlink invocation still selects the real repository root. Imports from
  // another entry point must remain free of generation or process-exit effects.
  try { isEntry = realpathSync(entryPath) === sourcePath; } catch { isEntry = false; }
}
if (isEntry) {
  try { main(); } catch (error) {
    process.stderr.write(error instanceof ErrorContractGenerationError || error instanceof ContractConstantsGenerationError ?
      `error contract generation failed: ${error.code}\n` : "error contract generation failed: internal\n");
    process.exitCode = 1;
  }
}
