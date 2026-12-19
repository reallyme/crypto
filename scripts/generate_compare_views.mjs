// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { format, header, origin } from "./generate_rust_views.mjs";

function comparison(document) {
  const schema = document.file.find(file => file.name === origin && file.package === "reallyme.crypto.v1");
  function fields(name, shape) {
    const message = schema?.messageType.find(item => item.name === "CryptoConstantTime" + name);
    const members = message?.field ?? [];
    if (!message || members.length !== shape.length || members.some((f, i) =>
      f.number !== i + 1 || f.name !== shape[i][0] || f.type !== shape[i][1] ||
      f.label !== "LABEL_OPTIONAL" || f.proto3Optional || f.oneofIndex !== undefined)) {
      throw new TypeError("changed constant-time contract");
    }
    return members.map(field => field.name);
  }
  const names = fields("CompareRequest", [["left", "TYPE_BYTES"], ["right", "TYPE_BYTES"]]);
  const [equal] = fields("CompareResult", [["equal", "TYPE_BOOL"]]);
  fields("RequireEqualResult", []);
  return {names, equal};
}

export function compareOperations(document) {
  const {names} = comparison(document);
  const bytes = names.map(() => "&[u8]").join(", ");
  const fixed = names.map(name => name + ": &[u8; N]").join(", ");
  return new Map([["compare_operations.rs", format([...header,
    "const _: fn(" + bytes + ") -> bool = self::equal;",
    "const _: fn(" + bytes + ") -> Result<(), OperationError> = self::require_equal;",
    "/// Compare fixed-size operands under the same policy as slices.",
    '#[must_use = "the comparison result must be checked"]',
    "pub fn equal_fixed<const N: usize>(" + fixed + ") -> bool { equal(" + names.join(", ") + ") }",
  ])]]);
}

export function compareAbi(document) {
  const {names, equal} = comparison(document);
  const output = equal + "_out";
  const lines = [...header,
    "/// Write 1 for equal bytes and 0 otherwise. Lengths are public.",
    "///",
    "/// # Safety",
    "/// Each nonempty input must be initialized and readable for its declared length",
    "/// throughout this call. Empty inputs may be null. The caller retains ownership",
    "/// and must provide a separate aligned, exclusively writable i32 result slot.",
    "#[no_mangle]",
    'pub unsafe extern "C" fn rm_crypto_constant_time_equal(',
    ...names.map(name => name + ": *const u8, " + name + "_len: usize,"),
    output + ": *mut i32,) -> CryptoStatus {",
    "// SAFETY: The caller guarantees the documented lifetimes and ownership.",
    "// The guarded implementation validates lengths and addresses before access.",
    "ffi_guard(|| unsafe { compare(" + names.map(name => "(" + name + ", " + name + "_len)").join(", ") + ", " + output + ") }) }",
  ];
  return format(lines);
}

export function compareViews(document) {
  const {names, equal} = comparison(document);
  const bytes = names.map(() => "&[u8]").join(", ");
  const fixed = names.map(name => name + ": &[u8; N]").join(", ");
  const args = names.map(name => "&self." + name).join(", ");
  const compare = [...header,
    "const _: fn(" + bytes + ") -> bool = self::ct_eq;",
    "const _: fn(" + bytes + ") -> Result<(), CryptoError> = self::require_ct_eq;",
    "/// Compare exactly N bytes using the same constant-time primitive as slice equality.",
    '#[must_use = "the comparison result must be checked"]',
    "pub fn ct_eq_fixed<const N: usize>(" + fixed + ") -> bool { ct_eq(" + names.join(", ") + ") }"];
  const inputs = [...header, "/// Protected comparison inputs without diagnostic or serialization exposure.",
    "#[derive(Zeroize, ZeroizeOnDrop)]", "pub struct ConstantTimeInputs {",
    ...names.map(name => name + ": Zeroizing<Vec<u8>>,"), "live: bool,", "}", "impl ConstantTimeInputs {",
    "// Zeroize clears both vectors. An erased comparison is distinct from two valid empty inputs.",
    "fn ensure_live(&self) -> Result<(), CryptoError> { if !self.live { return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER); } Ok(()) }",
    "/// Unequal lengths and cleared inputs compare false.",
    "pub fn equal(&self) -> bool { self.live && crate::ct_eq(" + args + ") }",
    "/// Reject either operand if its width differs from N.",
    "pub fn equal_fixed<const N: usize>(&self) -> Result<bool, CryptoError> { self.ensure_live()?;",
    ...names.map(name => "let " + name + " = <&[u8; N]>::try_from(self." + name + ".as_slice()).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;"),
    "Ok(crate::ct_eq_fixed(" + names.join(", ") + ")) }",
    "/// Preserve length failures separately from content mismatches.",
    "pub fn require_equal(&self) -> Result<CryptoConstantTimeRequireEqualResult, CryptoError> { self.ensure_live()?;",
    "crate::require_ct_eq(" + args + ")?; Ok(CryptoConstantTimeRequireEqualResult::default()) }",
    "/// Return the generated comparison result.",
    "pub fn compare_result(&self) -> CryptoConstantTimeCompareResult { CryptoConstantTimeCompareResult { " + equal + ": self.equal() } } }"];
  return new Map([["compare.rs", format(compare)], ["inputs.rs", format(inputs)]]);
}
