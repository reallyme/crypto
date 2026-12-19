// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use wasm_bindgen::convert::TryFromJsValue;
use wasm_bindgen::JsValue;

// wasm-bindgen converts integer parameters using JavaScript's ToUint32.
// Require an exact round trip before using a suite, version or buffer size.
pub(crate) fn exact_u32(value: &JsValue) -> Option<u32> {
    let integer = u32::try_from_js_value_ref(value)?;
    (value.as_f64() == Some(f64::from(integer))).then_some(integer)
}
