// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use js_sys::Uint8Array;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::JsValue;
use zeroize::Zeroizing;

use crate::kem_output::{decapsulation_to_js, encapsulation_to_js, keypair_to_js};
use crate::map_error::{invalid_input, map_crypto_error};
use crate::validate_bytes::copy_exact;

include!("gen/ml_kem.rs");

fn copy_secret(secret_key: &Uint8Array) -> Result<Zeroizing<Vec<u8>>, JsValue> {
    copy_exact(secret_key, ML_KEM_SECRET_KEY_LEN).map(Zeroizing::new)
}
