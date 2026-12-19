// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use js_sys::{Object, Uint8Array};
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::JsValue;
use zeroize::{Zeroize, Zeroizing};

use crate::map_error::{invalid_input, map_crypto_error, provider_failure};
use crate::set_bytes::set_bytes;
use crate::validate_bytes::{copy_bounded, copy_exact, MAX_WASM_INPUT_LENGTH};

include!("gen/ml_dsa.rs");

fn copy_secret(secret_key: &Uint8Array) -> Result<Zeroizing<Vec<u8>>, JsValue> {
    copy_exact(secret_key, ML_DSA_SECRET_KEY_LEN).map(Zeroizing::new)
}

fn keypair_to_js(
    public_key: Vec<u8>,
    mut secret_key: Zeroizing<Vec<u8>>,
    public_key_len: usize,
) -> Result<JsValue, JsValue> {
    if public_key.len() != public_key_len || secret_key.len() != ML_DSA_SECRET_KEY_LEN {
        return Err(provider_failure());
    }
    let object = Object::new();
    set_bytes(&object, "publicKey", &public_key)?;
    set_bytes(&object, "secretKey", &secret_key)?;
    secret_key.zeroize();
    Ok(object.into())
}

fn signature_to_js(signature: Vec<u8>, signature_len: usize) -> Result<Uint8Array, JsValue> {
    if signature.len() != signature_len {
        return Err(provider_failure());
    }
    Ok(Uint8Array::from(signature.as_slice()))
}
