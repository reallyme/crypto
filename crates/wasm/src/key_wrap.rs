// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::KeyWrapAlgorithm;
use crypto_runtime::aes_kw::{
    AES_128_KW_KEK_LENGTH, AES_192_KW_KEK_LENGTH, AES_256_KW_KEK_LENGTH,
    AES_KW_INTEGRITY_CHECK_LENGTH, AES_KW_MAX_KEY_DATA_LENGTH,
};
use js_sys::Uint8Array;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::JsValue;
use zeroize::Zeroizing;

use crate::map_error::{invalid_input, map_crypto_error};
use crate::validate_bytes::{copy_bounded, copy_exact};

include!("gen/key_wrap.rs");

fn wrap(
    algorithm: KeyWrapAlgorithm,
    kek: &Uint8Array,
    key_data: &Uint8Array,
    kek_length: usize,
) -> Result<Uint8Array, JsValue> {
    let kek_bytes = Zeroizing::new(copy_exact(kek, kek_length)?);
    let key_data_bytes = Zeroizing::new(copy_bounded(key_data, AES_KW_MAX_KEY_DATA_LENGTH)?);
    let wrapped_key =
        crypto_runtime::operations::key_wrap::wrap_key(algorithm, &kek_bytes, &key_data_bytes)
            .map_err(map_crypto_error)?;
    Ok(Uint8Array::from(wrapped_key.as_bytes()))
}

fn unwrap(
    algorithm: KeyWrapAlgorithm,
    kek: &Uint8Array,
    wrapped_key: &Uint8Array,
    kek_length: usize,
) -> Result<Uint8Array, JsValue> {
    let kek_bytes = Zeroizing::new(copy_exact(kek, kek_length)?);
    let maximum_wrapped_length = AES_KW_MAX_KEY_DATA_LENGTH
        .checked_add(AES_KW_INTEGRITY_CHECK_LENGTH)
        .ok_or_else(invalid_input)?;
    let wrapped_key_bytes = Zeroizing::new(copy_bounded(wrapped_key, maximum_wrapped_length)?);
    let key_data =
        crypto_runtime::operations::key_wrap::unwrap_key(algorithm, &kek_bytes, &wrapped_key_bytes)
            .map_err(map_crypto_error)?;
    Ok(Uint8Array::from(key_data.as_bytes()))
}
