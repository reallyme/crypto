// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{secret, CryptoError, GroupElement, PrimeGroup};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_backend_width_never_constructs_an_element() -> Result<(), CryptoError> {
    let group = PrimeGroup::NistP256;
    let length = group.element_len();
    let short = length.checked_sub(1).ok_or(CryptoError::BACKEND_INTERNAL)?;
    let long = length.checked_add(1).ok_or(CryptoError::BACKEND_INTERNAL)?;
    for width in [0, short, long] {
        assert!(matches!(
            GroupElement::from_backend(group, secret::zeros(width)?),
            Err(error) if error == CryptoError::BACKEND_INTERNAL
        ));
    }
    Ok(())
}
