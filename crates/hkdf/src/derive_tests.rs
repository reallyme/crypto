// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{derive_checked, DeriveRequest, HkdfInfo, HkdfInputKeyMaterial, HkdfSuite};
use crypto_core::contract_constants::sha2_256::SHA2_256_DIGEST_LENGTH;
use crypto_core::CryptoError;

#[test]
fn output_limit_is_checked_before_key_extraction() -> Result<(), CryptoError> {
    let ikm = HkdfInputKeyMaterial::from_slice(b"input")?;
    let info = HkdfInfo::from_slice(b"context")?;
    let request = DeriveRequest {
        suite: HkdfSuite::Sha2_256,
        ikm: &ikm,
        salt: None,
        info: &info,
    };
    let mut calls = 0;
    let mut provider = |_: &DeriveRequest<'_>, output: &mut [u8]| {
        calls += 1;
        assert_eq!(output.len(), 8160);
        Ok(())
    };
    let oversized = derive_checked::<8161>(&request, SHA2_256_DIGEST_LENGTH, &mut provider);
    assert_eq!(oversized.err(), Some(CryptoError::PRIMITIVE_INVALID_LENGTH));
    derive_checked::<8160>(&request, SHA2_256_DIGEST_LENGTH, &mut provider)?;
    assert_eq!(calls, 1);
    Ok(())
}
