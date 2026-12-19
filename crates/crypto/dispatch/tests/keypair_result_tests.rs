// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs)]

use crypto_core::{CryptoError, CryptoErrorReason};
use zeroize::Zeroizing;

type DispatchKeypair = Result<(Vec<u8>, Zeroizing<Vec<u8>>), crypto_dispatch::CryptoError>;

#[test]
fn keypair_routes_preserve_the_clearing_owner_and_canonical_failure() {
    let _: fn(crypto_core::Algorithm) -> DispatchKeypair = crypto_dispatch::generate_keypair;
    let _: fn(crypto_core::Algorithm, &[u8]) -> DispatchKeypair = crypto_dispatch::derive_keypair;
}

#[test]
fn dispatch_preserves_every_known_canonical_reason() -> Result<(), CryptoError> {
    for &reason in CryptoErrorReason::VALUES {
        let error = CryptoError::try_new(reason);
        if reason.code() == 0 {
            assert_eq!(error, Err(CryptoError::PRIMITIVE_INVALID_PARAMETER));
            continue;
        }
        let error = error?;
        let source: DispatchKeypair = Err(error);
        assert_eq!(source.err(), Some(error));
    }
    Ok(())
}
