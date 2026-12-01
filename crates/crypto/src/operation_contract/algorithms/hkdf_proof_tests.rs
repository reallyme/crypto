// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EnumValue, MessageField};
use crypto_proto::generated::proto::reallyme::crypto::v1::CryptoErrorReason;

use super::{hkdf_suite, CryptoAlgorithmIdentifier, ProtoAlgorithmBranch, ProtoKdf};
use crate::hkdf::HkdfSuite;

#[kani::proof]
fn hkdf_dispatch_accepts_only_reviewed_kdf_selectors() {
    let value: i32 = kani::any();
    let identifier: MessageField<CryptoAlgorithmIdentifier> =
        MessageField::some(CryptoAlgorithmIdentifier {
            algorithm: Some(ProtoAlgorithmBranch::Kdf(EnumValue::from(value))),
        });
    let actual = hkdf_suite(&identifier);
    match value {
        value if value == ProtoKdf::KDF_ALGORITHM_HKDF_SHA256 as i32 => {
            assert_eq!(
                actual,
                Ok((HkdfSuite::Sha2_256, ProtoKdf::KDF_ALGORITHM_HKDF_SHA256))
            );
        }
        value if value == ProtoKdf::KDF_ALGORITHM_HKDF_SHA384 as i32 => {
            assert_eq!(
                actual,
                Ok((HkdfSuite::Sha2_384, ProtoKdf::KDF_ALGORITHM_HKDF_SHA384))
            );
        }
        value if value == ProtoKdf::KDF_ALGORITHM_HKDF_SHA512 as i32 => {
            assert_eq!(
                actual,
                Ok((HkdfSuite::Sha2_512, ProtoKdf::KDF_ALGORITHM_HKDF_SHA512))
            );
        }
        _ => assert_eq!(
            actual.err().map(|error| error.reason()),
            Some(CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_UNSUPPORTED_ALGORITHM),
        ),
    }
}
