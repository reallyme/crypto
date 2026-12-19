// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared protected output construction for standalone native contracts.

#[cfg(any(
    feature = "ecdsa-explicit",
    feature = "ed448",
    feature = "prime-groups"
))]
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoNativeKeyCapabilities, NativeKeySource,
};

#[cfg(any(feature = "ecdsa-explicit", feature = "prime-groups"))]
use crypto_proto::generated::proto::reallyme::crypto::v1::CryptoNativeAgreementResult;

// Consume the temporary native owner so its bytes are cleared as soon as
// the generated result owns them, including when allocation fails.
#[cfg(any(feature = "ecdsa-explicit", feature = "prime-groups"))]
pub(crate) fn agreement_result(
    secret: secrecy::SecretSlice<u8>,
) -> Result<CryptoNativeAgreementResult, crypto_core::CryptoError> {
    use secrecy::ExposeSecret;

    Ok(CryptoNativeAgreementResult {
        shared_secret: crypto_proto::SecretBytes::try_from_slice(secret.expose_secret())?,
    })
}

// The destination must already belong to a clearing generated message. Install
// capacity and initialized length before copying any secret or privacy bytes.
#[cfg(any(
    feature = "ecdsa-explicit",
    feature = "ed448",
    feature = "prime-groups",
    feature = "key-identifier-sha1",
    feature = "p256",
    feature = "secp256k1",
    feature = "ed25519",
    all(
        any(feature = "native", feature = "wasm"),
        any(
            feature = "x25519",
            feature = "p384",
            feature = "p521",
            feature = "ml-dsa-44",
            feature = "ml-dsa-65",
            feature = "ml-dsa-87",
            feature = "ml-kem-512",
            feature = "ml-kem-768",
            feature = "ml-kem-1024",
            feature = "slh-dsa",
            feature = "x-wing"
        )
    )
))]
pub(crate) fn copy_bytes(
    destination: &mut crypto_proto::SecretBytes,
    source: &[u8],
) -> Result<(), crypto_core::CryptoError> {
    if !destination.is_empty() {
        return Err(crypto_core::CryptoError::BACKEND_INVALID_STATE);
    }
    destination.extend_from_slice(source)
}

#[cfg(any(
    feature = "ecdsa-explicit",
    feature = "ed448",
    feature = "prime-groups"
))]
pub(crate) fn capabilities(
    source: NativeKeySource,
    signing: bool,
    agreement: bool,
    private_export: bool,
    explicit_zeroize: bool,
) -> Result<CryptoNativeKeyCapabilities, crypto_core::CryptoError> {
    let opaque = match source {
        NativeKeySource::NATIVE_KEY_SOURCE_SOFTWARE_OWNER => false,
        NativeKeySource::NATIVE_KEY_SOURCE_OPAQUE_SIGNER => true,
        NativeKeySource::NATIVE_KEY_SOURCE_UNSPECIFIED => {
            return Err(crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
        }
    };
    Ok(CryptoNativeKeyCapabilities {
        source: source.into(),
        supports_signing: signing,
        supports_agreement: agreement,
        exposes_private_bytes: private_export,
        supports_explicit_zeroize: explicit_zeroize,
        zeroizes_private_storage_on_drop: !opaque,
        provider_managed_cleanup: opaque,
    })
}

#[cfg(any(feature = "ecdsa-explicit", feature = "ed448"))]
pub(crate) fn verified(
) -> crypto_proto::generated::proto::reallyme::crypto::v1::CryptoNativeVerificationResult {
    use crypto_proto::generated::proto::reallyme::crypto::v1::{
        CryptoNativeVerificationResult, CryptoVerificationStatus,
    };
    CryptoNativeVerificationResult {
        status: CryptoVerificationStatus::CRYPTO_VERIFICATION_STATUS_VALID.into(),
    }
}
