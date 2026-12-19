// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ordinary empty-context Ed448 contracts with explicit native key ownership.

use buffa::{EnumValue, MessageField};
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoEd448KeyDescriptor, CryptoEd448KeyImportRequest, CryptoEd448OrdinarySignRequest,
    CryptoEd448OrdinaryVerifyRequest, CryptoEd448PublicKey, CryptoEd448SupportRequest,
    CryptoNativeKeyCapabilities, CryptoNativeKeyGenerateRequest, CryptoNativePublicKeyRequest,
    CryptoNativeSignatureResult, CryptoNativeVerificationResult,
    Ed448Operation as ProtoEd448Operation, NativeKeySource,
};
use zeroize::Zeroizing;

use super::{Ed448Key, Ed448Operation, OpaqueEd448Signer};
use crate::native_contract_support::{copy_bytes, verified};

include!("../gen/operations/convert_ed448.rs");

impl TryFrom<&CryptoEd448KeyImportRequest> for Ed448Key {
    type Error = CryptoError;
    fn try_from(request: &CryptoEd448KeyImportRequest) -> Result<Self, Self::Error> {
        super::require_support(Ed448Operation::SoftwareKeyImport)?;
        Self::import(&request.seed)
    }
}
include!("../gen/ed448_signing.rs");

fn public_output(bytes: &[u8]) -> Result<CryptoEd448PublicKey, CryptoError> {
    let mut output = CryptoEd448PublicKey::default();
    copy_bytes(&mut output.public_key, bytes)?;
    Ok(output)
}
/// Expose only the owner-associated public key.
pub fn public_key(
    key: &Ed448Key,
    _: &CryptoNativePublicKeyRequest,
) -> Result<CryptoEd448PublicKey, CryptoError> {
    public_output(key.public_key())
}
fn software_public_output(key: &Ed448Key) -> Result<CryptoEd448PublicKey, CryptoError> {
    super::require_support(Ed448Operation::Verify)?;
    public_output(key.public_key())
}

fn opaque_public_output(
    provider: &impl OpaqueEd448Signer,
) -> Result<CryptoEd448PublicKey, CryptoError> {
    super::require_support(Ed448Operation::OpaqueSign)?;
    public_output(provider.public_key())
}

fn signature_result(
    signature: Zeroizing<[u8; super::SIGNATURE_LEN]>,
) -> Result<CryptoNativeSignatureResult, CryptoError> {
    let mut output = CryptoNativeSignatureResult::default();
    copy_bytes(&mut output.signature, signature.as_ref())?;
    Ok(output)
}

include!("../gen/ed448_verify_request.rs");
include!("../gen/ed448_contract.rs");
