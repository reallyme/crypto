// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ordinary empty-context Ed448 contracts with explicit native key ownership.

use buffa::{EnumValue, MessageField};
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoEd448KeyDescriptor, CryptoEd448KeyImportRequest, CryptoEd448OrdinarySignRequest,
    CryptoEd448OrdinaryVerifyRequest, CryptoEd448PublicKey, CryptoEd448SupportRequest,
    CryptoNativeKeyGenerateRequest, CryptoNativePublicKeyRequest, CryptoNativeSignatureResult,
    CryptoNativeVerificationResult, Ed448Operation as ProtoEd448Operation, NativeKeySource,
};
use zeroize::Zeroizing;

use super::{Ed448Key, Ed448Operation, OpaqueEd448Signer};
use crate::native_contract_support::{capabilities, copy_bytes, verified};

include!("../gen/operations/convert_ed448.rs");

impl TryFrom<&CryptoEd448KeyImportRequest> for Ed448Key {
    type Error = CryptoError;
    fn try_from(request: &CryptoEd448KeyImportRequest) -> Result<Self, Self::Error> {
        super::require_support(Ed448Operation::SoftwareKeyImport)?;
        Self::import(&request.seed)
    }
}
/// Check the exact native operation without inferring support from enum presence.
pub fn require_support(request: &CryptoEd448SupportRequest) -> Result<(), CryptoError> {
    super::require_support(Ed448Operation::try_from(request.operation)?)
}
/// Generate a protected owner; no seed bytes are emitted by this contract.
pub fn generate(_: &CryptoNativeKeyGenerateRequest) -> Result<Ed448Key, CryptoError> {
    super::require_support(Ed448Operation::SoftwareKeyGeneration)?;
    Ed448Key::generate()
}
/// Preserve existing injected-entropy behavior and cleanup on partial failure.
pub fn generate_with_rng(
    _: &CryptoNativeKeyGenerateRequest,
    rng: &mut impl crate::key_random::KeyRng,
) -> Result<Ed448Key, CryptoError> {
    super::require_support(Ed448Operation::SoftwareKeyGeneration)?;
    Ed448Key::generate_with_rng(rng)
}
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
/// Describe signing method support and private seed cleanup.
/// The descriptor is not proof that a key remains valid after explicit zeroization.
pub fn describe_software(key: &Ed448Key) -> Result<CryptoEd448KeyDescriptor, CryptoError> {
    super::require_support(Ed448Operation::Verify)?;
    Ok(CryptoEd448KeyDescriptor {
        public_key: MessageField::some(public_output(key.public_key())?),
        capabilities: MessageField::some(capabilities(
            NativeKeySource::NATIVE_KEY_SOURCE_SOFTWARE_OWNER,
            true,
            false,
            false,
            true,
        )?),
    })
}
/// Report only trait-backed capabilities. Public association is authenticated
/// when sign_with_provider validates the produced signature, not by metadata.
pub fn describe_opaque(
    provider: &impl OpaqueEd448Signer,
) -> Result<CryptoEd448KeyDescriptor, CryptoError> {
    super::require_support(Ed448Operation::OpaqueSign)?;
    Ok(CryptoEd448KeyDescriptor {
        public_key: MessageField::some(public_output(provider.public_key())?),
        capabilities: MessageField::some(capabilities(
            NativeKeySource::NATIVE_KEY_SOURCE_OPAQUE_SIGNER,
            true,
            false,
            false,
            false,
        )?),
    })
}
/// Ordinary Ed448 signs exact bytes, including a valid empty message.
pub fn sign(
    key: &Ed448Key,
    request: &CryptoEd448OrdinarySignRequest,
) -> Result<CryptoNativeSignatureResult, CryptoError> {
    signature_result(Zeroizing::new(key.sign(&request.message)?))
}
/// Use the existing opaque path; it checks exact message and key association.
pub fn sign_opaque(
    provider: &impl OpaqueEd448Signer,
    request: &CryptoEd448OrdinarySignRequest,
) -> Result<CryptoNativeSignatureResult, CryptoError> {
    signature_result(Zeroizing::new(super::sign_with_provider(
        provider,
        &request.message,
    )?))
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
