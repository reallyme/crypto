// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed prime-group imports and standalone protected native operations.
//! No private scalar export or caller-defined domain parameters are accepted.

use buffa::MessageField;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoNativeAgreementResult, CryptoNativeKeyCapabilities, CryptoNativePublicKeyRequest,
    CryptoPrimeGroupCurveCoefficients, CryptoPrimeGroupDhParametersValidationRequest,
    CryptoPrimeGroupDhParametersValidationResult, CryptoPrimeGroupDomainRequest,
    CryptoPrimeGroupDomainResult, CryptoPrimeGroupElement, CryptoPrimeGroupFieldValue,
    CryptoPrimeGroupIdentifier, CryptoPrimeGroupLinearCombinationRequest,
    CryptoPrimeGroupMultiplyRequest, CryptoPrimeGroupReduceToFieldRequest,
    CryptoPrimeGroupScalarDescriptor, CryptoPrimeGroupScalarGenerateRequest,
    CryptoPrimeGroupScalarImportRequest, NativeKeySource, PrimeGroup as ProtoGroup,
};

use super::{GroupElement, GroupScalar, PrimeGroup};
use crate::native_contract_support::copy_bytes;

fn group(value: Option<&CryptoPrimeGroupIdentifier>) -> Result<PrimeGroup, CryptoError> {
    PrimeGroup::try_from(value.ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?)
}
fn identifier(value: PrimeGroup) -> CryptoPrimeGroupIdentifier {
    CryptoPrimeGroupIdentifier {
        group: ProtoGroup::from(value).into(),
    }
}
/// Supplied-base multiplication preserves native domain/subgroup checks.
pub fn multiply(
    scalar: &GroupScalar,
    request: &CryptoPrimeGroupMultiplyRequest,
) -> Result<GroupElement, CryptoError> {
    let base = GroupElement::try_from(
        request
            .base
            .as_option()
            .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
    )?;
    scalar.multiply(&base)
}
/// Compute the existing bounded linear combination without changing n's bytes.
pub fn linear_combination(
    request: &CryptoPrimeGroupLinearCombinationRequest,
) -> Result<GroupElement, CryptoError> {
    let base = GroupElement::try_from(
        request
            .base
            .as_option()
            .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
    )?;
    let offset = GroupElement::try_from(
        request
            .offset
            .as_option()
            .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
    )?;
    group(request.group.as_option())?.linear_combination(&request.coefficient, &base, &offset)
}
/// Read only standard domain metadata; no user parameters select arithmetic.
pub fn domain(
    request: &CryptoPrimeGroupDomainRequest,
) -> Result<CryptoPrimeGroupDomainResult, CryptoError> {
    let group = group(request.group.as_option())?;
    let mut output = CryptoPrimeGroupDomainResult {
        group: MessageField::some(identifier(group)),
        field_length: u32::try_from(group.field_len())
            .map_err(|_| CryptoError::BACKEND_INTERNAL)?,
        scalar_length: u32::try_from(group.scalar_len())
            .map_err(|_| CryptoError::BACKEND_INTERNAL)?,
        element_length: u32::try_from(group.element_len())
            .map_err(|_| CryptoError::BACKEND_INTERNAL)?,
        modulus: Vec::new().into(),
        subgroup_order: Vec::new().into(),
        standard_generator: Vec::new().into(),
        curve_coefficients: MessageField::none(),
    };
    copy_bytes(&mut output.modulus, group.modulus())?;
    copy_bytes(&mut output.subgroup_order, group.order())?;
    copy_bytes(
        &mut output.standard_generator,
        group.standard_generator_encoding(),
    )?;
    if let Some((a, b)) = group.curve_coefficients() {
        let mut coefficients = CryptoPrimeGroupCurveCoefficients::default();
        copy_bytes(&mut coefficients.a, a)?;
        copy_bytes(&mut coefficients.b, b)?;
        output.curve_coefficients = MessageField::some(coefficients);
    }
    Ok(output)
}

/// Return the existing validated standard generator as a clearing element.
pub fn generator(request: &CryptoPrimeGroupDomainRequest) -> Result<GroupElement, CryptoError> {
    group(request.group.as_option())?.generator()
}
/// Borrow a private scalar only to compute its standard-generator public key.
pub fn public_element(
    scalar: &GroupScalar,
    _: &CryptoNativePublicKeyRequest,
) -> Result<GroupElement, CryptoError> {
    scalar.public_element()
}

include!("../gen/prime_group_contract.rs");
