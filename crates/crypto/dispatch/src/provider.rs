// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Inspectable provider decisions for algorithm-selected dispatch.

use crypto_core::Algorithm;

use crate::AlgorithmError;

#[cfg(all(kani, feature = "proto", feature = "native", feature = "ed25519"))]
#[path = "provider/proof_tests.rs"]
mod proof_tests;

#[cfg(all(
    kani,
    feature = "proto",
    feature = "ml-kem-768",
    any(
        all(feature = "native", feature = "ml-dsa-65"),
        all(feature = "wasm", feature = "secp256k1", not(feature = "native"))
    )
))]
#[path = "provider/profile_proof_tests.rs"]
mod profile_proof_tests;

include!("gen/provider.rs");

fn provider_decision_for_lane(
    operation: ProviderOperation,
    algorithm: Algorithm,
    lane: ProviderLane,
) -> ProviderDecision {
    let operation_supported = operation_supports_algorithm(operation, algorithm);
    let implementation_compiled = implementation_is_compiled(operation, algorithm, lane);
    let (disposition, reason) = if !operation_supported {
        (
            ProviderDisposition::Rejected,
            ProviderPolicyReason::RejectedOperationMismatch,
        )
    } else if !implementation_compiled {
        (
            ProviderDisposition::Rejected,
            ProviderPolicyReason::RejectedFeatureDisabled,
        )
    } else {
        (
            ProviderDisposition::Selected,
            ProviderPolicyReason::SelectedCompiledImplementation,
        )
    };

    ProviderDecision {
        operation,
        algorithm,
        provider_kind: ProviderKind::PackageOwnedRust,
        lane,
        disposition,
        reason,
        key_residency: KeyResidency::ProcessMemory,
        key_copy_boundary: key_copy_boundary(operation),
        output_policy: output_policy(operation),
        fallback: FallbackPolicy::Prohibited,
    }
}

pub(crate) fn require_provider(
    operation: ProviderOperation,
    algorithm: Algorithm,
) -> Result<ProviderDecision, AlgorithmError> {
    let decision = provider_decision(operation, algorithm);
    if decision.is_selected() {
        Ok(decision)
    } else {
        Err(AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM)
    }
}

const fn compiled_lane() -> ProviderLane {
    #[cfg(target_arch = "wasm32")]
    {
        ProviderLane::Wasm
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        ProviderLane::Native
    }
}

const fn key_copy_boundary(operation: ProviderOperation) -> KeyCopyBoundary {
    match operation {
        ProviderOperation::GenerateKeyPair => KeyCopyBoundary::ProviderCreatesSecret,
        ProviderOperation::DeriveKeyPair
        | ProviderOperation::Sign
        | ProviderOperation::DeriveSharedSecret
        | ProviderOperation::KemDecapsulate => KeyCopyBoundary::BorrowedCallerSecret,
        ProviderOperation::Verify | ProviderOperation::KemEncapsulate => {
            KeyCopyBoundary::NoSecretInput
        }
    }
}

const fn output_policy(operation: ProviderOperation) -> ProviderOutputPolicy {
    match operation {
        ProviderOperation::GenerateKeyPair
        | ProviderOperation::DeriveKeyPair
        | ProviderOperation::DeriveSharedSecret
        | ProviderOperation::KemEncapsulate
        | ProviderOperation::KemDecapsulate => ProviderOutputPolicy::ZeroizingSecret,
        ProviderOperation::Sign | ProviderOperation::Verify => ProviderOutputPolicy::PublicOnly,
    }
}

const fn operation_supports_algorithm(operation: ProviderOperation, algorithm: Algorithm) -> bool {
    match operation {
        ProviderOperation::GenerateKeyPair | ProviderOperation::DeriveKeyPair => true,
        ProviderOperation::Sign | ProviderOperation::Verify => algorithm.is_signature(),
        ProviderOperation::DeriveSharedSecret => algorithm.is_key_agreement(),
        ProviderOperation::KemEncapsulate | ProviderOperation::KemDecapsulate => algorithm.is_kem(),
    }
}

const fn implementation_is_compiled(
    operation: ProviderOperation,
    algorithm: Algorithm,
    lane: ProviderLane,
) -> bool {
    let lane_compiled =
        cfg!(feature = "native") || (cfg!(feature = "wasm") && matches!(lane, ProviderLane::Wasm));
    if !lane_compiled {
        return false;
    }
    if matches!(operation, ProviderOperation::DeriveKeyPair)
        && matches!(
            algorithm,
            Algorithm::P384 | Algorithm::P521 | Algorithm::Secp256k1
        )
        && !cfg!(feature = "native")
    {
        return false;
    }
    match algorithm {
        Algorithm::Ed25519 => cfg!(feature = "ed25519"),
        Algorithm::X25519 => cfg!(feature = "x25519"),
        Algorithm::P256 => cfg!(feature = "p256"),
        Algorithm::P384 => cfg!(feature = "p384"),
        Algorithm::P521 => cfg!(feature = "p521"),
        Algorithm::Secp256k1 => cfg!(feature = "secp256k1"),
        Algorithm::MlDsa44 => cfg!(feature = "ml-dsa-44"),
        Algorithm::MlDsa65 => cfg!(feature = "ml-dsa-65"),
        Algorithm::MlDsa87 => cfg!(feature = "ml-dsa-87"),
        Algorithm::SlhDsaSha2_128s
        | Algorithm::SlhDsaSha2_128f
        | Algorithm::SlhDsaSha2_192s
        | Algorithm::SlhDsaSha2_192f
        | Algorithm::SlhDsaSha2_256s
        | Algorithm::SlhDsaSha2_256f
        | Algorithm::SlhDsaShake128s
        | Algorithm::SlhDsaShake128f
        | Algorithm::SlhDsaShake192s
        | Algorithm::SlhDsaShake192f
        | Algorithm::SlhDsaShake256s
        | Algorithm::SlhDsaShake256f => cfg!(feature = "slh-dsa"),
        Algorithm::MlKem512 => cfg!(feature = "ml-kem-512"),
        Algorithm::MlKem768 => cfg!(feature = "ml-kem-768"),
        Algorithm::MlKem1024 => cfg!(feature = "ml-kem-1024"),
        Algorithm::XWing768 => cfg!(feature = "x-wing"),
    }
}
