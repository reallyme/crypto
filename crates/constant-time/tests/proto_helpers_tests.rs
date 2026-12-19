// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs, clippy::expect_used)]
#![cfg(feature = "proto")]
use crypto_constant_time::proto_helpers::ConstantTimeInputs;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoConstantTimeCompareRequest, CryptoConstantTimeCompareResult,
    CryptoConstantTimeRequireEqualResult,
};
use zeroize::{Zeroize, ZeroizeOnDrop};
fn request(left: &[u8], right: &[u8]) -> CryptoConstantTimeCompareRequest {
    CryptoConstantTimeCompareRequest {
        left: left.to_vec().into(),
        right: right.to_vec().into(),
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn comparison_preserves_equal_mismatch_and_empty_semantics() {
    for (left, right, expected) in [
        (b"a\0\xff".as_slice(), b"a\0\xff".as_slice(), true),
        (b"a\0\xff".as_slice(), b"a\0\xfe".as_slice(), false),
        (b"a".as_slice(), b"ab".as_slice(), false),
        (b"".as_slice(), b"".as_slice(), true),
    ] {
        let inputs = ConstantTimeInputs::try_from(&request(left, right)).expect("inputs");
        assert_eq!(inputs.equal(), expected);
        assert_eq!(inputs.compare_result().equal, expected);
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn require_and_fixed_comparisons_keep_exact_error_reasons() {
    let equal = ConstantTimeInputs::try_from(&request(b"abc", b"abc")).expect("inputs");
    assert_eq!(equal.equal_fixed::<3>(), Ok(true));
    assert_eq!(
        equal.equal_fixed::<4>(),
        Err(CryptoError::PRIMITIVE_INVALID_LENGTH)
    );
    equal.require_equal().expect("native equality requirement");
    let mismatch = ConstantTimeInputs::try_from(&request(b"abc", b"abd")).expect("inputs");
    assert_eq!(mismatch.equal_fixed::<3>(), Ok(false));
    assert_eq!(
        mismatch.require_equal().err(),
        Some(CryptoError::PRIMITIVE_VERIFICATION_FAILED)
    );
    let different_width = ConstantTimeInputs::try_from(&request(b"abc", b"abcd")).expect("inputs");
    assert_eq!(
        different_width.require_equal().err(),
        Some(CryptoError::PRIMITIVE_INVALID_LENGTH)
    );
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn comparison_unknown_modifiers_fail_closed_and_owners_clear() -> Result<(), buffa::DecodeError> {
    fn cleanup<T: ZeroizeOnDrop>() {}
    cleanup::<ConstantTimeInputs>();
    cleanup::<CryptoConstantTimeCompareRequest>();
    cleanup::<CryptoConstantTimeCompareResult>();
    cleanup::<CryptoConstantTimeRequireEqualResult>();
    let wire = request(b"secret", b"secret");
    assert_unknown_wire(&wire, &[0xa0, 0x06, 0x01]);
    let mut owner = ConstantTimeInputs::try_from(&request(b"secret", b"other!")).expect("inputs");
    owner.zeroize();
    // Empty operands are legitimate. Erasing unequal operands must never turn
    // a failed comparison into a successful empty comparison.
    assert!(!owner.equal());
    assert!(!owner.compare_result().equal);
    assert_eq!(
        owner.equal_fixed::<0>(),
        Err(CryptoError::PRIMITIVE_INVALID_PARAMETER)
    );
    assert_eq!(
        owner.require_equal().err(),
        Some(CryptoError::PRIMITIVE_INVALID_PARAMETER)
    );
    let empty = ConstantTimeInputs::try_from(&request(b"", b"")).expect("empty operands");
    assert_eq!(empty.equal_fixed::<0>(), Ok(true));
    empty.require_equal().expect("legitimate empty comparison");
    Ok(())
}

fn assert_unknown_wire<M: crypto_proto::wire::WireMessage>(message: &M, modifier: &[u8]) {
    let mut wire = message.encode_to_vec();
    wire.extend_from_slice(modifier);
    assert!(matches!(crypto_proto::wire::decode_protobuf::<M>(&wire),
        Err(error) if error == crypto_proto::wire::CryptoWireError::malformed_protobuf()));
}
