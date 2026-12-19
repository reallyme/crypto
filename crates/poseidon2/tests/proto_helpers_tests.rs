// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs, clippy::expect_used)]
#![cfg(feature = "proto")]
use crypto_core::CryptoError;
use crypto_poseidon2::Poseidon2Digest;
use crypto_poseidon2::{hash_bytes, MAX_INPUT_BYTES};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoPoseidon2HashRequest, CryptoPoseidon2HashResult,
};
use zeroize::{Zeroize, ZeroizeOnDrop};
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fixed_poseidon_byte_profile_preserves_every_input_and_digest_byte() {
    for input in [
        Vec::new(),
        vec![0],
        vec![0, 0xff, 1],
        vec![0, 0xff, 1, 2],
        vec![0xa5; MAX_INPUT_BYTES],
    ] {
        let wire = CryptoPoseidon2HashRequest {
            input: input.into(),
        };
        let digest = Poseidon2Digest::try_from(&wire).expect("bounded request");
        let direct = hash_bytes(&wire.input).expect("existing native profile");
        assert_eq!(digest.as_bytes(), direct.as_bytes());
        assert_eq!(
            CryptoPoseidon2HashResult::try_from(&digest)
                .expect("digest owner")
                .digest,
            digest.as_bytes()
        );
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn poseidon_rejects_oversized_and_unknown_inputs_and_clears_owners(
) -> Result<(), buffa::DecodeError> {
    fn cleanup<T: ZeroizeOnDrop>() {}
    cleanup::<crypto_proto::SecretBytes>();
    cleanup::<Poseidon2Digest>();
    cleanup::<CryptoPoseidon2HashRequest>();
    cleanup::<CryptoPoseidon2HashResult>();
    let mut wire = CryptoPoseidon2HashRequest {
        input: vec![0; MAX_INPUT_BYTES.checked_add(1).expect("small bound")].into(),
    };
    assert_eq!(
        Poseidon2Digest::try_from(&wire).err(),
        Some(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)
    );
    wire.input = vec![0, 0xff].into();
    let mut digest = Poseidon2Digest::try_from(&wire).expect("bounded request");
    assert_eq!(wire.input.as_slice(), &[0, 0xff]);
    assert_unknown_wire(&wire, &[0xa0, 0x06, 0x01]);
    wire.input.zeroize();
    assert!(wire.input.is_empty());
    digest.zeroize();
    assert!(digest.as_bytes().iter().all(|byte| *byte == 0));
    Ok(())
}

fn assert_unknown_wire<M: crypto_proto::wire::WireMessage>(message: &M, modifier: &[u8]) {
    let mut wire = message.encode_to_vec();
    wire.extend_from_slice(modifier);
    assert!(matches!(crypto_proto::wire::decode_protobuf::<M>(&wire),
        Err(error) if error == crypto_proto::wire::CryptoWireError::malformed_protobuf()));
}
