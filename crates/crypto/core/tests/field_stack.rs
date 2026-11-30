// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Encoding invariants across the caller-side stack-cleanup boundary.

// primefield 0.14.0 expands its field-parameter macro using the old bigint alias.
#![allow(deprecated)]
#![allow(clippy::expect_used)]

use primefield::{monty_field_params, ByteOrder, MontyFieldElement};

macro_rules! field {
    ($module:ident, $params:ident, $uint:ident, $hex:literal, $order:expr, $size:literal) => {
        mod $module {
            use super::{monty_field_params, ByteOrder, MontyFieldElement};
            use primefield::bigint::$uint;

            // Over-wide Uint storage exercises both discarded padding and the
            // returned field representation, independently of curve arithmetic.
            monty_field_params!(
                name: $params,
                modulus: $hex,
                uint: $uint,
                byte_order: $order,
                multiplicative_generator: 2,
                doc: "Field parameters for fixed-width encoding tests"
            );
            type Element = MontyFieldElement<$params, { <$uint>::LIMBS }>;

            #[inline(never)]
            fn encode(value: &Element) -> [u8; $size] {
                crypto_core::with_sensitive_stack(|| value.to_bytes().into())
            }

            #[test]
            fn encoding_and_roundtrip() {
                let mut expected = [0u8; $size];
                let significant = [1, 2, 3, 4, 5, 6, 7, 8];
                if matches!($order, ByteOrder::BigEndian) {
                    expected[$size - 8..].copy_from_slice(&significant);
                } else {
                    let mut reversed = significant;
                    reversed.reverse();
                    expected[..8].copy_from_slice(&reversed);
                }
                let value = Element::from_u64(0x0102_0304_0506_0708);
                assert_eq!(encode(&value), expected);
                assert_eq!(encode(&Element::ZERO), [0; $size]);
                assert_eq!(
                    Option::<Element>::from(Element::from_bytes(&[0; $size].into())),
                    Some(Element::ZERO)
                );
                assert_eq!(
                    Option::<Element>::from(Element::from_bytes(&expected.into())),
                    Some(value)
                );

                let mut boundary = hex::decode($hex).expect("fixed modulus");
                let offset = boundary.len().checked_sub($size).expect("field storage width");
                let mut modulus = boundary.split_off(offset);
                assert_eq!(modulus.len(), $size);
                if matches!($order, ByteOrder::LittleEndian) {
                    modulus.reverse();
                }
                let array: [u8; $size] = modulus.try_into().expect("fixed field width");
                assert!(bool::from(Element::from_bytes(&array.into()).is_none()));
                assert!(bool::from(Element::from_bytes(&[255; $size].into()).is_none()));

                let minus_one = Element::ZERO - Element::ONE;
                let mut expected_boundary = array;
                if matches!($order, ByteOrder::BigEndian) {
                    expected_boundary[$size - 1] -= 1;
                } else {
                    expected_boundary[0] -= 1;
                }
                assert_eq!(encode(&minus_one), expected_boundary);
                assert_eq!(
                    Option::<Element>::from(Element::from_bytes(&expected_boundary.into())),
                    Some(minus_one)
                );
            }
        }
    }
}
field!(
    p192be,
    P192be,
    U256,
    "0000000000000000fffffffffffffffffffffffffffffffeffffffffffffffff",
    ByteOrder::BigEndian,
    24
);
field!(
    p192le,
    P192le,
    U256,
    "0000000000000000fffffffffffffffffffffffffffffffeffffffffffffffff",
    ByteOrder::LittleEndian,
    24
);
field!(
    p224be,
    P224be,
    U256,
    "00000000ffffffffffffffffffffffffffffffff000000000000000000000001",
    ByteOrder::BigEndian,
    28
);
field!(
    p224le,
    P224le,
    U256,
    "00000000ffffffffffffffffffffffffffffffff000000000000000000000001",
    ByteOrder::LittleEndian,
    28
);
field!(
    p256be,
    P256be,
    U256,
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    ByteOrder::BigEndian,
    32
);
field!(
    p256le,
    P256le,
    U256,
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    ByteOrder::LittleEndian,
    32
);
field!(p320be, P320be, U384, "0000000000000000d35e472036bc4fb7e13c785ed201e065f98fcfa6f6f40def4f92b9ec7893ec28fcd412b1f1b32e27", ByteOrder::BigEndian,40);
field!(p320le, P320le, U384, "0000000000000000d35e472036bc4fb7e13c785ed201e065f98fcfa6f6f40def4f92b9ec7893ec28fcd412b1f1b32e27", ByteOrder::LittleEndian,40);
field!(p521be, P521be, U576, "00000000000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", ByteOrder::BigEndian,66);
field!(p521le, P521le, U576, "00000000000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", ByteOrder::LittleEndian,66);

field!(p384be, P384be, U384, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", ByteOrder::BigEndian,48);

field!(p384le, P384le, U384, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", ByteOrder::LittleEndian,48);
