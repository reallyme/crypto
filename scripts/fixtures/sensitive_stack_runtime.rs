// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Appended to the field definitions in an isolated, unpublished test crate.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use zeroize::Zeroizing;

const ERROR_RESULT: u64 = 42;
#[cfg(all(not(target_arch = "wasm32"), panic = "unwind"))]
const UNWIND_RESULT: u64 = 85;
const INVALID_RESULT: u64 = u64::MAX;
const ACCUMULATOR_FACTOR: u64 = 257;
const CANARY_MASK: u64 = 0xaaaa_aaaa_aaaa_aaaa;
static INPUT: AtomicU64 = AtomicU64::new(0);
static FIELD: AtomicU32 = AtomicU32::new(0);
#[cfg(all(not(target_arch = "wasm32"), panic = "unwind"))]
struct ProbeUnwind;

#[inline(always)]
fn dirty_canary(seed: u64) {
    // Deliberately dirty non-secret test memory is the positive control for
    // the observer. An optimizer may already coalesce every upstream
    // serialization temporary into the independently cleared output owner.
    // Keep the canary in the operation frame to observe retired bytes nearest
    // the caller as well as the deeper serialization frames.
    let canary = [seed ^ CANARY_MASK; 8];
    zeroize::optimization_barrier(&canary);
}

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn stack_check_input_address() -> usize {
    core::ptr::addr_of!(INPUT).addr()
}

#[unsafe(no_mangle)]
pub extern "C" fn stack_check_input(field: u32, low: u32, high: u32) -> u32 {
    if field >= 12 {
        return 0;
    }
    INPUT.store((u64::from(high) << 32) | u64::from(low), Ordering::Relaxed);
    FIELD.store(field, Ordering::Relaxed);
    1
}

#[inline(never)]
fn serialize_input(unwind_during_encoding: bool) -> u64 {
    #[cfg(not(all(not(target_arch = "wasm32"), panic = "unwind")))]
    let _ = unwind_during_encoding;
    let seed = Zeroizing::new(INPUT.load(Ordering::Relaxed));
    zeroize::optimization_barrier(&*seed);
    macro_rules! encode {
        ($field:ident) => {{
            let mut element = core::hint::black_box($field::Element::from_u64(*seed));
            let encoded = Zeroizing::new(element.to_bytes());
            // Exercise the actual encoding frame before its ordinary cleanup,
            // including the normal panic hook and backtrace machinery.
            #[cfg(all(not(target_arch = "wasm32"), panic = "unwind"))]
            if unwind_during_encoding {
                std::panic::panic_any(ProbeUnwind);
            }
            // Clear the returned representation and input owner independently.
            // The unprotected control may expose upstream scratch copies;
            // the separate dirty canary validates the observer independently.
            element = $field::Element::ZERO;
            zeroize::optimization_barrier(&element);
            zeroize::optimization_barrier(&*encoded);
            encoded.iter().fold(0_u64, |sum, byte| {
                sum.wrapping_mul(ACCUMULATOR_FACTOR)
                    .wrapping_add(u64::from(*byte))
            })
        }};
    }
    let result = match FIELD.load(Ordering::Relaxed) {
        0 => encode!(p192be),
        1 => encode!(p192le),
        2 => encode!(p224be),
        3 => encode!(p224le),
        4 => encode!(p256be),
        5 => encode!(p256le),
        6 => encode!(p320be),
        7 => encode!(p320le),
        8 => encode!(p384be),
        9 => encode!(p384le),
        10 => encode!(p521be),
        11 => encode!(p521le),
        _ => INVALID_RESULT,
    };
    dirty_canary(*seed);
    result
}

#[unsafe(no_mangle)]
pub extern "C" fn stack_check_control() -> u64 {
    serialize_input(false)
}

#[derive(Debug)]
enum ProbeFailure {
    Expected,
}

macro_rules! boundaries {
    ($normal:ident, $error:ident, $unwind:ident, $guard:ident) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $normal() -> u64 {
            crypto_core::$guard(|| serialize_input(false))
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn $error() -> u64 {
            let result: Result<(), ProbeFailure> = crypto_core::$guard(|| {
                let _digest = serialize_input(false);
                Err(ProbeFailure::Expected)
            });
            match result {
                Err(ProbeFailure::Expected) => ERROR_RESULT,
                Ok(()) => INVALID_RESULT,
            }
        }

        #[cfg(all(not(target_arch = "wasm32"), panic = "unwind"))]
        #[unsafe(no_mangle)]
        pub extern "C" fn $unwind() -> u64 {
            let result = std::panic::catch_unwind(|| {
                crypto_core::$guard(|| serialize_input(true));
            });
            match result {
                Err(payload) if payload.is::<ProbeUnwind>() => UNWIND_RESULT,
                _ => INVALID_RESULT,
            }
        }
    };
}

boundaries!(
    stack_check_small,
    stack_check_small_error,
    stack_check_small_unwind,
    with_sensitive_stack
);
boundaries!(
    stack_check_large,
    stack_check_large_error,
    stack_check_large_unwind,
    with_sensitive_large_stack
);

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn binding_probe(value: u32) -> u32 {
    value
}
