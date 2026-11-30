// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs)]
#![cfg(any(feature = "native", feature = "wasm"))]

use cshake::CShake256;
use zeroize::ZeroizeOnDrop;

#[test]
fn cshake_backend_requires_drop_cleanup() {
    // The backend also gates its reader's clearing destructor on this feature.
    fn require_zeroizing_state<T: ZeroizeOnDrop>(_: &T) {}
    require_zeroizing_state(&CShake256::new_with_function_name(b"KMAC", b""));
}
