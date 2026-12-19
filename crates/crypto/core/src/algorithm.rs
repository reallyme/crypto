// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[path = "key_wrap.rs"]
mod key_wrap;

pub use key_wrap::KeyWrapAlgorithm;

include!("gen/algorithm.rs");
