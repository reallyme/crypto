// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::parameters;

include!("../gen/operations/prime_group.rs");

pub(super) struct Domain {
    pub p: &'static [u8],
    pub q: &'static [u8],
    pub generator: &'static [u8],
    pub coefficients: Option<(&'static [u8], &'static [u8])>,
}
