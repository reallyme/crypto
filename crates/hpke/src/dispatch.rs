// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compile-time dispatch for feature-selected HPKE components.

include!("gen/dispatch.rs");

#[cfg(kani)]
mod proof_tests;
