// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Command-line entry point for the optional native provider build.

#[cfg(not(target_arch = "wasm32"))]
mod build_provider;
mod error;
#[cfg(not(target_arch = "wasm32"))]
mod parse_arguments;

use error::ProviderBuildError;

#[cfg(not(target_arch = "wasm32"))]
fn main() -> Result<(), ProviderBuildError> {
    let build = parse_arguments::parse(std::env::args_os().skip(1))?;
    build_provider::build(&build)
}

// The build tool must compile alongside WASM workspace targets, which
// cannot spawn the host compiler.
#[cfg(target_arch = "wasm32")]
fn main() -> Result<(), ProviderBuildError> {
    Err(ProviderBuildError::UnsupportedHost)
}
