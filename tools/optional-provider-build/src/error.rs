// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed build-tool errors without paths or subprocess diagnostics.
#[derive(Debug, Error, PartialEq, Eq)]
pub(super) enum ProviderBuildError {
    #[cfg(not(target_arch = "wasm32"))]
    /// Arguments do not match the documented interface.
    #[error("invalid provider build arguments")]
    InvalidArguments,
    #[cfg(not(target_arch = "wasm32"))]
    /// The target is outside the supported build set.
    #[error("unsupported provider build target")]
    UnsupportedTarget,
    /// The host cannot run this build tool.
    #[error("unsupported provider build host")]
    UnsupportedHost,
    #[cfg(not(target_arch = "wasm32"))]
    /// The output path is unsuitable for the native build system.
    #[error("invalid provider output path")]
    InvalidOutputPath,
    #[cfg(not(target_arch = "wasm32"))]
    /// The source package differs from the reviewed pin.
    #[error("unexpected provider source version")]
    SourceVersionMismatch,
    #[cfg(not(target_arch = "wasm32"))]
    /// Native compilation failed.
    #[error("native provider build failed")]
    BuildFailed,
    #[cfg(not(target_arch = "wasm32"))]
    /// The build record could not be written.
    #[error("provider build record failed")]
    RecordFailed,
}
