// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{fs, io::Write};

use crate::{parse_arguments::ProviderBuild, ProviderBuildError};

const SOURCE_PACKAGE_VERSION: &str = "400.0.3+4.0.4";

pub(super) fn build(request: &ProviderBuild) -> Result<(), ProviderBuildError> {
    if openssl_src::version() != SOURCE_PACKAGE_VERSION {
        return Err(ProviderBuildError::SourceVersionMismatch);
    }
    let host = match (std::env::consts::ARCH, std::env::consts::OS) {
        ("aarch64", "macos") => "aarch64-apple-darwin",
        ("x86_64", "macos") => "x86_64-apple-darwin",
        ("aarch64", "linux") => "aarch64-unknown-linux-gnu",
        ("x86_64", "linux") => "x86_64-unknown-linux-gnu",
        _ => return Err(ProviderBuildError::UnsupportedHost),
    };
    let artifacts = openssl_src::Build::new()
        .host(host)
        .target(request.target())
        .out_dir(request.output())
        .try_build()
        .map_err(|_| ProviderBuildError::BuildFailed)?;
    // openssl-src stages the configured prefix below its install directory.
    // Keep the build tool's OPENSSL_DIR layout stable for its callers.
    let install_dir = request.output().join("install");
    let lib_dir = install_dir.join("lib");
    fs::rename(artifacts.include_dir(), install_dir.join("include"))
        .map_err(|_| ProviderBuildError::BuildFailed)?;
    fs::rename(artifacts.lib_dir(), &lib_dir).map_err(|_| ProviderBuildError::BuildFailed)?;

    let record_path = lib_dir.join("provider-source.txt");
    let mut record = fs::File::create(record_path).map_err(|_| ProviderBuildError::RecordFailed)?;
    writeln!(record, "source-package={SOURCE_PACKAGE_VERSION}")
        .map_err(|_| ProviderBuildError::RecordFailed)?;
    record
        .write_all(b"target=")
        .map_err(|_| ProviderBuildError::RecordFailed)?;
    record
        .write_all(request.target().as_bytes())
        .map_err(|_| ProviderBuildError::RecordFailed)?;
    record
        .write_all(b"\n")
        .map_err(|_| ProviderBuildError::RecordFailed)?;
    Ok(())
}
