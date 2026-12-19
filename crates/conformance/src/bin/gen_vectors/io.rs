// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn ensure_dir(dir: &Path) -> Result<(), VectorGenError> {
    fs::create_dir_all(dir).map_err(|_| VectorGenError::CreateVectorsDirectory)
}

fn write_json(path: &Path, value: &impl Fixture) -> Result<(), VectorGenError> {
    let mut bytes = value.fixture_bytes()?;
    bytes.push(b'\n');
    if std::env::args_os().nth(1).is_some_and(|argument| argument == "--check") {
        let existing = fs::read(path).map_err(|_| VectorGenError::FixtureMismatch)?;
        if existing != bytes {
            return Err(VectorGenError::FixtureMismatch);
        }
        return Ok(());
    }
    fs::write(path, bytes).map_err(|_| VectorGenError::WriteJson)
}

fn vectors_dir() -> Result<PathBuf, VectorGenError> {
    let conformance_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = conformance_dir
        .parent()
        .and_then(Path::parent)
        .ok_or(VectorGenError::VectorsDirectory)?;
    Ok(repo_root.join("vectors"))
}
