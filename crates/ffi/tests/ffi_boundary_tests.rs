// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs)]
#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn ffi_manifest_uses_the_facade_instead_of_primitive_dependencies() {
    let manifest = include_str!("../Cargo.toml");
    let forbidden_dependencies = [
        "crypto-argon2id =",
        "crypto-csprng =",
        "crypto-ed25519 =",
        "crypto-hkdf =",
        "crypto-hpke =",
        "crypto-kmac =",
        "crypto-ml-dsa-",
        "crypto-ml-kem-",
        "crypto-p256 =",
        "crypto-p384 =",
        "crypto-p521 =",
        "crypto-pbkdf2 =",
        "crypto-rsa =",
        "crypto-secp256k1 =",
        "crypto-slh-dsa =",
        "crypto-x25519 =",
        "crypto-x-wing =",
    ];

    assert!(manifest.contains("reallyme-crypto ="));
    for dependency in forbidden_dependencies {
        assert!(
            !manifest.contains(dependency),
            "FFI must reach primitive implementations through reallyme-crypto, not {dependency}"
        );
    }
}

#[test]
fn primary_kotlin_operation_bridge_calls_the_rust_operation_boundary_once() {
    let source = include_str!("../src/kotlin_proto.rs");
    let primary_start = source
        .find("fn process_operation_response<'local>")
        .expect("primary Kotlin operation bridge should exist");
    let primary_bridge = &source[primary_start..];

    assert!(source.contains("reallyme_crypto::operation_contract"));
    assert!(!source.contains("process_proto_envelope"));
    assert!(primary_bridge.contains("let output = process(request.as_slice())"));
    assert!(!primary_bridge.contains("process_output("));
    assert!(!primary_bridge.contains("rm_crypto_process_"));
}

#[test]
fn variable_length_csprng_commits_output_only_after_successful_fill() {
    let generated = include_str!("../src/gen/csprng.rs");
    let entry = generated
        .find("pub unsafe extern \"C\" fn rm_crypto_csprng_generate_bytes")
        .expect("variable-length CSPRNG export should exist");
    let export = exported_function_body(generated, entry).expect("balanced CSPRNG entry point");
    assert!(export.contains("crate::guard::ffi_guard"));
    assert!(export.contains("crate::csprng::generate_bytes((output_out, output_out_len))"));
    let source = include_str!("../src/csprng.rs");
    let start = source
        .find("unsafe fn generate_bytes(")
        .expect("variable-length CSPRNG implementation should exist");
    let body = exported_function_body(source, start)
        .expect("variable-length CSPRNG export should have balanced braces");
    let fill = body
        .find("operations::random::fill_bytes")
        .expect("CSPRNG export should fill through the operation layer");
    let commit = body
        .rfind("write_fixed(output_out")
        .expect("CSPRNG export should commit through the pointer helper");

    assert!(body.contains("Zeroizing::new(Vec::new())"));
    assert!(body.contains("try_reserve_exact(output_out_len)"));
    assert!(
        fill < commit,
        "caller output must be committed only after RNG success"
    );
    assert!(!body.contains("fill_bytes(output"));
}

#[test]
fn kotlin_byte_arrays_are_bounded_before_native_copy() {
    let aead = include_str!("../src/kotlin_aead.rs");
    let argon2id = include_str!("../src/kotlin_argon2id.rs");

    assert!(aead.contains("MAX_JNI_BYTE_INPUT_LENGTH"));
    assert!(aead.contains("let key_len = match key.len(env)"));
    assert!(aead.contains("let plaintext_len = match plaintext.len(env)"));
    assert!(aead.contains("let ciphertext_len = match ciphertext.len(env)"));
    assert!(
        aead.find("plaintext.len(env)")
            .expect("plaintext length preflight should exist")
            < aead
                .find("convert_byte_array(&plaintext)")
                .expect("plaintext copy should exist")
    );
    assert!(
        aead.find("ciphertext.len(env)")
            .expect("ciphertext length preflight should exist")
            < aead
                .find("convert_byte_array(&ciphertext)")
                .expect("ciphertext copy should exist")
    );

    assert!(argon2id.contains("ARGON2ID_SECRET_MAX_LENGTH"));
    assert!(
        argon2id
            .find("secret.len(env)")
            .expect("secret length preflight should exist")
            < argon2id
                .find("convert_byte_array(&secret)")
                .expect("secret copy should exist")
    );
    assert!(
        argon2id
            .find("salt.len(env)")
            .expect("salt length preflight should exist")
            < argon2id
                .find("convert_byte_array(&salt)")
                .expect("salt copy should exist")
    );
}

#[test]
fn raw_slice_construction_stays_in_pointer_module() {
    for source_path in ffi_source_files() {
        if source_path.file_name().and_then(|name| name.to_str()) == Some("pointer.rs") {
            continue;
        }
        if source_path.file_name().and_then(|name| name.to_str()) == Some("pointer_tests.rs") {
            // These tests deliberately construct aliased ranges. They must
            // remain a test-only child of the pointer validation module.
            assert!(include_str!("../src/pointer.rs")
                .contains("#[cfg(test)]\n#[path = \"pointer_tests.rs\"]\nmod tests;"));
            continue;
        }

        let source = fs::read_to_string(&source_path).expect("source file should be readable");
        assert!(
            !source.contains("from_raw_parts"),
            "{} must use pointer.rs for raw pointer/length validation",
            source_path.display()
        );
        assert!(
            !source.contains("from_raw_parts_mut"),
            "{} must use pointer.rs for raw pointer/length validation",
            source_path.display()
        );
    }
}

#[test]
fn raw_null_pointer_checks_stay_in_pointer_module() {
    for source_path in ffi_source_files() {
        if source_path.file_name().and_then(|name| name.to_str()) == Some("pointer.rs") {
            continue;
        }

        let mut source = fs::read_to_string(&source_path).expect("source file should be readable");
        // JNI's safe array handles have a null state independent of C
        // pointer/length validation. Permit only these typed handle checks.
        let managed_handle = match source_path.file_name().and_then(|name| name.to_str()) {
            Some("kotlin_post_quantum.rs")
                if source_path.ends_with("gen/kotlin_post_quantum.rs") =>
            {
                Some(("secret_key", "secret_key: JByteArray<'local>"))
            }
            Some("kotlin_protocol_support.rs") => Some(("value", "value: &JByteArray<'_>")),
            _ => None,
        };
        if let Some((name, declaration)) = managed_handle {
            assert!(source.contains(declaration));
            assert!(!source.contains("*const "));
            assert!(!source.contains("*mut "));
            source = source.replace(&format!("{name}.is_null()"), "managed_array_is_null");
        }
        assert!(
            !source.contains(".is_null()"),
            "{} must use pointer.rs for raw pointer validation",
            source_path.display()
        );
    }
}

#[test]
fn exported_ffi_symbols_route_through_panic_guard() {
    for source_path in ffi_source_files() {
        let source = fs::read_to_string(&source_path).expect("source file should be readable");
        let mut search_from = 0_usize;

        while let Some(relative_start) = source[search_from..].find(EXTERN_EXPORT_PREFIX) {
            let start = search_from
                .checked_add(relative_start)
                .expect("search offset should not overflow");
            let body = exported_function_body(&source, start)
                .expect("exported function body should have balanced braces");
            assert!(
                body.contains("ffi_guard(||"),
                "{} export at byte {} must route through ffi_guard",
                source_path.display(),
                start
            );
            search_from = start
                .checked_add(body.len())
                .expect("search offset should not overflow");
        }
    }
}

#[test]
fn exported_jni_symbols_have_a_panic_boundary() {
    const JNI_EXPORT_PREFIX: &str = "pub extern \"system\" fn";
    // Include the shared Rust protocol adapters and conformance-only exports.
    const EXPECTED_JNI_EXPORTS: usize = 24;
    let mut inspected = 0_usize;

    for source_path in ffi_source_files() {
        let Some(source) = jni_module_source(&source_path) else {
            continue;
        };
        let mut search_from = 0_usize;
        while let Some(relative_start) = source[search_from..].find(JNI_EXPORT_PREFIX) {
            let start = search_from
                .checked_add(relative_start)
                .expect("search offset should not overflow");
            let declaration_start = start
                .checked_add(JNI_EXPORT_PREFIX.len())
                .expect("JNI export declaration offset should not overflow");
            let declaration = &source[declaration_start..];
            let name = declaration
                .split(['<', '('])
                .next()
                .expect("JNI export should have a name")
                .trim();
            let body = exported_function_body(&source, start)
                .expect("JNI export body should have balanced braces");

            let guarded = if name.ends_with("_probeNative") {
                // A constant symbol probe has no fallible work or unwind path.
                body.trim() == PROBE_BODY
            } else if routes_through_protocol_guard(&source, body) {
                true
            } else if name.ends_with("_processOperationResponseNative")
                || name.ends_with("_processOperationResponseJsonNative")
            {
                let helper_start = source
                    .find("fn process_operation_response<'local>(")
                    .expect("JNI operation helper should exist");
                let helper = exported_function_body(&source, helper_start)
                    .expect("JNI operation helper body should have balanced braces");
                body.contains("process_operation_response(") && helper.contains("env.with_env(")
            } else if name.ends_with("SealNative") || name.ends_with("OpenNative") {
                let helper_name = if name.ends_with("SealNative") {
                    "seal_native"
                } else {
                    "open_native"
                };
                let helper_declaration = format!("fn {helper_name}<'local>(");
                let helper_start = source
                    .find(&helper_declaration)
                    .expect("JNI AEAD helper should exist");
                let helper = exported_function_body(&source, helper_start)
                    .expect("JNI AEAD helper body should have balanced braces");
                body.contains(&format!("{helper_name}(")) && helper.contains("env.with_env(")
            } else {
                body.contains("env.with_env(")
            };
            assert!(
                guarded,
                "{} JNI export {name} must have a panic boundary",
                source_path.display()
            );
            inspected = inspected
                .checked_add(1)
                .expect("JNI export count should not overflow");
            search_from = start
                .checked_add(body.len())
                .expect("search offset should not overflow");
        }
    }
    assert_eq!(inspected, EXPECTED_JNI_EXPORTS);
}

#[test]
fn exported_jni_symbols_route_through_the_jni_panic_boundary() {
    for source_path in ffi_source_files() {
        let Some(source) = jni_module_source(&source_path) else {
            continue;
        };
        let mut search_from = 0_usize;
        while let Some(relative_start) = source[search_from..].find(JNI_EXPORT_PREFIX) {
            let start = search_from
                .checked_add(relative_start)
                .expect("search offset should not overflow");
            let body = exported_function_body(&source, start)
                .expect("JNI export body should have balanced braces");
            let routes_through_guard = body.contains("env.with_env(")
                || routes_through_protocol_guard(&source, body)
                || ["seal_native", "open_native", "process_operation_response"]
                    .iter()
                    .any(|helper| {
                        body.contains(&format!("{helper}("))
                            && source
                                .find(&format!("fn {helper}<"))
                                .and_then(|helper_start| {
                                    exported_function_body(&source, helper_start)
                                })
                                .is_some_and(|helper_body| helper_body.contains("env.with_env("))
                    });
            let is_infallible_probe = source[start..].starts_with(
                "pub extern \"system\" fn Java_me_really_crypto_ReallyMeRustNativeProvider_probeNative",
            ) && body.trim() == PROBE_BODY;
            assert!(
                routes_through_guard || is_infallible_probe,
                "{} JNI export at byte {} must use the JNI panic boundary",
                source_path.display(),
                start
            );
            search_from = start
                .checked_add(body.len())
                .expect("search offset should not overflow");
        }
    }
}

#[test]
fn protocol_guard_must_wrap_the_entire_export() {
    let source = "use crate::kotlin_protocol_support::{input, pair, run};";
    assert!(routes_through_protocol_guard(
        source,
        "{ run(env, project, |env| operation(env)) }"
    ));
    assert!(!routes_through_protocol_guard(
        source,
        "{ operation(); run(env, project, |env| operation(env)) }"
    ));
    assert!(!routes_through_protocol_guard(
        "fn run() {}",
        "{ run(env, project, |env| operation(env)) }"
    ));
}

#[test]
fn release_packaging_requires_the_unwind_capable_profile() {
    let workspace_manifest = include_str!("../../../Cargo.toml");
    let ffi_manifest = include_str!("../Cargo.toml");
    let ffi_root = include_str!("../src/lib.rs");
    let kotlin_script = include_str!("../../../scripts/build_kotlin_native_resource.sh");
    let android_script = include_str!("../../../scripts/build_android_native_resources.sh");
    let swift_script = include_str!("../../../scripts/build_swift_xcframework.sh");

    assert!(workspace_manifest.contains("[profile.release-ffi]"));
    assert!(workspace_manifest.contains("panic = \"unwind\""));
    assert!(!ffi_manifest.contains("require-unwind"));
    assert!(ffi_root.contains("#[cfg(not(panic = \"unwind\"))]"));

    for script in [kotlin_script, android_script, swift_script] {
        assert!(script.contains("--profile release-ffi"));
        assert!(!script.contains("-C panic=unwind"));
        assert!(script.contains("unset CARGO_ENCODED_RUSTFLAGS"));
    }
}

#[test]
fn exported_c_abi_functions_do_not_call_other_c_abi_exports() {
    for source_path in ffi_source_files() {
        let source = fs::read_to_string(&source_path).expect("source file should be readable");
        let mut search_from = 0_usize;

        while let Some(relative_start) = source[search_from..].find(EXTERN_EXPORT_PREFIX) {
            let start = search_from
                .checked_add(relative_start)
                .expect("search offset should not overflow");
            let body = exported_function_body(&source, start)
                .expect("exported function body should have balanced braces");
            assert!(
                !body.contains("rm_crypto_"),
                "{} export at byte {} must call the operation layer, not another C ABI export",
                source_path.display(),
                start
            );
            search_from = start
                .checked_add(body.len())
                .expect("search offset should not overflow");
        }
    }
}

#[test]
fn header_declares_every_exported_ffi_symbol() {
    let header = include_str!("../abi/reallyme_crypto_ffi.h");
    let conformance_only_symbols = [
        "rm_crypto_ml_kem_512_encapsulate_derand",
        "rm_crypto_ml_kem_768_encapsulate_derand",
        "rm_crypto_ml_kem_1024_encapsulate_derand",
        "rm_crypto_x_wing_768_encapsulate_derand",
    ];

    for source_path in ffi_source_files() {
        let source = fs::read_to_string(&source_path).expect("source file should be readable");
        for symbol in exported_ffi_symbol_names(&source) {
            if conformance_only_symbols.contains(&symbol) {
                assert!(
                    source.contains(&format!(
                        "#[cfg(feature = \"test-vectors\")]\npub unsafe extern \"C\" fn {symbol}"
                    )),
                    "conformance-only symbol {symbol} must remain feature-gated"
                );
                assert!(
                    !header.contains(symbol),
                    "release header must not declare conformance-only symbol {symbol}"
                );
                continue;
            }
            assert!(
                header.contains(symbol),
                "header is missing exported FFI symbol {symbol} from {}",
                source_path.display()
            );
        }
    }
}

const EXTERN_EXPORT_PREFIX: &str = "pub unsafe extern \"C\" fn";
const PROBE_BODY: &str =
    "{\n    crypto_core::contract_constants::kotlin_transport::KOTLIN_RESULT_ABI_VERSION\n}";
const JNI_EXPORT_PREFIX: &str = "pub extern \"system\" fn Java_";

fn routes_through_protocol_guard(source: &str, body: &str) -> bool {
    let support = include_str!("../src/kotlin_protocol_support.rs");
    let start = support
        .find("pub(super) fn run<'local>(")
        .expect("shared JNI protocol guard should exist");
    let guard = exported_function_body(support, start)
        .expect("shared JNI protocol guard should have balanced braces");
    source.contains("use crate::kotlin_protocol_support::{")
        && !source.contains("fn run")
        && body
            .strip_prefix('{')
            .is_some_and(|operation| operation.trim_start().starts_with("run(env,"))
        && guard.contains("env.with_env(")
        && guard.contains("Outcome::Panic(_)")
}

// A generated JNI export uses its including module's imports and helpers.
// Resolve only the matching direct include, so an unrelated guarded function
// in another file cannot satisfy the export's panic-boundary obligation.
fn jni_module_source(path: &Path) -> Option<String> {
    let source = fs::read_to_string(path).expect("read JNI source");
    let generated = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/gen");
    if path.parent() != Some(generated.as_path()) {
        // Inspect a split module exactly once at its generated source.
        let peer = generated.join(path.file_name().expect("source name"));
        if path.parent() == generated.parent()
            && peer.is_file()
            && fs::read_to_string(peer)
                .expect("read bindings")
                .contains(JNI_EXPORT_PREFIX)
        {
            return None;
        }
        return Some(source);
    }
    if !source.contains(JNI_EXPORT_PREFIX) {
        return Some(source);
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .expect("JNI filename");
    let owner = generated.parent().expect("FFI source").join(name);
    let module = fs::read_to_string(owner).expect("read JNI module");
    let include = format!("include!(\"gen/{name}\");");
    assert_eq!(module.matches(&include).count(), 1, "{name}");
    Some(module.replace(&include, &source))
}

fn ffi_source_files() -> Vec<PathBuf> {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rust_source_files(&src_dir, &mut files);
    files.sort();
    files
}

fn collect_rust_source_files(directory: &Path, files: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(directory).expect("ffi source directory should be readable");
    for entry in entries {
        let path = entry.expect("directory entry should be readable").path();
        if path.is_dir() {
            collect_rust_source_files(&path, files);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            files.push(path);
        }
    }
}

fn exported_function_body(source: &str, function_start: usize) -> Option<&str> {
    let body_start_relative = source[function_start..]
        .find('{')
        .expect("exported function should have a body");
    let body_start = function_start
        .checked_add(body_start_relative)
        .expect("body start should not overflow");
    let mut depth = 0_usize;

    for (relative_index, character) in source[body_start..].char_indices() {
        match character {
            '{' => {
                depth = depth
                    .checked_add(1)
                    .expect("brace depth should not overflow");
            }
            '}' => {
                depth = depth
                    .checked_sub(1)
                    .expect("brace depth should not underflow");
                if depth == 0 {
                    let body_end = body_start
                        .checked_add(relative_index)
                        .and_then(|value| value.checked_add(character.len_utf8()))
                        .expect("body end should not overflow");
                    return Some(&source[body_start..body_end]);
                }
            }
            _ => {}
        }
    }

    None
}

fn exported_ffi_symbol_names(source: &str) -> Vec<&str> {
    let mut symbols = Vec::new();
    let mut search_from = 0_usize;

    while let Some(relative_start) = source[search_from..].find("rm_crypto_") {
        let start = search_from
            .checked_add(relative_start)
            .expect("search offset should not overflow");
        let name_end_relative = source[start..]
            .find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
            .unwrap_or(source.len() - start);
        let name_end = start
            .checked_add(name_end_relative)
            .expect("name end should not overflow");
        let symbol = &source[start..name_end];
        if !symbols.contains(&symbol) {
            symbols.push(symbol);
        }
        search_from = name_end;
    }

    symbols
}
