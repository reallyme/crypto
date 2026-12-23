# Release Notes

## 0.6.1

- Native public-key conversion now rejects overlapping input and output
  buffers before parsing the key, including when the input is malformed.
- The minimum supported Codec version is 0.5.2. Compatible 0.5.x patch
  releases remain supported.

## 0.6.0

- Rust protobuf bindings use `reallyme-buffa` 0.1.5. The generated
  `v1::__buffa::register_types` helper for Protobuf JSON `Any` registration
  is no longer exported.

- Swift, Kotlin and TypeScript callers use `ReallyMeCrypto.authenticate` and
  `ReallyMeCrypto.verifyMac` with an explicit MAC algorithm. The per-hash
  HMAC and HKDF entry points have been removed. For HKDF, use
  `ReallyMeCrypto.deriveHkdf` with the requested hash.
- Android key limits are available on `ReallyMeAndroidKeyLimits`. Existing
  Android Keystore handles retain their version, purpose and security codes.

- C and WASM callers select SLH-DSA-SHA2-128s through the same protobuf suite
  argument as all other SLH-DSA variants. The fixed-suite exports
  have been removed. C public-key encoding and decoding now take the suite
  as their first argument. Swift callers use `deriveSlhDsaKeyPair` with the
  chosen signature algorithm.

- Rust operation families, HPKE support states, HKDF hashes and domain
  purposes, PBKDF2 PRFs and explicit ECDSA hashes use their protobuf
  discriminants. Use the typed conversions instead of relying on declaration
  order. The unused FFI Rust helpers `KeypairBuffers` and `IntoKeypairResult`
  have been removed.

- Rust P-256 Secure Enclave ECDH handles now use the Swift wire prefix
  `SE:`. Re-encode stored Rust handles from their original application tags.
  The previous literal `U0U6` prefix is no longer recognized.

- Requires Codec 0.5.1 or a compatible patch release across all platforms.
- Borrow generated AES keys, ML-KEM and ML-DSA seeds and generic random
  bytes with `as_bytes()`. The consuming `into_bytes()` methods no longer
  expose unmanaged copies. `RandomBytesRequest::fill` clears partial writes
  on provider failure.
- Use the dispatch registry for signing, key agreement and encapsulation.
  The underlying algorithm adapters and traits are now private.
- Generate native borrowed operation requests from the protobuf contracts.
  Keys and HPKE contexts remain caller-owned.
- Generate JWK projections for Rust, Swift, Kotlin and TypeScript. Reject
  mixed key families before serializing public keys.
- Rust `PublicKeyToJwkInputs` and `MultikeyToJwkInputs` now borrow key data.
  Keep the protobuf request alive until conversion finishes.
- Convert protobuf options directly with `JwkOptions::try_from` in place of
  `ProtectedJwkOptions`. Rust JWK owners now clear fields on drop. Callers using
  struct update syntax must specify an explicit `kid` or construct default
  options and assign fields. Borrow fields or use `take` when transferring ownership.
- Rust policy, platform-key, ECDSA curve and encoding, Ed448 operation,
  RSA hash and DER encoding, and prime-group enums now use their protobuf
  numbers. C ABI selectors are unchanged.
  Migrate stored numeric IDs by variant name before upgrading. For example,
  AEAD seal changes from 0 to 100. Zero is reserved for unspecified values.

## 0.5.7

- Adds read-only P-256 capability queries for Swift Secure Enclave and Android
  Keystore. The result describes the operations implemented by the SDK and the
  capabilities reported by each hardware provider.
- Loads backend-only Rust dependencies through their corresponding Cargo features.

## 0.5.6

- Requires Codec 0.4.9 or a compatible patch release in Rust, Swift,
  Kotlin, Android and TypeScript.
- Updates the Rust Keccak implementation to 0.2.3.

## 0.5.5

- Updates RustCrypto ML-DSA to 0.1.3 to address a timing side channel in
  key generation and signing on Arm Cortex-M3.
- Updates RustCrypto ECDSA to 0.17.1 for the upstream P-521 prehash fix.
  For keys shared with other signing libraries, see RustCrypto's
  [key-rotation guidance](https://github.com/RustCrypto/signatures/blob/36a36a27b0ad8747b2dda4bc6716d522f9cf2f4e/ecdsa/README.md#warning-p-521-keys-used-with-prehash-signing-may-need-to-be-rotated).
- Updates RustCrypto hybrid-array to 0.4.16.

## 0.5.4

- Requires Codec 0.4.8 or a compatible patch release in Rust, Swift,
  Kotlin, Android and TypeScript.
- Replaces yanked Serde 1.0.229 packages with 1.0.230. Updates Rust
  ML-KEM, getrandom, crypto-bigint and the Poseidon2 backend.
- Updates SwiftProtobuf to 1.43.0, Noble curves and hashes to 2.5.0,
  and the Noble post-quantum conformance provider to 0.8.0.

## 0.5.3

- Accepts all 12 pure SLH-DSA parameter sets when importing Rust JWKs.
  Import checks the algorithm label, optional signature use, and canonical
  base64url encoding for the parameter set's public-key size.
- Updates SwiftProtobuf to 1.42.1, including stricter JSON decoding
  and fewer allocations when decoding chunked packed fields.
- Updates the Kotlin build tools to 2.5.0 with the published Kotlin SDKs
  continuing to use Kotlin stdlib 2.4.21, and updates the JVM and Android
  secp256k1 provider to 0.25.0.

## 0.5.2

- Updates SLH-DSA to RustCrypto's stable 0.2.0 release.
- Uses caret-compatible requirements for ReallyMe dependencies, including
  compatible Codec and Buffa updates.

## 0.5.1

- Supports Codec versions from 0.4.7 up to 0.5.0 (exclusive) in Rust,
  Swift, Kotlin, Android and npm.

## 0.5.0

- Adds standalone, byte-oriented SHAKE128 and SHAKE256 expansion through
  the protobuf operation API in Rust, Swift, Kotlin and WebAssembly. The
  operation accepts up to 1 MiB of output per request.
- Adds HKDF-SHA512 to the same API with 16, 24, 32, 48 and 64-byte outputs.
  Rust callers matching `HkdfSuite` exhaustively must handle `Sha2_512`.
  The existing protobuf algorithm and field numbers are preserved.
- Runs KMAC256 on RustCrypto cSHAKE with zeroizing state and preserves
  existing KMAC256 output and API behavior.
- Updates RustCrypto SHA-2 to 0.11.3.

## 0.4.8

- Supports all 12 pure FIPS 205 SLH-DSA parameter sets in Rust, Swift, Kotlin
  and WebAssembly. The existing SLH-DSA-SHA2-128s protobuf identifiers keep
  their wire values.

## 0.4.7

- Affected NIST and Brainpool operations clear a bounded region of retired
  backend stack storage and supported volatile native registers, including
  unwind cleanup. This supplements zeroizing owners.
- Coverage depends on the validated target, compiler and build profile. Live
  caller frames, heap copies, ABI-preserved registers, WASM host registers and
  process aborts remain outside that guarantee. The upstream serialization
  limitation remains; see the [mitigation and its limits](SECURITY.md#portable-brainpool).
- P-256 operations require 64 KiB of clearing space on native targets and
  192 KiB on WASM. Larger curves and NIST/ML-KEM hybrids require 192 KiB.
  Caller stacks also need room for live frames and backend execution.

## 0.4.6

- Updates Codec dependencies to 0.4.6 across Rust, Swift, Kotlin, Android and
  TypeScript.
- Updates build tools and patches vulnerable build dependencies. Gradle plugin
  classpaths are locked, and build-tool advisories block CI.
- Android now resolves Kotlin stdlib 2.4.21 through Codec. Kotlin 2.2 consumers
  need a newer compiler.

## 0.4.5

- Updates Codec dependencies to 0.4.5 across Rust, Swift, Kotlin, Android and
  TypeScript.

## 0.4.4

- Requires Rust 1.100.0 for Buffa 0.1.3. Generated owned views use
  non-cloneable clearing storage.
- Adds incremental SHA-256 and SHA3-256 for Rust only; there are no incremental
  Swift, Kotlin, TypeScript, C ABI or WASM entry points.
- Optional JWK `alg`, `use` and `kid` accept null as absent across SDKs.
- TypeScript accepts standard uncompressed P-curve verification keys.
- Kotlin HPKE, post-quantum operations and software P-curve ECDH require Rust
  JNI. Load the native provider first; there is no BouncyCastle fallback.
- Removes Kotlin's public deterministic encapsulation test helper.
- Requires canonical ECDSA DER and standard SEC1 encodings. Compact `0x05`
  and hybrid keys are rejected.

## 0.4.1

- Fixes Swift linking alongside CSecp256k1.

## 0.4.0

- Rust operations return canonical `CryptoErrorReason` values. SDK facades
  retain their typed errors. Preserves the published protobuf field numbers.
- Deprecated `generate_x25519_keypair` and `generate_secp256k1_keypair` now
  return `Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>`. Handle failures
  with `?` or an explicit match; `try_generate_*` remains preferred.

## 0.3.17

- Makes HPKE sender and receiver contexts `Send`; they remain non-`Sync`.
- Adds explicit P-256 message/digest signing APIs and `P256Sha256Digest`.
- Android builds require Android Gradle Plugin 9.5.1 and compile SDK 37;
  minimum API 26 and existing wire formats are unchanged.

## 0.3.15

- Updates `crypto-bigint` and `ctutils` for `RUSTSEC-2026-0387` and
  `RUSTSEC-2026-0385`. Refresh application Cargo lockfiles to select the fixes.

## 0.3.14

- Rejects Android Keystore P-256 keys missing a required purpose.

## 0.3.13

- Normalizes canonical P-256 DER or 64-byte `r || s` signatures to low-S.
  External biometric signing flows can normalize completed results explicitly.

## 0.3.11

- Swift FFI is a dynamic XCFramework. Applications integrating it directly
  must embed and sign it.

## 0.3.10

- Requires Swift 6.3+ and uses typed Swift throws.
- MAC verification in Swift, Kotlin and TypeScript returns no value on success
  and throws on failure. Replace boolean branching with typed error handling.
- Rejects noncanonical, low-order and non-prime-subgroup Ed25519 keys.
- Requires canonical X25519 field encodings in JWK/multikey identities;
  RFC 7748 agreement retains its input rules.
- HPKE derivation requires at least 32 bytes of caller-supplied high-entropy IKM.
- JWK import accepts matching optional metadata and `x-*` extensions while
  rejecting conflicting key use and private-key members.

## 0.3.7

- Offers project-owned code under MIT or Apache-2.0. Third-party licenses
  remain unchanged.

## 0.3.5

- Replaces yanked `chacha20` 0.10.1 with 0.10.2. Refresh application lockfiles.

## 0.3.3

- Restores HPKE HKDF-SHA384 (`0x0002`) for the three MLS draft-profile aliases.
  Versions 0.3.1 and 0.3.2 used SHAKE256, producing different traffic keys and
  ciphertexts. Upgrade all participants together.
- For legacy data, explicitly select `HPKE_MLKEM1024_SHAKE256_AES256GCM` or
  `HPKE_MLKEM1024P384_SHAKE256_AES256GCM` rather than an MLS alias.

## 0.3.0

- Structured callers use `operation_contract::process_operation_response` or
  SDK `processOperationResponse`. Secret-bearing requests are binary-only.
- Removes `messaging-dispatch`, no-op dispatch features, and the `constant_time`
  and `operation_response` forwarding modules. Select `messaging-primitives`,
  real algorithm features, `operations::constant_time` and `operation_contract`.
- AES-KW callers pass slices to `wrap_key*` and `unwrap_key*`; replace
  `AesKwKeyData::into_vec` with `into_zeroizing`.
- TypeScript KDF methods use family-specific selectors. Swift's development
  library loader requires an absolute path.

## 0.2.0

- The legacy `reallyme.codec.v1` protobuf/package surface moved to Codec.
  This is not a `reallyme.crypto.v1` wire break; the old package is retired.
