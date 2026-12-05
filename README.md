<div align="center">

# ReallyMe Crypto

**Cross-platform cryptography**

[![CI](https://github.com/reallyme/crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/reallyme/crypto/actions/workflows/ci.yml)
[![reallyme-crypto](https://img.shields.io/crates/v/reallyme-crypto?label=reallyme-crypto&color=2563eb)](https://crates.io/crates/reallyme-crypto)
[![npm](https://img.shields.io/npm/v/@reallyme/crypto?label=npm&color=2563eb)](https://www.npmjs.com/package/@reallyme/crypto)
[![Maven Central](https://img.shields.io/maven-central/v/me.really/crypto?label=maven)](https://central.sonatype.com/artifact/me.really/crypto)
[![Security Policy](https://img.shields.io/badge/security-policy-0f766e)](SECURITY.md)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

</div>

ReallyMe Crypto provides cross-platform cryptography for Rust, Swift,
Kotlin, Android, and TypeScript. It provides one typed operation contract,
explicit provider routing, and shared conformance evidence across server,
mobile, browser, and WASM environments.

The protobuf schema is the source of truth for executable structured requests,
responses, algorithm identifiers, and wire errors. Generated bindings feed a
single Rust operation boundary; native SDK facades provide ergonomic APIs over
the same semantics. `provider_manifest.json` fixes the provider selected for
each SDK lane, and positive and negative vectors prove the byte and failure
contract. Missing providers and unsupported algorithms fail closed.
The canonical contract is not mechanically generated from one language API.

## Why

Modern cryptography APIs differ across platforms. Algorithms are exposed
differently, key formats vary, providers have different capabilities, and error
behavior is inconsistent.

ReallyMe Crypto makes those differences explicit. Applications use consistent
algorithm identifiers, encodings, errors, and verification semantics wherever
a lane is supported. Provider selection is deterministic, verification fails
closed, and an unavailable route returns a typed error instead of switching
implementations.

## Packages

| Language | Package | Notes |
|---|---|---|
| Rust | `reallyme-crypto` | Umbrella crate for cryptographic APIs. |
| Swift | `ReallyMeCrypto` | Swift Package at the repository root, with native Apple providers and Rust C ABI routes where needed. |
| Kotlin/JVM | [`me.really:crypto`](https://central.sonatype.com/artifact/me.really/crypto) | JVM package with explicit JCA/JCE, BouncyCastle, and Rust-backed routes. |
| Android | `me.really:crypto-android` | Android AAR with `jniLibs` Rust provider packaging and the published `me.really:codec-android` dependency. |
| TypeScript | [`@reallyme/crypto`](https://www.npmjs.com/package/@reallyme/crypto) | npm package for Node, browsers, and WASM-backed primitives. |
| Protobuf | `reallyme/crypto/v1/crypto.proto` | Canonical structured operation, algorithm identifier, and typed wire-error contract. |

General-purpose encoding, serialization, and multiformat codec APIs live in
[`github.com/reallyme/codec`](https://github.com/reallyme/codec).

## Supported Algorithms

| Category | Algorithms |
|---|---|
| AEAD and key wrap | AES-128/192/256-GCM, AES-256-GCM-SIV, AES-128/192/256-KW, ChaCha20-Poly1305, XChaCha20-Poly1305 |
| Hash, MAC, and KDF | SHA-2, SHA-3, HMAC-SHA-256/384/512, HKDF-SHA256/384, KMAC256 KDF, JWA Concat KDF (ECDH-ES), PBKDF2-HMAC-SHA-256/512, Argon2id |
| Signatures | Ed25519, ECDSA P-256/P-384/P-521, secp256k1 ECDSA, BIP-340 Schnorr, RSA verification, ML-DSA-44/65/87, all 12 FIPS 205 SLH-DSA parameter sets |
| Key agreement and KEM | X25519, X448 (standalone Rust crate and HPKE component only), P-256/P-384/P-521/secp256k1 ECDH, ML-KEM-512/768/1024, X-Wing-768 |
| Protocols | HPKE |
| Key and wire envelopes | JWK and public-key multikey bindings used by the crypto facades |

P-256 includes strict low-S normalization for canonical DER signatures and
fixed-width 64-byte `r || s` signatures. The helper is intended for signatures
returned by HSMs and platform keystores; normalization does not replace
signature verification.

X-Wing-768 follows the IETF CFRG Internet-Draft
[`draft-connolly-cfrg-xwing-kem`](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/),
which defines a hybrid KEM built from X25519 and ML-KEM-768.

Availability varies by SDK lane. The exact provider and support map lives in
[provider_manifest.json](provider_manifest.json). For each language lane,
an algorithm is either handled by its declared provider
or rejected with a typed unsupported-algorithm error.

BN254 Poseidon2 byte hashing is available through the Rust
`reallyme-crypto-poseidon2` crate and the umbrella crate's `poseidon2` feature.
It uses the fixed byte sponge and 515-byte input bound of ReallyMe ZK's Noir
circuits. The [primitive documentation](crates/poseidon2/README.md) specifies
the encoding and reviewed vectors. This Rust-only primitive is outside the SDK
provider manifest until an SDK facade exposes it.

X448 is not an umbrella-crate or SDK-facade algorithm. It is available through
the standalone `reallyme-crypto-x448` Rust crate and as an internal HPKE KEM
component. It is therefore intentionally absent from the package provider
manifest and exact cross-language support map.

### HPKE Profiles

The cross-platform SDK facade exposes two RFC 9180 Base-mode profiles:

| Profile | KEM | KDF | AEAD | Swift | Kotlin/JVM and Android | TypeScript |
|---|---|---|---|---|---|---|
| `DHKEM-P256-HKDF-SHA256-HKDF-SHA256-AES-256-GCM` | DHKEM(P-256, HKDF-SHA256) | HKDF-SHA256 | AES-256-GCM | Rust C ABI provider | Rust JNI provider | Rust WASM provider |
| `DHKEM-X25519-HKDF-SHA256-HKDF-SHA256-CHACHA20-POLY1305` | DHKEM(X25519, HKDF-SHA256) | HKDF-SHA256 | ChaCha20-Poly1305 | Rust C ABI provider | Rust JNI provider | Rust WASM provider |

Swift requires an explicit Rust C ABI provider for these profiles. Missing or
unavailable providers fail closed. The Rust native operation contract also
supports reviewed classical, post-quantum, and hybrid HPKE components; see
[docs/protobuf.md](docs/protobuf.md#hpke-support) for the executable component
set and operation-level constraints.

The Rust HPKE surface includes split PSK sender setup for OpenMLS targeted
messages, arbitrary-length IKM key derivation through each KEM's registered
`DeriveKeyPair` construction, and named aliases for the MLS 192/256-bit
ML-KEM-1024 and MLKEM1024-P384 draft profiles. Live sender contexts remain
in-process, non-exportable state and are not exposed through protobuf or SDK
transport adapters. Contexts from the standalone `reallyme-crypto-hpke` crate
and the Rust operation facade are `Send` for single-owner async handoff while
remaining non-`Sync`. Raw Rust derivation, operations, and serialized SDK
boundaries require at least 32 bytes of caller-owned high-entropy IKM.

Every provider route must implement identical input validation and
normalization, output encodings, typed failure semantics, and edge-case
behavior. Security-sensitive composition, canonical serialization,
deterministic signatures, post-quantum primitives, memory-hard KDFs, and
provider-ambiguous algorithms default to the ReallyMe Rust implementation
through FFI, JNI, or WASM unless a native route is explicitly proven equivalent.

SDK facades expose RSA verification for historical X.509 and eMRTD PKI
interoperability. The [Rust RSA crate](crates/rsa/README.md) also supports
imported RS256 signing keys. RSA encryption and decryption are not exposed.

## Install

### Rust

```sh
cargo add 'reallyme-crypto@^0.5.3' --features native,dispatch,ed25519
```

Development and CI use Rust `1.100.1`, including its matching Cargo, Clippy and
rustfmt components.

The Rust crates require Rust `1.100.0` or newer. Buffa 0.1.3 requires
this compiler version.

When default features are disabled, enable one backend lane and each algorithm
surface your crate calls:

```toml
reallyme-crypto = { version = "^0.5.3", default-features = false, features = [
  "native",
  "ed25519",
  "p256",
  "secp256k1",
  "sha2",
] }
```

Messaging-focused consumers can use the narrow primitive bundle instead of the
default feature set:

```toml
reallyme-crypto = { version = "^0.5.3", default-features = false, features = [
  "native",
  "messaging-primitives",
] }
```

`messaging-primitives` enables only ChaCha20-Poly1305/XChaCha20-Poly1305,
HKDF, HMAC, ML-KEM-768, SHA-2, and X25519. The ML-KEM-768 and X25519 algorithm
features require the typed router, so this bundle also enables `dispatch`; it
does not enable `signer`.

OpenMLS adapters can select the narrow HPKE profile without enabling the full
HPKE compatibility surface:

```toml
reallyme-crypto = { version = "^0.5.3", default-features = false, features = [
  "native",
  "hpke-openmls",
] }
```

`hpke-openmls` enables ML-KEM-768, ML-KEM-1024, ML-KEM-1024/P-384, X-Wing,
HKDF-SHA256, HKDF-SHA384, AES-256-GCM, and ChaCha20-Poly1305. It does not
enable the SHAKE256 HPKE KDF or unrelated HPKE KEMs. Direct
`reallyme-crypto-hpke` consumers can compose its granular `kem-*`, `kdf-*`, and
`aead-*` features when an even narrower profile is required.

The Rust HPKE surface exposes the official ciphersuite names from
[Post-Quantum and Post-Quantum/Traditional Hybrid Ciphersuites for MLS](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/):

| Construction | Current IETF name |
|---|---|
| ML-KEM-768 + ML-DSA-65 | `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` |
| ML-KEM-1024 + ML-DSA-87 | `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` |
| ML-KEM-1024 + P-384 signature | `MLS_192_MLKEM1024_AES256GCM_SHA384_P384` |
| ML-KEM-1024 + P-384 hybrid KEM + P-384 signature | `MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384` |
| ML-KEM-768 + X25519 hybrid + Ed25519 | `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` |

Dispatch and signer surfaces are feature-gated by algorithm, so enabling the
router does not pull in unrelated primitives unless the matching algorithm
feature is also selected.

The `native` and `wasm` features select the Rust backend lane. They do not, by
themselves, enable every primitive. Algorithm features such as `ed25519`,
`p256`, or `sha2` enable the root modules and re-exports. This keeps
no-default consumers from pulling unused cryptography while still forwarding
the selected backend into every enabled primitive crate. The `wasm` lane is for
`wasm32` builds; host builds should use `native`.

The Rust source also provides the following protected Rust interfaces.

| Interface | Selection | Contract |
|---|---|---|
| `prime_groups::{PrimeGroup, GroupScalar, GroupElement}` | Opt-in `prime-groups` | Validated supplied-base operations over seven standard elliptic curves and three RFC 5114 domains, with protected scalars, elements and agreement outputs. |
| `rsa::rsa_public_representatives` / `crypto_rsa::rsa_public_representatives` | Root `rsa` feature or the RSA leaf | Explicit SPKI/PKCS#1 key encoding, exact modulus-width input, range checks and protected ordinary/complement results. |

Protocol strength policy, transcript construction and authentication checks
remain with callers. The raw RSA result does not establish signature validity,
trust or freshness. These interfaces expose borrowed bytes from clearing owners
and add no Swift, Kotlin or TypeScript facade routes. The documented
[memory ownership limits](docs/reader-primitive-compatibility.md#ownership-and-delivery-limits)
also apply, including the temporarily accepted upstream serialization limit.

Some Rust helper APIs are intentionally lane-scoped. P-256 raw scalar import is
available in both native and wasm lanes through
`p256::generate_p256_keypair_from_secret_key`; it validates an existing private
scalar and is not random key generation. The standalone
`reallyme-crypto-p256` crate exposes
`crypto_p256::sign_p256_sha256_message_low_s_der`; it hashes the original
message once with SHA-256 and returns deterministic canonical low-S DER. Verify
message signatures with
`crypto_p256::verify_p256_sha256_message_der_interoperable`, which accepts both
low-S and high-S representations for ES256 interoperability.

Keystore and protocol boundaries that already own SHA-256 hashing construct a
`crypto_p256::P256Sha256Digest`, then use
`crypto_p256::sign_p256_sha256_digest_low_s_der` and
`crypto_p256::verify_p256_sha256_digest_low_s_der`. The fixed-size, zeroizing
digest owner makes message-to-digest conversion explicit and prevents
accidental substitution; the verifier requires canonical low-S DER. The former
standalone-crate `sign_p256_der_prehash`, `verify_p256_der_prehash`,
`sign_p256_digest_der`, and `verify_p256_digest_der` names remain
behavior-compatible but are deprecated because their untyped byte slices do
not distinguish messages from digests. P-384 and P-521 ECDH are available in
both Rust lanes; the Swift, Kotlin, and TypeScript facades expose their
manifest-declared provider-backed P-384/P-521 ECDH surfaces.

For standalone X25519 and secp256k1 random key generation, prefer
`try_generate_x25519_keypair` and `try_generate_secp256k1_keypair`. These
return typed errors when operating-system entropy is unavailable. The legacy
infallible functions remain for compatibility; the dispatch API uses the
fallible path.

The Swift package also includes a P-256 ECDH Secure Enclave / Keychain API for
applications that need non-exportable private-key residency, such as JOSE/JWE
decryption with platform-held keys. That API uses explicit handles and is
separate from raw private-key bytes.

### Swift

```swift
.package(
    url: "https://github.com/reallyme/crypto",
    .upToNextMinor(from: "0.5.3")
)
```

```swift
.product(name: "ReallyMeCrypto", package: "crypto")
```

### Kotlin and Java

```kotlin
dependencies {
    implementation("me.really:crypto:[0.5.3,0.6.0)")
}
```

For Maven, use `[0.5.3,0.6.0)` in the dependency's `<version>` element.

### TypeScript

```sh
npm install '@reallyme/crypto@^0.5.3'
```

These ranges accept later 0.5.x releases. For reproducible application builds,
commit the resolved lockfile where available and refresh it to adopt a
compatible update.

## Quick Start

Rust:

```rust
use reallyme_crypto::Algorithm;
use reallyme_crypto::dispatch::{generate_keypair, sign, verify};

let (public_key, secret_key) = generate_keypair(Algorithm::Ed25519)?;
let signature = sign(Algorithm::Ed25519, &secret_key, b"message")?;
verify(Algorithm::Ed25519, &public_key, b"message", &signature)?;
# Ok::<(), reallyme_crypto::dispatch::AlgorithmError>(())
```

Swift:

```swift
import ReallyMeCrypto

let digest = try ReallyMeCrypto.hash(.sha2_256, Array("abc".utf8))
```

Kotlin:

```kotlin
import me.really.crypto.ReallyMeCrypto
import me.really.crypto.ReallyMeHashAlgorithm

val digest = ReallyMeCrypto.hash(ReallyMeHashAlgorithm.SHA2_256, "abc".toByteArray())
```

TypeScript:

```ts
import { ReallyMeCrypto } from "@reallyme/crypto";

const digest = ReallyMeCrypto.hash("SHA2-256", new TextEncoder().encode("abc"));
```

Signature verification fails closed: an invalid signature returns an error
rather than a boolean that can be accidentally ignored.

## Protobuf

The canonical structured wire contract lives at
[`crates/proto/proto/reallyme/crypto/v1/crypto.proto`](crates/proto/proto/reallyme/crypto/v1/crypto.proto).
Service, application, and storage protos can import it when they need the
structured operation boundary, stable algorithm identifiers, or typed errors.

ReallyMe Crypto uses raw bytes for single primitive outputs, protobuf bytes for
fixed multi-field boundary results, and strict proto-JSON for Connect JSON,
CLI, browser-adapter, and conformance boundaries that require JSON. Proto-JSON
is available for operation requests, but it is not a casual
JSON crypto facade. Executable secret-bearing requests must use binary
protobuf; their ProtoJSON selectors are rejected before value deserialization. JSON convenience shapes remain limited to public metadata such as
JWK/JWKS.

For example, a JSON-only client can express a SHA2-256 hash request as strict
proto-JSON:

```json
{
  "hash": {
    "algorithm": {
      "hash": "HASH_ALGORITHM_SHA2_256"
    },
    "input": "YWJj"
  }
}
```

See [docs/proto-json.md](docs/proto-json.md) for operation-family examples and
the security notes for secret-bearing JSON payloads.

Rust adapters can enable the `operation-response` feature and call
`reallyme_crypto::operation_contract::process_operation_response(request_bytes)`
with one encoded `CryptoOperationRequest`: serialized request bytes in, binary
`CryptoOperationResponse` bytes out, with either a generated
`CryptoOperationResult` or generated `CryptoError` outcome. The ProtoJSON
entrypoint accepts the generated JSON representation of the same request and
still returns binary protobuf. TypeScript exposes `processOperationResponse`
and `processOperationResponseJson`; Swift and Kotlin expose the same method
names on `ReallyMeCrypto`. Every structured adapter returns the generated
operation response directly. Native SDK methods remain the primary ergonomic
application API.

The generated proto adapters are available through:

| Language | Proto surface |
|---|---|
| Rust | `reallyme-crypto-proto` |
| Swift | `ReallyMeCryptoProto` and `ReallyMeCryptoProtoAdapters` |
| Kotlin | `me.really.crypto.v1` and `me.really.crypto.proto` |
| TypeScript | `@reallyme/crypto/proto` |

See [docs/protobuf.md](docs/protobuf.md) for the boundary rules and adapter
policy.

## Documentation

- [CONTRACT.md](CONTRACT.md) — the public package and wire contract.
- [docs/jwk.md](docs/jwk.md) — JWK and multikey encoding.
- [docs/protobuf.md](docs/protobuf.md) — structured operations, algorithm
  identifiers, typed wire errors, and boundary rules.
- [docs/proto-json.md](docs/proto-json.md) — strict proto-JSON request examples.
- [docs/conformance.md](docs/conformance.md) — running the conformance vectors.
- [docs/external-conformance-vectors.md](docs/external-conformance-vectors.md)
  — External conformance vectors from NIST ACVP, CCTV, Wycheproof, BIP-340, and
  RFC 8032, plus the optional audit workflow and formal-methods notes.
- [SECURITY.md](SECURITY.md) — vulnerability reporting and required safety precautions.

Formal verification is required for every CI candidate through the
[formal workflow](.github/workflows/formal-verification.yml). Package preflight
and publication require successful CI evidence for the release commit.

## Conformance

Shared vectors live in [vectors](vectors). The generator and platform verifiers
live in [crates/conformance](crates/conformance). External third-party vector
coverage is documented in
[External conformance vectors](docs/external-conformance-vectors.md).

The everyday all-feature Rust check is:

```sh
cargo nextest run --workspace --all-features
```

The release checks are documented in [docs/conformance.md](docs/conformance.md).

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.

Third-party components retain their own licenses and notices.

## Copyright And Trademarks

Copyright © 2026 by ReallyMe Technologies Limited.

ReallyMe® is a registered trademark of ReallyMe LLC.
