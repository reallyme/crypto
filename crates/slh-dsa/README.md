# crypto-slh-dsa

SLH-DSA (FIPS 205) signature primitives for ReallyMe Crypto.

The primitive supports all 12 FIPS 205 parameter sets with SHA2 or SHAKE.
Choose `s` for smaller signatures or `f` for faster signing.
The signing API uses pure SLH-DSA with an empty context and deterministic signing.

The serialized secret key is the FIPS 205 `SK.seed || SK.prf || PK.seed ||
PK.root` form and is returned in a zeroizing owner. Callers that copy the secret
key across an FFI or package boundary are responsible for zeroizing their copy.

Backend feature lanes:

- `native`: RustCrypto `slh-dsa` implementation with zeroization enabled.
- `wasm`: the same package-owned RustCrypto implementation, with WASM-compatible
  entropy support.
