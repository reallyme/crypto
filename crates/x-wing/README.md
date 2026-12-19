# crypto-x-wing

X-Wing combines X25519 and ML-KEM-768 using
[`draft-connolly-cfrg-xwing-kem`](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/).

The private key is a 32-byte seed. The public key is the ML-KEM public key
followed by the X25519 public key. The ciphertext is the ML-KEM ciphertext
followed by the X25519 ephemeral public key.

Decapsulation follows the X-Wing draft combiner semantics and does not add a
separate X25519 contributory-behavior rejection for the ciphertext component.
Low-order X25519 ciphertext components therefore feed the combiner instead of
creating an additional decapsulation-failure oracle.

All secret outputs are returned in `Zeroizing<Vec<u8>>`.
Only the `test-vectors` feature exposes deterministic encapsulation. Leave it
disabled in production. Use randomized key generation for new keys and the
seed-based constructor only to reconstruct an existing key or replay a vector.
