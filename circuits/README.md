# Circuits — Halo2 tag_log

Production circuit: `tag == Poseidon2(k, counter)` + `commitment == Poseidon(value, rho, r)`

Frontier 1621 MerklePath unchanged — tag is off-tree index.

Placeholder: real Halo2 integration uses `halo2_proofs` + `poseidon` crate.
Spec in `docs/03-spec-tag-derivation.md`.

To audit: `cargo test --features halo2` (future).
