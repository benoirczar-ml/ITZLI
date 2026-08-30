# 02 — ITZLI Architecture: Tagging

## Principle: sender and receiver derive a shared secret off-chain

### Flow

```
Step 0 — keys (off-chain, once)
  receiver: (sk_r, pk_r = sk_r * G)
  sender:   (sk_s, pk_s = sk_s * G)

Step 1 — shared secret (ECDH, off-chain, per tx)
  shared_secret = ECDH(sk_s, pk_r) = ECDH(sk_r, pk_s) = sk_s * sk_r * G
  KDF: k = BLAKE2b(shared_secret || "ITZLI_TAG_KDF")

Step 2 — tag (off-chain, per note)
  tag = Poseidon2(k, nonce)   // nonce = random 128-bit, per note
  // Aztec: tag = Poseidon(secret, nonce), ITZLI uses Poseidon2 (Halo2-friendly)

Step 3 — send (on-chain, ink! log)
  enc_note = ChaCha20Poly1305(k, note_plaintext)
  store:  log = { tag, enc_note, commitment, pk_s_ephemeral? }
  // commitment = Halo2 Poseidon(value, rho, r) — unchanged

Step 4 — receive (off-chain, O(1))
  receiver computes same tag = Poseidon2(k, nonce) // knows k + nonce via ECDH? see note
  query(tag) -> [matching logs] // indexed in ink! Mapping<tag, Vec<Log>>
  trial-decrypt 1 note instead of N

Step 5 — PIR (optional, query privacy)
  batch query + mixnet / PIR to hide which tag you asked for
```

### Note: how does the receiver know the nonce?

Two options (ITZLI supports both):

1.  **Deterministic tag with counter:** sender and receiver share `nonce` via `k`? No — the receiver must know the tag preimage to compute the tag.
    - Aztec solution: `tag = Poseidon(shared_secret, index)` where `index` is a counter per shared secret (0, 1, 2, ...). Receiver iterates over a small window (10–20) — still O(1).
    - ITZLI default: **counter window = 16**. `tag = Poseidon2(k, counter)`. Sender takes the next counter, receiver scans a 16-tag window. 16 queries << 100k decryptions.

2.  **Nonce inside ciphertext:** `enc_note` contains the nonce, but the receiver needs the tag to find `enc_note` — circular. So (1) is correct.

We choose (1) — compatible with Aztec tagging V5.

### Components

| Crate | Role | Dependencies |
|---|---|---|
| `itzli-tag` | Pure cryptography: ECDH (Curve25519/Ristretto or BabyJubJub), Poseidon2, KDF, tag window | `ark-ff`, `poseidon2`, `blake2`, `no_std` |
| `itzli-ink` | ink! contract: `Mapping<Hash, Vec<Log>>` index, `emit_tagging_log(tag, enc_note, commitment)`, `get_logs_by_tag(tag)` | `ink! 5.x`, `scale` |
| `circuits` | Halo2 constraint for `tag = Poseidon2(k, counter)` in OrchardDomain — proves sender knows `k` without revealing it | `halo2_proofs`, `poseidon` |

### Invariants

- **No Halo2 commitment/nullifier change:** tag is an additional public log, not part of the nullifier circuit. Easier audit.
- **Tag unlinkability:** without `k`, the tag looks random (Poseidon RO). Observer cannot link tags of the same receiver (different counters).
- **Backward compatible:** old notes without a tag are still scanned O(n); new notes with a tag are O(1).

### ink! Storage Diagram

```rust
#[ink(storage)]
pub struct Itzli {
    /// tag -> list of (enc_note_hash, commitment)
    tag_index: Mapping<[u8; 32], Vec<NoteLog>>,
    /// optional: commitment tree root (delegated to Common pallet)
    root: Hash,
}
```

Query is a plain `Mapping::get(tag)` — Substrate trie, O(log n) storage, ~6ms per node read.

### Scaling

- 16 tag queries per sync vs 100k trial-decryptions = **~6,250x fewer crypto ops**.
- Benchmark target: **2s vs 2 min** at 100k notes (see 04-benchmark.md).

---

*Next: 03-spec-tag-derivation.md — exact Poseidon2 + ECDH spec.*
