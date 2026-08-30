# 03 — Spec: Tag Derivation

## Goal: deterministic, Halo2-friendly, leakage-free

### 3.1 Curve and ECDH

- **Aleph Zero**: ed25519 / Curve25519 for accounts. Common shielded uses BabyJubJub / JubJub inside Halo2 (like Orchard).
- **ITZLI**: supports both, default **BabyJubJub** (Halo2-native) + fallback **Curve25519 Ristretto** for off-chain ink!.

```
sk_r ∈ Fr, pk_r = sk_r * G  (G = BabyJubJub base)
sk_s ∈ Fr, pk_s = sk_s * G
shared_point = sk_s * pk_r = sk_r * pk_s  ∈ BabyJubJub
shared_secret = shared_point.x  // or hash-to-field
```

KDF (domain separation is critical):

```
k = BLAKE2b-256("ITZLI_TAG_KDF_v1" || shared_point.x || shared_point.y || pk_r || pk_s)
k_field = k mod r  (r = BabyJubJub scalar field)
```

Why KDF: raw `shared_point.x` is biased; KDF gives uniform output + domain separation.

### 3.2 Tag = Poseidon2(k, counter)

Aztec: `tag = Poseidon(secret, nonce)` — ITZLI uses **Poseidon2** (Halo2-friendly, 2x faster, used in AlephBFT Halo2).

```
tag = Poseidon2([k_field, counter, 0])  // 0 = padding/domain, rate 3
tag_bytes = tag.to_le_bytes()  // 32 bytes, used as Mapping key
```

- `counter`: u64 per (sender, receiver) pair, starts at 0, increments per note.
- Receiver window: checks `counter ∈ [expected .. expected+15]`

**Why not a random nonce?** Receiver must know the preimage to compute the tag. A counter window solves it without extra communication.

### 3.3 Halo2 Constraint (OrchardDomain tag_log)

Sender proves in Halo2 that they know `k` and `counter` without revealing them:

```
circuit TagLog {
    private inputs: k_field, counter, r, rho, value
    public inputs: tag, commitment
    constraints:
        tag == Poseidon2(k_field, counter)
        commitment == Poseidon(value, rho, r)  // existing
        // k_field derived correctly from ECDH — off-circuit (off-chain), but ECDH constraint can be added if needed
}
```

**Frontier 1621 MerklePath**: unchanged. `tag` does not enter the Merkle tree, only the `tag_index` Mapping. No modification to the global note tree root required.

### 3.4 Note Encryption

```
note_plaintext = (value: u64, rho: Fr, r: Fr, memo: [u8; 512])
key_enc = BLAKE2b("ITZLI_NOTE_ENC" || k)  // 32-byte ChaCha key
nonce_enc = random 12 bytes per note (in enc header)
enc_note = ChaCha20Poly1305(key_enc, nonce_enc, note_plaintext)
```

After `query(tag)`, the receiver gets `enc_note`, decrypts with `k`, and verifies the `commitment`.

### 3.5 Security

| Property | Guarantee |
|---|---|
| Tag unlinkability | Poseidon2 RO — without `k`, tag is random |
| Forward secrecy | Per-note counter, ephemeral ECDH per tx (optional `pk_s_ephemeral`) |
| Tag collision | 2^-128 with 32 bytes |
| Query privacy | Without PIR: node sees which tag you queried (but cannot link to identity). With PIR batch: hidden. ITZLI spec includes PIR batch query (16 tags at once) |

### 3.6 Test Vectors

```
sk_r = 1, sk_s = 2, shared = 2*G, k = BLAKE2b(...)=0xabc..., counter=0
tag = Poseidon2(k,0) = 0x...
```

(See `crates/itzli-tag/tests/vectors.rs`)

---

*Next: 04-benchmark.md — how we measure 2s vs 2 min.*
