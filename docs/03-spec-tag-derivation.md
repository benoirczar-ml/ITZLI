# 03 — Spec: Tag Derivation

## Cel: deterministyczna, Halo2-przyjazna, bezwyciekowa

### 3.1 Krzywa i ECDH

- **Aleph Zero**: ed25519 / Curve25519 dla kont. Common shielded używa BabyJubJub / JubJub wewnątrz Halo2 (jak Orchard).
- **ITZLI**: wspiera oba, default **BabyJubJub** (Halo2-native) + fallback **Curve25519 Ristretto** dla ink! off-chain.

```
sk_r ∈ Fr, pk_r = sk_r * G  (G = BabyJubJub base)
sk_s ∈ Fr, pk_s = sk_s * G
shared_point = sk_s * pk_r = sk_r * pk_s  ∈ BabyJubJub
shared_secret = shared_point.x  // lub hash-to-field
```

KDF (domain separation krytyczny):

```
k = BLAKE2b-256("ITZLI_TAG_KDF_v1" || shared_point.x || shared_point.y || pk_r || pk_s)
k_field = k mod r  (r = BabyJubJub scalar field)
```

Dlaczego KDF: surowy `shared_point.x` ma bias, KDF daje uniform + domain separation.

### 3.2 Tag = Poseidon2(k, counter)

Aztec: `tag = Poseidon(secret, nonce)` — ITZLI używa **Poseidon2** (Halo2-friendly, 2x szybszy, używany w AlephBFT Halo2).

```
tag = Poseidon2([k_field, counter, 0])  // 0 = padding/domain, rate 3
tag_bytes = tag.to_le_bytes()  // 32 bytes, używany jako klucz Mapping
```

- `counter`: u64 per (sender,receiver) pair, start 0, increment per note.
- Receiver window: sprawdza `counter ∈ [expected .. expected+15]`

**Dlaczego nie random nonce?** Receiver musi znać preimage by policzyć tag. Counter window rozwiązuje to bez dodatkowej komunikacji.

### 3.3 Halo2 Constraint (OrchardDomain tag_log)

Sender dowodzi w Halo2, że zna `k` i `counter` bez ujawniania:

```
circuit TagLog {
    private inputs: k_field, counter, r, rho, value
    public inputs: tag, commitment
    constraints:
        tag == Poseidon2(k_field, counter)
        commitment == Poseidon(value, rho, r)  // existing
        // k_field derived correctly from ECDH — poza circuit (off-chain), ale można dodać ECDH constraint jeśli potrzeba
}
```

**Frontier 1621 MerklePath**: bez zmian. `tag` nie trafia do Merkle tree, tylko do `tag_index` Mapping. Dzięki temu nie musimy modyfikować global note tree root.

### 3.4 Szyfrowanie noty

```
note_plaintext = (value: u64, rho: Fr, r: Fr, memo: [u8; 512])
key_enc = BLAKE2b("ITZLI_NOTE_ENC" || k)  // 32 bytes ChaCha key
nonce_enc = random 12 bytes per note (in enc header)
enc_note = ChaCha20Poly1305(key_enc, nonce_enc, note_plaintext)
```

Receiver po `query(tag)` dostaje `enc_note`, deszyfruje `k`, weryfikuje `commitment`.

### 3.5 Bezpieczeństwo

| Właściwość | Gwarancja |
|---|---|
| Tag unlinkability | Poseidon2 RO, bez `k` tag random |
| Forward secrecy | per-note counter, ECDH ephemeral per tx (opcjonalnie `pk_s_ephemeral`) |
| Tag collision | 2^-128 przy 32 bajtach |
| Query privacy | bez PIR: node widzi który tag pytasz (ale nie łączy z tożsamością). Z PIR batch: ukryte. ITZLI spec zawiera PIR batch query (16 tags naraz) |

### 3.6 Test vectors

```
sk_r = 1, sk_s = 2, shared = 2*G, k = BLAKE2b(...)=0xabc..., counter=0
tag = Poseidon2(k,0) = 0x...
```

(Zobaczyć `crates/itzli-tag/tests/vectors.rs`)

---

*Następny: 04-benchmark.md — jak mierzymy 2s vs 2 min.*
