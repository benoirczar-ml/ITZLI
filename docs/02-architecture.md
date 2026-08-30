# 02 — Architektura ITZLI: Tagging

## Zasada: sender i receiver ustalają shared secret poza łańcuchem

### Przepływ

```
Krok 0 — klucze (off-chain, raz)
  receiver: (sk_r, pk_r = sk_r * G)
  sender:   (sk_s, pk_s = sk_s * G)

Krok 1 — shared secret (ECDH, off-chain, per tx)
  shared_secret = ECDH(sk_s, pk_r) = ECDH(sk_r, pk_s) = sk_s * sk_r * G
  KDF: k = BLAKE2b(shared_secret || "ITZLI_TAG_KDF")

Krok 2 — tag (off-chain, per note)
  tag = Poseidon2(k, nonce)   // nonce = random 128-bit, per note
  // albo Aztec: tag = Poseidon(secret, nonce), ITZLI używa Poseidon2 (Halo2-friendly)

Krok 3 — wysyłka (on-chain, ink! log)
  enc_note = ChaCha20Poly1305(k, note_plaintext)
  store:  log = { tag, enc_note, commitment, pk_s_ephemeral? }
  // commitment = Halo2 Poseidon(value, rho, r) — bez zmian

Krok 4 — odbiór (off-chain, O(1))
  receiver liczy ten sam tag = Poseidon2(k, nonce) // zna k i nonce z ECDH? patrz uwaga
  query(tag) -> [matching logs] // indeksowane w ink! Mapping<tag, Vec<Log>>
  trial-decrypt 1 note zamiast N

Krok 5 — PIR (opcjonalnie, privacy query)
  batch query + mixnet / PIR by ukryć który tag pytasz
```

### Uwaga: skąd receiver zna nonce?

Dwie opcje (ITZLI wspiera obie):

1.  **Nonce w tag preimage, tag deterministyczny:** sender i receiver dzielą `nonce` przez `k`? Nie — nonce musi być znany receiverowi by policzył tag.
    - Rozwiązanie Aztec: `tag = Poseidon(shared_secret, index)` gdzie `index` to counter per shared secret (0,1,2...). Receiver iteruje po małych indeksach (window 10-20) — wciąż O(1).
    - ITZLI default: **counter window = 16**. Tag = Poseidon2(k, counter). Sender bierze next counter, receiver skanuje window 16 tagów. 16 queries << 100k decryptions.

2.  **Nonce przesłany zaszyfrowany:** `enc_note` zawiera nonce, ale receiver potrzebuje tag by znaleźć enc_note — cykliczne. Więc (1) jest poprawne.

Wybieramy (1) — kompatybilne z Aztec tagging V5.

### Komponenty

| Crate | Rola | Zależności |
|---|---|---|
| `itzli-tag` | czysta kryptografia: ECDH (curve25519/Ristretto lub BabyJubJub), Poseidon2, KDF, tag window | `ark-ff`, `poseidon2`, `blake2`, `no_std` |
| `itzli-ink` | ink! contract: `Mapping<Hash, Vec<Log>>` indeks, `emit_tagging_log(tag, enc_note, commitment)`, `get_logs_by_tag(tag)` | `ink! 5.x`, `scale` |
| `circuits` | Halo2 constraint dla `tag = Poseidon2(k, counter)` w OrchardDomain — dowód że sender zna `k` bez ujawniania | `halo2_proofs`, `poseidon` |

### Niezmienniki

- **Brak zmiany Halo2 commitment/nullifier:** tag to dodatkowy publiczny log, nie część circuit nullifier. Audyt łatwiejszy.
- **Tag jest unlinkable:** bez `k` tag wygląda random (Poseidon RO). Obserwator nie łączy tagów tego samego receiver (różne counter).
- **Backward compatible:** stare notes bez taga dalej skanowane O(n); nowe z tagiem O(1).

### Diagram ink! storage

```rust
#[ink(storage)]
pub struct Itzli {
    /// tag -> list of (enc_note_hash, commitment)
    tag_index: Mapping<[u8; 32], Vec<NoteLog>>,
    /// optional: commitment tree root (delegowane do Common pallet)
    root: Hash,
}
```

Query to zwykły `Mapping::get(tag)` — Substrate trie, O(log n) storage, ~6ms na node.

### Skalowanie

- 16 tag queries per sync vs 100k trial-decrypts = **~6250x mniej operacji krypto**.
- Benchmark cel: **2s vs 2 min** na 100k notes (patrz 04-benchmark.md).

---

*Następny: 03-spec-tag-derivation.md — dokładna spec Poseidon2 + ECDH.*
