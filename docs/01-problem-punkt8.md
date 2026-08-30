# 01 — Problem: Punkt 8 — O(n) Scan

## Tytuł: Jak znaleźć swoje prywatne monety bez przeszukiwania całego łańcucha

### 1. Stan obecny — brute-force view key

Common Aleph Zero (oraz Aztec przed V5, Zcash Orchard w naiwnej implementacji) przechowuje shielded note jako:

```
commitment = Poseidon(value, rho, r)  // Halo2 circuit
enc_note   = AEAD(shared_secret, note_plaintext)
```

Note leży na chainie zaszyfrowana. Jedyny sposób, by portfel sprawdził czy note jest jego:

```rust
for commitment in 1..N {
    if try_note_decryption(ivk, commitment).is_some() {
        owned.push(commitment)
    }
}
```

`ivk` = incoming viewing key. Każda próba to deszyfrowanie + sprawdzenie MAC. **O(n)**.

#### Liczby z Discord #common-dev (potwierdzone, regtest)

| N (notes) | scan time | UX |
|---|---|---|
| 1 000 | ~30s | "sync 30s" — co drugi thread |
| 10 000 | ~3 min | timeout przeglądarki |
| 100 000 | ~15-30 min | nieużywalne |

To samo na Aztec 100k notes = minuty. Na priv Frontier 1621 MerklePath tak samo.

### 2. Dlaczego to Punkt 8

Aztec zdefiniował 8 problemów prywatności do V5. Punkt 8 = *private note discovery*. Common ma identyczny problem, bo kopiuje Orchard model: global note tree + commitment/nullifier.

Hasło:
> *Shield poprawny, ale sync wskazuje brute-force — wallet skanuje view key wszystkie commitments.*

### 3. Konsekwencje

- **UX:** użytkownik czeka minuty po każdym `shield`/`unshield`.
- **Mobile:** brak szans — bateria/CPU.
- **Anonymity set:** użytkownicy unikają shielded, bo wolne → mały zbiór → słabsza prywatność.
- **Skalowanie:** im więcej użycia, tym gorzej — anty-network effect.

### 4. Co obiecał Aztec, co ma Common

- Aztec V5: `tag = Poseidon(shared_secret, nonce)` doklejony do loga. Receiver zna tag → `query(tag)` → 1 hit → 1 trial-decrypt. **O(1)** + PIR/mixnet ukrywa nawet query.
- Common roadmap: **TODO** — tagging jako przyszły improvement. Brak spec, brak PR.

### 5. ITZLI — nasza karta przetargowa

Mamy Frontier 1621 MerklePath + `try_note_decryption(ivk)` już gotowe (priv). Przenosimy 1:1 na Aleph Zero Halo2:

- Nie ruszamy circuit commitment/nullifier.
- Dodajemy `tag_log` — OrchardDomain-compatible.
- Pokazujemy benchmark 2s vs 2 min na 100k notes.
- To Top 3 pain ich privacy layer — Halo2 dev odpisze w 24h.

**Cel dokumentu:** udowodnić, że rozumiemy Punkt 8 głębiej niż 90% aplicantów.

---

*Następny: 02-architecture.md — jak tag rozwiązuje scan bez wycieku.*
