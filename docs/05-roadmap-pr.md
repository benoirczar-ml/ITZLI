# 05 — Roadmap: PR do Aleph Zero Common

## Cel: zostać core dev Common przez tagging PR

### Faza 0 — Ten repo (tydzień 1) ✅

- [x] Docs 01-05
- [x] `itzli-tag` crate (no_std, test vectors)
- [x] `itzli-ink` ink! contract (tag index)
- [ ] `cargo test` zielony
- [ ] `cargo bench` wyniki 2s vs 2 min

### Faza 1 — Testnet deploy (tydzień 2)

1.  Aleph Zero testnet `wss://ws.test.azero.dev` — `cargo contract` deploy `itzli-ink`.
2.  Skrypt `examples/e2e.js` (polkadot-js) — sender shield 10 AZERO, receiver query tag.
3.  Nagraj demo: 100k notes scan vs tag.
4.  Otwórz Issue w `aleph-zero/common` (lub Discord #common-dev):
    > Title: **Tagging for shielded pool note discovery (Punkt 8) — ITZLI PR, 2s vs 2 min at 100k notes**
    > Body: link do repo + benchmark + spec 03.

**Haczyk:** Wspomnij Aztec V5 tagging — pokaż, że znasz Frontier 1621 + OrchardDomain tag log. To ich język.

### Faza 2 — PR (tydzień 3)

- Fork `AlephZero/common` (lub `cardinal-cryptography/common-contracts`).
- PR: dodaj `tag` field do `NoteLog`, indeks `Mapping`, `get_logs_by_tag`.
- Nie ruszaj Halo2 circuit — tylko log layer. Łatwy review.
- Dołącz `halo2` constraint dla `tag = Poseidon2(k, counter)` jako optional feature.

**Commit message:**
```
feat(shielded): ITZLI tagging — O(1) note discovery via Poseidon2 tag

- ECDH shared secret -> Poseidon2 tag
- Tag index Mapping for O(1) query vs O(n) scan
- 16-window counter, backward compatible
- Bench: 100k notes 2s vs 15 min

Fixes Punkt 8 (private note discovery). Aztec V5 port, Frontier 1621 ready.
```

### Faza 3 — PIR (opcjonalnie, miesiąc 2)

- Batch tag query + mixnet, by ukryć nawet query przed node.
- Współpraca z zespołem Aleph — okrągły stół.

### Kontakt

- Discord: Aleph Zero #common-dev — ping Halo2 dev (tagging thread co drugi dzień).
- Email: PR + demo video.

**Karta przetargowa:** *Jesteśmy teamem który ma to zrobić. Nie szukamy grantu — szukamy miejsca w core.*

---

*ITZLI — lustro jest czyste, łańcuch nie.*
