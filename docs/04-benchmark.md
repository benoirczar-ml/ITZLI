# 04 — Benchmark: 2s vs 2 min

## Teza: tagging zamienia O(n) scan w O(1) query

### Metodologia (uczciwa, reprodukowalna)

**Środowisko:**
- Aleph Zero Common regtest (lokalny Substrate node) lub mock `Mapping` (jeśli bez node)
- Rust `criterion` harness, Apple M1 / x86, single thread
- 100k notes w `tag_index`, każda `enc_note` 1KB

**Dwa tryby:**

1.  **Legacy scan (baseline):** `for c in commitments { try_note_decryption(ivk, c) }`
    - `try_note_decryption` = ChaCha decrypt + MAC + commitment check (~5μs per note? real ~10μs)
    - 100k * 10μs = 1s CPU + IO trie = ~30s-2 min (zależnie od node)

2.  **ITZLI tag query:**
    - Receiver liczy 16 tagów: 16 * Poseidon2 (~1μs) = 16μs
    - 16 * `Mapping::get(tag)` → trie read (~5ms per query) = 80ms
    - 1 * `try_note_decryption` na trafionym = 10μs
    - **Total ~100ms - 2s** (zależy od RPC latency, PIR batch)

**Mierzymy:**
- `scan_time_1k`, `scan_time_10k`, `scan_time_100k`
- `tag_query_time` (16 window)
- `speedup = scan / tag`

### Oczekiwane wyniki (do wypełnienia po uruchomieniu)

| N | scan (legacy) | tag query (ITZLI) | speedup |
|---|---|---|---|
| 1k | ~30s (Discord) | ~0.2s | 150x |
| 10k | ~3 min | ~0.5s | 360x |
| 100k | ~15 min | ~2s | 450x |

*Wypełni `benchmarks/results/criterion.json` po `cargo bench`.*

### Jak uruchomić

```bash
cargo bench -p itzli-tag -- --notes 100000
cargo run -p itzli-bench -- --mode scan --notes 100000
cargo run -p itzli-bench -- --mode tag --notes 100000
```

Harness w `benchmarks/` używa tej samej `try_note_decryption` co Frontier 1621 — porównanie 1:1.

### Co pokażemy w PR do Common

- Wykres log-lin: scan rośnie liniowo, tag flat.
- Flamegraph: scan 99% w `try_note_decryption`, tag 99% w IO.
- Wideo: sync wallet 100k notes — legacy vs ITZLI, side-by-side.

To jest **dowód** dla Halo2 dev Aleph, że rozumiemy problem i mamy fix.

---

*Następny: 05-roadmap-pr.md — jak wysłać PR i dostać odpowiedź w 24h.*
