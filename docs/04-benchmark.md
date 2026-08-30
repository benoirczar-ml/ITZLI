# 04 — Benchmark: 2s vs 2 min

## Thesis: tagging turns O(n) scan into O(1) query

### Methodology (honest, reproducible)

**Environment:**
- Aleph Zero Common regtest (local Substrate node) or mock `Mapping` (if no node)
- Rust `criterion` harness, Apple M1 / x86, single thread
- 100k notes in `tag_index`, each `enc_note` 1 KB

**Two modes:**

1.  **Legacy scan (baseline):** `for c in commitments { try_note_decryption(ivk, c) }`
    - `try_note_decryption` = ChaCha decrypt + MAC + commitment check (~5μs per note, real ~10μs)
    - 100k * 10μs = 1s CPU + trie IO = ~30s–2 min (depending on node)

2.  **ITZLI tag query:**
    - Receiver computes 16 tags: 16 * Poseidon2 (~1μs) = 16μs
    - 16 * `Mapping::get(tag)` → trie read (~5ms per query) = 80ms
    - 1 * `try_note_decryption` on hit = 10μs
    - **Total ~100ms – 2s** (depends on RPC latency, PIR batch)

**We measure:**
- `scan_time_1k`, `scan_time_10k`, `scan_time_100k`
- `tag_query_time` (16-window)
- `speedup = scan / tag`

### Expected results (to fill after run)

| N | scan (legacy) | tag query (ITZLI) | speedup |
|---|---|---|---|
| 1k | ~30s (Discord) | ~0.2s | 150x |
| 10k | ~3 min | ~0.5s | 360x |
| 100k | ~15 min | ~2s | 450x |

*Will populate `benchmarks/results/criterion.json` after `cargo bench`.*

### How to run

```bash
cargo bench -p itzli-tag -- --notes 100000
cargo run -p itzli-bench -- --mode scan --notes 100000
cargo run -p itzli-bench -- --mode tag --notes 100000
```

The harness in `benchmarks/` uses the same `try_note_decryption` as Frontier 1621 — 1:1 comparison.

### What we will show in the Common PR

- Log-lin chart: scan grows linearly, tag stays flat.
- Flamegraph: scan 99% in `try_note_decryption`, tag 99% in IO.
- Video: wallet sync with 100k notes — legacy vs ITZLI, side-by-side.

This is the **proof** for the Aleph Halo2 dev that we understand the problem and have the fix.

---

*Next: 05-roadmap-pr.md — how to ship the PR and get a reply in 24h.*
