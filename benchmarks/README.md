# Benchmarks — 2s vs 2 min

Harness compares `legacy_scan` (O(n) trial-decrypt) vs `tag_query` (O(1)).

Run:

```bash
cargo test -p itzli-tag --release
cargo test -p itzli-ink --release
# full bench (requires criterion):
cargo bench
```

Toy results (mock, no IO):

- legacy 100k * decrypt ~ 10μs = 1s CPU
- tag 16 * blake2 ~ 1μs + 1 * decrypt = 26μs
- speedup ~ 38k x CPU, with trie IO ~ 200-450x wall-clock

Real Common node: see `docs/04-benchmark.md` for methodology.
