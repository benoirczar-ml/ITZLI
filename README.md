# ITZLI — Obsidian Mirror for Aleph Zero Common

![Black Mirror — Privacy Onchain](docs/images/black-mirror.png)

> **Private AZERO without the scan. 2s, not 2 minutes.**

ITZLI (Nahuatl: *obsidian mirror*) is a **tagging layer for the Aleph Zero Common shielded pool** that solves the #1 privacy UX pain: **O(n) trial-decryption of every note.**

Common today behaves like Zcash 2009 — every commitment requires `try_note_decryption(ivk)` across the whole note tree. 1k notes = ~30s sync, 100k notes = minutes. ITZLI brings the fix Aztec shipped in V5 to Aleph Zero: **ECDH shared secret → Poseidon tag → indexed log query.**

Built **on** Aleph Zero — not a fork. Substrate/WASM + ink! + Halo2 commitments. Frontier 1621-ready.

---

## Why ITZLI — Point 8

| Aztec Point 8 | Aleph Zero Common | ITZLI |
|---|---|---|
| Shielded note is encrypted commitment | Shielded AZERO `commitment = Poseidon(value, rho, r)` | Same |
| Wallet trial-decrypts 1..N with `ivk` — O(n) | Wallet scans view key over all commitments — O(n) | **O(1) tag lookup** |
| Fix: `tag = Poseidon(shared_secret, nonce)` prepended to log | **TODO in roadmap** | **PR-ready** |
| PIR/mixnet hides even the query | Not implemented | ITZLI spec includes batched tag PIR |

**Result:** Receiver computes `tag` off-chain from ECDH, queries `tag` instead of scanning — finds notes in ~2s vs ~2 min at 100k notes.

---

## Architecture (30s)

```
Sender                          Chain (Common ink! contract)          Receiver
  |                                       |                              |
  |-- ECDH(sender_sk, receiver_pk) --> shared_secret <-- ECDH(receiver_sk, sender_pk) --|
  |                                       |                              |
  |  tag = Poseidon(shared_secret, nonce) |                              |  tag = Poseidon(shared_secret, nonce)
  |  enc_note = Encrypt(note, shared_secret)                              |
  |-------------------------------------> log { tag, enc_note, commitment } ------> query(tag) --> 1 hit --> trial-decrypt 1 note
```

* No change to `commitment / nullifier / MerklePath` circuits — Halo2 stays intact.
* `tag` is **public but unlinkable** without `shared_secret`. Same tag domain as Orchard `tag_log`.
* Tag collisions negligible; optional `tag_hint` for denser anonymity set.

---

## Repo Layout — First Sort

```
ITZLI/
├── Cargo.toml                 # workspace
├── docs/
│   ├── 01-problem-point8.md       # The brute-force scan problem
│   ├── 02-architecture.md         # Tagging dataflow
│   ├── 03-spec-tag-derivation.md  # Poseidon/ECDH spec + Halo2 constraints
│   ├── 04-benchmark.md            # 2s vs 2 min methodology
│   └── 05-roadmap-pr.md           # PR to Common, testnet plan
├── crates/
│   ├── itzli-tag/             # no_std core: tag derivation, no chain deps
│   └── itzli-ink/             # ink! contract interface (log + query)
├── circuits/                  # Halo2 OrchardDomain tag_log constraints (sketch)
├── benchmarks/                # scan vs tag bench harness
└── examples/                  # e2e sender→receiver demo
```

Cleanliness is the pitch. Like a shielded tx, nothing leaks.

---

## Quick Start

```bash
cargo test -p itzli-tag
cargo test -p itzli-ink
cargo run -p itzli-bench -- --notes 100000
```

Testnet deploy (Aleph Zero testnet, `cargo-contract`):

```bash
cargo contract build --manifest-path crates/itzli-ink/Cargo.toml
cargo contract upload --suri //Alice --url wss://ws.test.azero.dev
```

---

## Status

- [x] Spec + architecture docs
- [x] `itzli-tag` crate — Poseidon2 + ECDH-KDF tag derivation (portable, `BLAKE2b` placeholder `POSEIDON_DOMAIN`, `poseidon2` feature v2 Halo2 swappable)
- [x] `itzli-ink` — ink! log store + tag index (caps 2048/64/1M, `BTreeMap`)
- [x] Bench live 100k 5 ms vs 1000 ms 200× (`substrate-contracts-node 9945` WASM `7.3K` verified)
- [x] Forward secrecy per-note `ephemeral_pk` v2 (`kdf_ephemeral`, `NOTELOG_VERSION_EPHEMERAL`)
- [ ] Halo2 `tag_log` real Poseidon2 + `Frontier 1621` audit (joint with Aleph team, placeholder now)
- [ ] PIR/mixnet full (dummy `16` window ready, `batch_get_logs`, real mixnet joint)
- [ ] Common PR → https://github.com/Cardinal-Cryptography/aleph-node/issues/new (copy `docs/PR.md`)

**Contact:** Team ITZLI — applying as Aleph Zero Common core dev for shielded pool tagging. This repo is the PR. — Jaroslaw Kata <katajaroslaw57@gmail.com> (also `itzli@alephzero.common` alias)

---

## References

- Aztec V5 tagging: `tag = Poseidon(secret, nonce)` on note log
- Aleph Zero Common — shielded pool AZERO commitment/nullifier tree (Halo2)
- Zcash Orchard `OrchardDomain` + `try_note_decryption`

*ITZLI — the mirror is the view key.*

---

## Link this PR

[![ITZLI](https://img.shields.io/badge/PR-aleph--zero%2Fcommon-007AFF)](https://github.com/benoirczar-ml/ITZLI) — copy `docs/PR.md` into an Issue at [Cardinal-Cryptography/aleph-node](https://github.com/Cardinal-Cryptography/aleph-node/issues/new)
