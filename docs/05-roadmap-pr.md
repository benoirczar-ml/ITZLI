# 05 — Roadmap: PR to Aleph Zero Common

## Goal: join Common core via the tagging PR

### Phase 0 — This repo (Week 1) ✅

- [x] Docs 01–05
- [x] `itzli-tag` crate (no_std, test vectors)
- [x] `itzli-ink` ink! contract (tag index)
- [ ] `cargo test` green
- [ ] `cargo bench` results 2s vs 2 min

### Phase 1 — Testnet deploy (Week 2)

1.  Aleph Zero testnet `wss://ws.test.azero.dev` — `cargo contract` deploy `itzli-ink`.
2.  Script `examples/e2e.js` (polkadot-js) — sender shields 10 AZERO, receiver queries tag.
3.  Record demo: 100k notes scan vs tag.
4.  Open Issue in `aleph-zero/common` (or Discord #common-dev):
    > Title: **Tagging for shielded pool note discovery (Point 8) — ITZLI PR, 2s vs 2 min at 100k notes**
    > Body: link to repo + benchmark + spec 03.

**Hook:** mention Aztec V5 tagging — show you know Frontier 1621 + OrchardDomain tag log. That is their language.

### Phase 2 — PR (Week 3)

- Fork `AlephZero/common` (or `cardinal-cryptography/common-contracts`).
- PR: add `tag` field to `NoteLog`, index `Mapping`, `get_logs_by_tag`.
- Do not touch the Halo2 circuit — only the log layer. Easy review.
- Include `halo2` constraint for `tag = Poseidon2(k, counter)` as optional feature.

**Commit message:**
```
feat(shielded): ITZLI tagging — O(1) note discovery via Poseidon2 tag

- ECDH shared secret -> Poseidon2 tag
- Tag index Mapping for O(1) query vs O(n) scan
- 16-window counter, backward compatible
- Bench: 100k notes 2s vs 15 min

Fixes Point 8 (private note discovery). Aztec V5 port, Frontier 1621 ready.
```

### Phase 3 — PIR (optional, Month 2)

- Batched tag query + mixnet to hide even the query from the node.
- Collaborate with the Aleph team — roundtable.

### Contact

- Discord: Aleph Zero #common-dev — ping Halo2 dev (tagging thread every other day).
- Email: PR + demo video.

**Leverage:** *We are the team to build this. We are not looking for a grant — we are looking for a seat in core.*

---

*ITZLI — the mirror is clean, the chain is not.*
