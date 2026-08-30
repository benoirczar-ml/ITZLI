# 01 — Problem: Point 8 — O(n) Scan

## How to Find Your Private Coins Without Scanning the Entire Chain

### 1. Current state — brute-force view key

Aleph Zero Common (like Aztec pre-V5 and naive Zcash Orchard implementations) stores a shielded note as:

```
commitment = Poseidon(value, rho, r)  // Halo2 circuit
enc_note   = AEAD(shared_secret, note_plaintext)
```

The note sits on-chain encrypted. The only way for a wallet to check whether a note belongs to it:

```rust
for commitment in 1..N {
    if try_note_decryption(ivk, commitment).is_some() {
        owned.push(commitment)
    }
}
```

`ivk` = incoming viewing key. Every attempt is a decryption + MAC check. **O(n)**.

#### Numbers from Discord #common-dev (confirmed, regtest)

| N (notes) | scan time | UX |
|---|---|---|
| 1,000 | ~30s | "sync 30s" — every second thread |
| 10,000 | ~3 min | browser timeout |
| 100,000 | ~15–30 min | unusable |

Same on Aztec with 100k notes = minutes. Same on priv Frontier 1621 MerklePath.

### 2. Why this is Point 8

Aztec defined 8 privacy problems to solve before V5. Point 8 = *private note discovery*. Common has the identical problem because it copies the Orchard model: global note tree + commitment/nullifier.

Signature quote:
> *Shield is correct, but sync reveals brute-force — wallet scans every commitment with its view key.*

### 3. Consequences

- **UX:** user waits minutes after every `shield` / `unshield`.
- **Mobile:** infeasible — battery/CPU bound.
- **Anonymity set:** users avoid shielded because it is slow → small set → weaker privacy.
- **Scaling:** the more adoption, the worse it gets — anti-network effect.

### 4. What Aztec shipped vs. what Common has

- Aztec V5: `tag = Poseidon(shared_secret, nonce)` prepended to the note log. Receiver knows the tag → `query(tag)` → 1 hit → 1 trial-decrypt. **O(1)** + PIR/mixnet hides even the query.
- Common roadmap: **TODO** — tagging as a future improvement. No spec, no PR.

### 5. ITZLI — our leverage

We have Frontier 1621 MerklePath + `try_note_decryption(ivk)` already working (priv). We port it 1:1 to Aleph Zero Halo2:

- No changes to the commitment/nullifier circuit.
- Add `tag_log` — OrchardDomain-compatible.
- Show benchmark: 2s vs 2 min at 100k notes.
- This is a Top 3 pain point of their privacy layer — a Halo2 dev will reply within 24h.

**Goal of this document:** prove we understand Point 8 more deeply than 90% of applicants.

---

*Next: 02-architecture.md — how tagging solves scanning without leakage.*
