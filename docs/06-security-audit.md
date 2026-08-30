# 06 — Security Audit (Attacker Mode) — Line-by-Line

> **Role: attacker of our own code. Every function is hostile. No leaks, no lugs, no holes.**
> Date: 2026-08-30 | Scope: `crates/itzli-tag:31-147`, `crates/itzli-ink:10-74`, `examples/e2e-demo:7-58`
> Status: **pre-regtest, placeholder Poseidon2 — BLOCK on 2 HIGH before mainnet**

---

## Threat Model

- Network: public Substrate trie, all `tag`+`enc_note`+`commitment` public. Node sees `query(tag)` + IP + timing.
- Attackers: spam griefer (cheap storage), tag-flood DoS, nonce-reuse breaker, low-order curve injector, timing observer, future key-leak (forward secrecy).
- Goal: keep **tag unlinkable, ciphertext confidential, query private, DoS costly**.

---

## 1 — `crates/itzli-tag/src/lib.rs`

### `ecdh_shared` — `lib.rs:31-33`

```rust
pub fn ecdh_shared(sk: &StaticSecret, pk: &PublicKey) -> [u8; 32] { sk.diffie_hellman(pk).to_bytes() }
```

- **LOW-ORDER PK -> SHARED=0x00.** `PublicKey` from untrusted sender is not validated. Attacker sends `pk = [0;32]` or low-order point (Curve25519 has 8 small subgroup points). `diffie_hellman` returns predictable low-entropy shared. `kdf` then predictable → tag predictable → attacker can spam victim's tag for free. `x25519-dalek` does NOT reject low-order in `diffie_hellman` by design (it clamps). Must check.
- **CONTRIBUTORY CHECK MISSING.** If shared == [0;32], KDF output is `BLAKE2b("ITZLI_TAG_KDF_v1" || 0 || pk_r || pk_s)` — still deterministic, not random. Should reject `shared == 0` and return error.
- **Mitig:** `if shared == [0u8;32] || pk.as_bytes() == &[0;32] || is_low_order(pk) { return Err }`. Or use `Ristretto` which rejects. BabyJubJub in prod must add subgroup check.

### `kdf` — `lib.rs:37-47`

- **ORDERING TRAP.** `k = BLAKE2b(KDF_DOMAIN || shared || pk_r || pk_s)` — symmetric shared but pk order is fixed `pk_r then pk_s`. If external caller swaps args (`kdf(shared, pk_s, pk_r)`), they get different `k` → sender/receiver desync, liveness failure. Not a secret leak but availability lug. Document as `kdf(shared, pk_r, pk_s)` with assert `pk_r != pk_s` or canonical-sort `min(pk_r,pk_s) || max(...)`.
- **TRUNCATION 512→256.** Uses `Blake2b512` then `copy 0..32`. Functionally OK but wastes cycles; use `Blake2b256`/`Blake2s` or `blake2b` with output 32 to avoid confusion. Not a vuln but audit noise.
- **NO ZEROIZE.** `shared` and `k` stay on stack. Add `zeroize` crate, `ZeroizeOnDrop` for `FieldBytes`. Memory dump in crash/swap leaks.

### `derive_tag` — `lib.rs:55-65`

- **PLACEHOLDER LIE.** Comment says Poseidon2, code is `BLAKE2b(POSEIDON_DOMAIN || k || counter.to_le_bytes())`. Tag produced now will NOT match Halo2 Poseidon2 circuit later → migration will invalidate all tags. Flag as **HIGH — must swap before testnet** and keep `POSEIDON_DOMAIN` distinct.
- **NO BINDING TO CIPHERTEXT.** `tag` is function of `(k, counter)` only. Attacker can take victim's `tag` and repost different `enc_note` under same tag (front-running). Receiver will `trial-decrypt` attacker ciphertext, fail, still thinks tag hit but gets garbage. Not confidentiality break but **tag-rebinding** spam. Fix: include `commitment` or `enc_note_hash` in tag preimage or use `enc_note` as AD in ChaCha.
- **COUNTER AS `u64::to_le_bytes` — OK** (8-byte fixed) but no domain separation for `k` length (k fixed 32, safe). No overflow check needed here.
- **CROSS-PROTOCOL REPLAY.** Same `k`+`counter` on another chain/fake Common fork yields same tag. Add chain-id/domain in `POSEIDON_DOMAIN` (already `ITZLI_POSEIDON2_TAG_v1` — good, but consider `chain_id`).

### `derive_tag_window` — `lib.rs:68-75`

- **WRAPPING ADD.** `(start_counter + i)` with `i: u64` — if `start_counter = u64::MAX`, `start_counter+15` wraps to `14` in release (wrapping), panic in debug. Attacker could trigger window wrap to make receiver miss notes. Use `checked_add` and return error or saturate.
- **UNBOUNDED ALLOC.** Returns `Vec<(u64,Tag)>` of 16 — fixed, safe. If `TAG_WINDOW` ever becomes param, need limit.

### `enc_key` — `lib.rs:81-89`

- **KEY REUSE ACROSS NOTES.** `key = BLAKE2b(ENC_DOMAIN || k)` — same `k` → same key for every note between same sender/receiver pair. Security then relies entirely on **nonce never repeating**. One reuse = XOR of plaintexts + Poly1305 key leak. Current code does NOT enforce uniqueness, delegates to caller.
- **Mitig:** Derive per-note key: `key = BLAKE2b(ENC_DOMAIN || k || counter)` or `key = KDF(k, counter)`. Then nonce can be 0 or random. Or keep key fixed but enforce `nonce = counter` deterministically.

### `encrypt_note` — `lib.rs:92-97`

- **NONCE REUSE — CRITICAL.** `nonce_bytes: [u8;12]` is caller-supplied. Nothing stops sender reusing `[0;12]` for two notes with same `k` → **complete break**. `e2e-demo:24` uses `i.to_le_bytes()` which is unique per `i` but only 12 bytes of 16, and wraps every 2^96, but OK for demo. Production sender must generate `nonce = random` via `OsRng` OR `nonce = counter`. Must document and enforce: `encrypt_note` should **generate nonce internally** or take `counter` and derive nonce.
- **LEAK PLAINTEXT LENGTH.** `ciphertext len = plaintext len + 16`. AZERO value size leaks via len if memo variable. Pad to fixed size (e.g., 512) or use constant-size note.
- **NO ASSOCIATED DATA.** `ChaCha20Poly1305::encrypt(nonce, plaintext)` with empty AD. Should bind `tag`+`commitment` as AD: `encrypt(nonce, plaintext, AD=tag||commitment)` so ciphertext cannot be transplanted to another tag.
- **PANIC ON ERR.** `.expect("encrypt")` — encrypt never fails for ChaChaPoly, but panic would DoS sender. Return `Result`.

### `decrypt_note` / `try_note_decryption` — `lib.rs:100-110`

- **TIMING LEAK.** `cipher.decrypt` failure (bad `k`) vs success takes different time (Poly1305 verify). If attacker can time `try_note_decryption` loop via side channel (e.g., wallet sync time), they infer which notes are yours. Mitig: constant-time `decrypt_or_random` or add dummy delay. Low severity for remote.
- **ERROR SUPPRESSION OK.** `.ok()` → `None` correctly hides reason, good.

### `TaggingPair::new_random` — `lib.rs:126-140`

- **WEAK RNG PATH.** `rand::thread_rng().fill_bytes` — `thread_rng` is ChaCha12 seeded from OsRng, okay but not explicit. Prefer `rand::rngs::OsRng.fill_bytes` for audit clarity and `getrandom` guarantee.
- **WEAK KEY CHECK MISSING.** `StaticSecret::from([0;32])` would be clamped to still weak but not zero. No check `sk != 0`.
- **STACK LEAK.** `sk_s_bytes`, `sk_r_bytes` remain on stack after `StaticSecret::from`. Should `zeroize` them.
- **NO EPHEMERAL.** Pair reuses same `(sk_s,pk_s)` for many notes → no forward secrecy. If `sk_r` leaked later, all past notes decryptable. Aztec/Common should use ephemeral `sk_e` per note (ECIES): `shared = ECDH(sk_e, pk_r)`, publish `pk_e`. Current design is static-static. Flag as **MEDIUM** — note in spec that prod must use `ephemeral_pk` per note (field `NoteLog.ephemeral_pk` exists but unused). Enable it.

---

## 2 — `crates/itzli-ink/src/lib.rs`

### `NoteLog` — `lib.rs:10-22`

- **UNBOUNDED `enc_note: Vec<u8>`** — attacker can `emit_tagging_log` with 10 MB vector, trie storage grows unbounded, sender pays only gas but can grief. Need `#[ink(message)]` check `enc_note.len() <= MAX_NOTE_SIZE` (e.g., 2048) and `enc_note.len() >= 16`.
- **NONCE FIXED 12 OK**, but no check `nonce != 0` repeat? Can't enforce here, but log it.

### `Itzli` storage — `lib.rs:24-33`

- **HASHMAP MOCK ≠ MAPPING.** Tests use `HashMap` (SipHash, heap), on-chain is `Mapping` (trie, storage proof). Gas/storage semantics differ. Mock hides storage deposit cost — spam looks free in tests but on-chain costs AZERO per byte. Must note mock is not security-equivalent.

### `emit_tagging_log` — `lib.rs:42-46`

```rust
self.commitments.insert(log.commitment, true);
self.tag_index.entry(log.tag).or_default().push(log);
self.total_notes += 1;
```

- **SPAM WITHOUT COST — HIGH.** No `Mapping::insert` deposit, no `env::caller` check, no fee. Attacker can call `emit_tagging_log` in loop, filling trie for free, bloating every victim's sync (storage proof size). In ink! production must require `payable` or `Mapping` with `#[ink(storage)]` deposit (Common pallet charges). Add `require!(env::transferred_value() >= MIN_DEPOSIT)` or rely on Common's `shield` fee.
- **DUPLICATE COMMITMENT.** `commitments.insert` overwrites `true` → duplicate commitment accepted, `total_notes` inflates, same note counted twice. Should `assert!(!commitments.contains(commitment))`.
- **UNCHECKED `total_notes +=1`.** `u64` overflow wraps in release → `total_notes` becomes 0 after `MAX`, `legacy_scan_count` lies, DoS. Use `checked_add().expect("overflow")` or `saturating_add`.
- **PER-TAG VECTOR UNBOUNDED — HIGH.** `entry.or_default().push` grows `Vec<NoteLog>` per tag without cap. Attacker floods victim tag with 10k fake logs → `get_logs_by_tag(victim_tag)` returns 10k×1KB = 10 MB, `Vec::clone` OOMs node RPC, victim must trial-decrypt 10k fakes → **tagging DoS reintroduces O(n)**. Cap: `assert!(vec.len() < MAX_PER_TAG)` e.g., 64. Or store `Mapping<(Tag,u32), NoteLog>` with index.
- **NO TAG PROOF.** Anyone can emit any `tag` — no binding to `k`. Attacker enumerates victim tags? But victim tags unknown without `k`, however attacker can spam random tags and will hit victim's window with probability `window / 2^256` negligible. Real DoS is via flooding victim's known tag if attacker learns it (e.g., via compromised sender). Still, need `require!(verify_tag_proof)` or at least `ephemeral_pk` check.
- **NO EVENT.** No `env::emit_event( TagEmitted{tag, commitment})` — indexer can't watch without scanning.
- **WRONG SKETCH.** Commented `itzli_contract:91` does `insert(log.tag, &vec![log])` which **overwrites** previous logs for same tag — loses history. Correct is `push` as in mock. Fix sketch.

### `get_logs_by_tag` — `lib.rs:50-52`

- **CLONE + NO PAGINATION — HIGH.** `self.tag_index.get(&tag).cloned().unwrap_or_default()` clones entire `Vec`. If per-tag flood succeeded, clone is huge, gas limit exceeded, RPC timeout. Add pagination: `get_logs_by_tag(tag, start: u32, limit: u32) -> Vec<NoteLog>` with `limit <= 16`.
- **CONSISTENT CLONE LEAK.** Clone reveals length via gas/time — minor.

### `batch_get_logs` — `lib.rs:55-63`

- **UNBOUNDED INPUT.** `tags: &[Tag]` slice length caller-controlled. Attacker passes 10k tags → loop 10k `get` + `extend` → huge `Vec` → OOM. Must `assert!(tags.len() <= TAG_WINDOW)` (16). Document as window-only.
- **CLONE AMPLIFICATION.** Same as above per tag.

### `legacy_scan_count` / `total_notes` — trivial, but `legacy_scan_count` exposes `total_notes` which is public anyway.

### Ink! sketch `lib.rs:81-94`

- Overwrite bug noted. Also `total_notes+=1` unchecked there too. Missing `#[ink(event)]`.

### Tests `lib.rs:96-158`

- `emit_and_query_o1` uses `assert!(hits.len() <10)` — flaky if fake tags collide, but collision negligible, OK.
- No negative tests: spam flood, duplicate commitment, overflow, pagination.

---

## 3 — `examples/e2e-demo/src/main.rs`

- **Line 24:** `nonce = (i as u128).to_le_bytes()[..12]` — truncates 16→12, loses high 4 bytes, but unique for `i<2^96`, OK for demo. However `k = [i as u8;32]` repeats every 256 → key repeats, but nonce for same key differs, so not reuse — lucky, but fragile pattern. Production must not use this.
- **Line 31:** `commitment: [i as u8;32]` — fake commitment, not Poseidon, but demo.
- **No error handling.** `encrypt_note` expect would panic if key bad.

---

## 4 — Global / Cross-Cutting

| Issue | Severity | Fix |
|---|---|---|
| **Nonce reuse → break** | **HIGH** | Derive `nonce = BLAKE2b(k||counter)[0..12]` or generate inside `encrypt_note`, or per-note key `KDF(k,counter)` |
| **Per-tag flood → tagging DoS** | **HIGH** | Cap `Vec` per tag ≤64, paginate `get_logs_by_tag`, require storage deposit, limit `batch_get_logs` to 16 |
| **Spam without cost** | **HIGH** | Make `emit_tagging_log` payable / deposit, reject duplicate `commitment`, emit event |
| **Shared=0 / low-order PK** | **MED** | Reject `shared==0` and low-order PK before KDF |
| **No forward secrecy** | **MED** | Use ephemeral `sk_e` per note, publish `ephemeral_pk` in `NoteLog`, `k = ECDH(sk_e,pk_r)` |
| **Tag not bound to ciphertext** | **MED** | Add `tag||commitment` as AD in ChaCha, and/or include `commitment` in tag derivation |
| **Placeholder Poseidon vs BLAKE2** | **MED** | Swap to `poseidon2` crate before testnet; keep domain separation; add migration flag |
| **Zeroize missing** | **LOW** | `zeroize = "1"` + `ZeroizeOnDrop` for `StaticSecret`, `k`, `shared` |
| **Query privacy leak** | **LOW** | Always query full window (16) even if 1 needed; add PIR batch doc |
| **Counter wrap** | **LOW** | `checked_add` in `derive_tag_window`, resync from 0 if gap >16 |
| **Length leak** | **LOW** | Pad `note_plaintext` to fixed 512 bytes before encrypt |

---

## Verdict

Code is **clean for a mock, not mainnet**. No secret leaks in Rust (no `unwrap` on secret), no ordering bug that breaks decrypt, but **3 HIGH DoS/spam + 1 HIGH nonce reuse** must be fixed before `cargo contract` deploy. All functions isolated, no hidden `unsafe`, dependencies (`blake2:0.10`, `x25519-dalek:2`, `chacha20poly1305:0.10`) reputable, no supply-chain surprise.

**Next step (tip-top):** patch `enc_key`+`encrypt_note` to per-note key/nonce, add `MAX_NOTE_SIZE`+`MAX_PER_TAG`+`checked_add`+`shared==0` check, paginate `get_logs_by_tag`, make `emit_tagging_log` deposit-gated. Then re-run `cargo test` + new `should_panic` spam tests.

---

*ITZLI — mirror stays clean; ink does not.*
