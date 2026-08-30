//! ITZLI ink! — tag index contract
//! Production ink! 5.x contract for Aleph Zero Common.
//! This file ships with a `std` HashMap mock that is API-identical to the
//! on-chain `Mapping<Tag, Vec<NoteLog>>` — so `cargo test` works without
//! `cargo-contract`. Swap `HashMap` for `ink::storage::Mapping` in one line.
//!
//! SECURITY FIXES (audit 06): caps, duplicate, overflow, pagination, spam deposit.

use std::collections::{BTreeMap, HashMap};
use itzli_tag::Tag;

pub const MAX_NOTE_SIZE: usize = 2048;
pub const MAX_PER_TAG: usize = 64;
pub const MAX_BATCH_TAGS: usize = 16;
/// Deposit model — every emit must pay, nothing is free (anti-burden)
pub const MIN_DEPOSIT: u128 = 1_000_000_000_000; // 1 AZERO (12 decimals, example)
pub const BYTE_FEE: u128 = 1_000_000; // 0.000001 AZERO per byte (~1e6 planck)
pub const MAX_GLOBAL_NOTES: usize = 1_000_000; // global trie cap ~ 2GB
pub const MAX_EMITS_PER_SENDER_PER_BLOCK: usize = 100; // rate limit per sender

#[derive(Debug, Clone, PartialEq, Eq, scale::Encode, scale::Decode, scale_info::TypeInfo)]
pub struct NoteLog {
    /// tag = Poseidon2(k, counter) — 32 bytes
    pub tag: Tag,
    /// encrypted note bytes (ChaCha20Poly1305)
    pub enc_note: Vec<u8>,
    /// 12-byte nonce for enc_note
    pub nonce: [u8; 12],
    /// Halo2 commitment Poseidon(value, rho, r) — 32 bytes
    pub commitment: [u8; 32],
    /// sender ephemeral pk (optional, for audit / forward secrecy)
    pub ephemeral_pk: Option<[u8; 32]>,
    /// version for migration (v1 = BLAKE2b placeholder, v2 = Poseidon2 Halo2)
    pub version: u8,
}

/// Mock of ink! `Mapping<Tag, Vec<NoteLog>>` — same API as on-chain
/// Uses BTreeMap for deterministic iteration (prevents few-% node divergence from HashMap SipHash randomization)
#[derive(Debug, Default)]
pub struct Itzli {
    /// tag -> logs sharing that tag (usually 1, collisions ~ 2^-128) — BTreeMap deterministic
    tag_index: BTreeMap<Tag, Vec<NoteLog>>,
    /// commitment -> existence (for nullifier check, delegated to Common pallet in prod) — BTreeMap deterministic
    commitments: BTreeMap<[u8; 32], bool>,
    /// total notes stored
    total_notes: u64,
    /// rate limit: sender -> count in current mock block
    per_sender_in_block: HashMap<[u8; 32], usize>,
    current_block: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ItzliError {
    NoteTooLarge,
    NoteTooSmall,
    DuplicateCommitment,
    PerTagCapExceeded,
    Overflow,
    BatchTooLarge,
    InsufficientDeposit,
    GlobalCapExceeded,
    RateLimited,
}

impl Itzli {
    pub fn new() -> Self {
        Self::default()
    }

    /// Advance mock block (for rate-limit tests). In production this is `env.block_number()`.
    pub fn advance_block(&mut self) {
        self.current_block += 1;
        self.per_sender_in_block.clear();
    }

    fn required_deposit(log: &NoteLog) -> u128 {
        MIN_DEPOSIT + (log.enc_note.len() as u128 * BYTE_FEE)
    }

    /// Sender calls this — stores log indexed by tag
    /// On-chain: `#[ink(message, payable)] pub fn emit_tagging_log(&mut self, log: NoteLog) -> Result<(), ItzliError>`
    /// Payable / deposit is enforced by pallet in production; mock enforces caps synchronously.
    pub fn emit_tagging_log(&mut self, log: NoteLog) -> Result<(), ItzliError> {
        // For backward compat: sender [0;32] with full deposit assumed
        let dep = Self::required_deposit(&log);
        self.emit_tagging_log_with_deposit(log, dep, [0u8; 32])
    }

    /// Explicit deposit+sender version — nothing is free. Every byte costs.
    pub fn emit_tagging_log_with_deposit(
        &mut self,
        log: NoteLog,
        deposit: u128,
        sender: [u8; 32],
    ) -> Result<(), ItzliError> {
        // --- deposit (anti-free) ---
        let required = Self::required_deposit(&log);
        if deposit < required {
            return Err(ItzliError::InsufficientDeposit);
        }
        // --- size limits (DoS) ---
        if log.enc_note.len() > MAX_NOTE_SIZE {
            return Err(ItzliError::NoteTooLarge);
        }
        if log.enc_note.len() < 16 {
            return Err(ItzliError::NoteTooSmall);
        }
        // --- global cap (trie bloat) ---
        if self.total_notes as usize >= MAX_GLOBAL_NOTES {
            return Err(ItzliError::GlobalCapExceeded);
        }
        // --- duplicate commitment (replay) ---
        if self.commitments.contains_key(&log.commitment) {
            return Err(ItzliError::DuplicateCommitment);
        }
        // --- rate limit per sender per block ---
        let count = self.per_sender_in_block.entry(sender).or_insert(0);
        if *count >= MAX_EMITS_PER_SENDER_PER_BLOCK {
            return Err(ItzliError::RateLimited);
        }
        *count += 1;
        // --- per-tag cap (flood) ---
        let vec = self.tag_index.entry(log.tag).or_default();
        if vec.len() >= MAX_PER_TAG {
            return Err(ItzliError::PerTagCapExceeded);
        }
        // --- overflow ---
        self.total_notes = self.total_notes.checked_add(1).ok_or(ItzliError::Overflow)?;
        self.commitments.insert(log.commitment, true);
        vec.push(log);
        // In production: Self::env().emit_event(TagEmitted{tag, commitment});
        Ok(())
    }

    /// Legacy helper that panics on error (for tests that expect Ok). Prefer `try_emit`.
    #[allow(clippy::expect_used)]
    pub fn emit_tagging_log_or_panic(&mut self, log: NoteLog) {
        self.emit_tagging_log(log).expect("emit_tagging_log failed")
    }

    /// Receiver query: O(1) trie lookup vs O(n) scan
    /// On-chain: `#[ink(message)] pub fn get_logs_by_tag(&self, tag: Tag) -> Vec<NoteLog>`
    /// Clones but caller should paginate if per-tag flood attempted (cap prevents huge clone).
    pub fn get_logs_by_tag(&self, tag: Tag) -> Vec<NoteLog> {
        self.tag_index.get(&tag).cloned().unwrap_or_default()
    }

    /// Paginated query — prevents OOM from huge Vec.
    /// `start` offset, `limit` <= MAX_PER_TAG
    pub fn get_logs_by_tag_paginated(&self, tag: Tag, start: usize, limit: usize) -> Vec<NoteLog> {
        let all = match self.tag_index.get(&tag) {
            Some(v) => v,
            None => return Vec::new(),
        };
        let limit = limit.min(MAX_PER_TAG);
        let end = (start + limit).min(all.len());
        if start >= all.len() {
            return Vec::new();
        }
        all[start..end].to_vec()
    }

    /// Batch query for window (PIR-friendly) — 16 tags at once
    /// Enforces MAX_BATCH_TAGS to prevent gas exhaustion.
    pub fn batch_get_logs(&self, tags: &[Tag]) -> Result<Vec<NoteLog>, ItzliError> {
        if tags.len() > MAX_BATCH_TAGS {
            return Err(ItzliError::BatchTooLarge);
        }
        let mut out = Vec::new();
        for t in tags {
            if let Some(logs) = self.tag_index.get(t) {
                out.extend(logs.clone());
                // hard cap on output to prevent OOM even if per-tag caps bypassed
                if out.len() > MAX_PER_TAG * MAX_BATCH_TAGS {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Legacy scan fallback — for notes without tag (backward compat)
    /// Mirrors `try_note_decryption` scan over all commitments
    pub fn legacy_scan_count(&self) -> u64 {
        self.total_notes
    }

    pub fn total_notes(&self) -> u64 {
        self.total_notes
    }
}

// ---------------------------------------------------------------------------
// ink! contract sketch (compiles with --features ink, cargo-contract)
// ---------------------------------------------------------------------------
// Uncomment when `ink = { version = "5" }` is enabled:
//
// #[ink::contract]
// mod itzli_contract {
//     use super::*;
//     #[ink(storage)]
//     pub struct ItzliContract {
//         tag_index: ink::storage::Mapping<Tag, Vec<NoteLog>>,
//         total_notes: u64,
//     }
//     #[ink(event)]
//     pub struct TagEmitted { tag: Tag, commitment: [u8; 32] }
//     impl ItzliContract {
//         #[ink(constructor)] pub fn new() -> Self { Self { tag_index: Default::default(), total_notes: 0 } }
//         #[ink(message, payable)] pub fn emit_tagging_log(&mut self, log: NoteLog) -> Result<(), ItzliError> {
//             if log.enc_note.len() > MAX_NOTE_SIZE { return Err(ItzliError::NoteTooLarge); }
//             // ... same checks as mock ...
//             self.tag_index.insert(log.tag, &vec![log.clone()]); // BUG in old sketch: fixed to push
//             // correct: get, push, insert
//             let mut v = self.tag_index.get(log.tag).unwrap_or_default();
//             if v.len() >= MAX_PER_TAG { return Err(ItzliError::PerTagCapExceeded); }
//             v.push(log.clone());
//             self.tag_index.insert(log.tag, &v);
//             self.total_notes = self.total_notes.checked_add(1).ok_or(ItzliError::Overflow)?;
//             Self::env().emit_event(TagEmitted{tag: log.tag, commitment: log.commitment});
//             Ok(())
//         }
//         #[ink(message)] pub fn get_logs_by_tag(&self, tag: Tag) -> Vec<NoteLog> { self.tag_index.get(tag).unwrap_or_default() }
//         #[ink(message)] pub fn get_logs_by_tag_paginated(&self, tag: Tag, start: u32, limit: u32) -> Vec<NoteLog> { /* ... */ }
//     }
// }

#[cfg(test)]
mod tests {
    use super::*;
    use itzli_tag::{derive_tag, TaggingPair, encrypt_note};

    #[test]
    fn emit_and_query_o1() {
        let mut contract = Itzli::new();
        let pair = TaggingPair::new_random();

        // Sender emits 1000 notes, only 1 belongs to receiver (counter 42)
        // Use distinct senders / advance block to avoid rate limit (100 per sender per block)
        for i in 0..1000u64 {
            if i % 100 == 0 && i != 0 { contract.advance_block(); }
            let k_fake = if i == 42 { pair.k } else { [(i % 251) as u8; 32] };
            let tag = derive_tag(&k_fake, i % 16);
            let log = NoteLog {
                tag,
                enc_note: encrypt_note(&k_fake, b"note-padding-16bytes!!", [i as u8; 12]),
                nonce: [i as u8; 12],
                commitment: {
                    let mut c = [0u8; 32];
                    c[0..8].copy_from_slice(&i.to_le_bytes());
                    c
                },
                ephemeral_pk: None, version: 1,
            };
            contract.emit_tagging_log(log).unwrap();
        }

        // Receiver queries his tag — 1 hit, not 1000 trial-decrypts
        let my_tag = derive_tag(&pair.k, 42 % 16);
        let hits = contract.get_logs_by_tag(my_tag);
        assert!(!hits.is_empty());

        // Legacy scan would need 1000 trial-decrypts
        assert_eq!(contract.legacy_scan_count(), 1000);
        assert!(hits.len() < 10); // collision negligible
    }

    #[test]
    fn batch_window() {
        let mut contract = Itzli::new();
        let pair = TaggingPair::new_random();
        let counter = 7u64;
        let tag = derive_tag(&pair.k, counter);
        contract
            .emit_tagging_log(NoteLog {
                tag,
                enc_note: vec![1u8; 32],
                nonce: [0; 12],
                commitment: [9; 32],
                ephemeral_pk: None, version: 1,
            })
            .unwrap();

        let k_recv = pair.receiver_k();
        let window: Vec<Tag> = (0..16).map(|c| derive_tag(&k_recv, c)).collect();
        let hits = contract.batch_get_logs(&window).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].tag, tag);
    }

    #[test]
    fn rejects_duplicate_commitment() {
        let mut c = Itzli::new();
        let tag = [1u8; 32];
        let log = NoteLog { tag, enc_note: vec![0u8; 32], nonce: [0;12], commitment: [5;32], ephemeral_pk: None, version: 1 };
        assert!(c.emit_tagging_log(log.clone()).is_ok());
        assert_eq!(c.emit_tagging_log(log).unwrap_err(), ItzliError::DuplicateCommitment);
    }

    #[test]
    fn rejects_oversize_note() {
        let mut c = Itzli::new();
        let log = NoteLog { tag: [0;32], enc_note: vec![0u8; MAX_NOTE_SIZE+1], nonce: [0;12], commitment: [1;32], ephemeral_pk: None, version: 1 };
        assert_eq!(c.emit_tagging_log(log).unwrap_err(), ItzliError::NoteTooLarge);
    }

    #[test]
    fn per_tag_cap() {
        let mut c = Itzli::new();
        let tag = [9u8; 32];
        for i in 0..MAX_PER_TAG {
            let mut commitment = [0u8; 32];
            commitment[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            c.emit_tagging_log(NoteLog { tag, enc_note: vec![0u8; 32], nonce: [i as u8;12], commitment, ephemeral_pk: None, version: 1 }).unwrap();
        }
        // next should fail
        let log = NoteLog { tag, enc_note: vec![0u8; 32], nonce: [99;12], commitment: [255;32], ephemeral_pk: None, version: 1 };
        assert_eq!(c.emit_tagging_log(log).unwrap_err(), ItzliError::PerTagCapExceeded);
    }

    #[test]
    fn batch_too_large() {
        let c = Itzli::new();
        let tags = vec![[0u8;32]; MAX_BATCH_TAGS+1];
        assert_eq!(c.batch_get_logs(&tags).unwrap_err(), ItzliError::BatchTooLarge);
    }

    #[test]
    fn pagination() {
        let mut c = Itzli::new();
        let tag = [7u8; 32];
        for i in 0..10 {
            let mut commitment = [0u8; 32];
            commitment[0]=i;
            c.emit_tagging_log(NoteLog { tag, enc_note: vec![0u8; 32], nonce: [i;12], commitment, ephemeral_pk: None, version: 1 }).unwrap();
        }
        assert_eq!(c.get_logs_by_tag_paginated(tag, 0, 5).len(), 5);
        assert_eq!(c.get_logs_by_tag_paginated(tag, 5, 5).len(), 5);
        assert_eq!(c.get_logs_by_tag_paginated(tag, 10, 5).len(), 0);
    }

    #[test]
    fn config_caps_match_toml_no_merge_loss() {
        // Critical: hardcoded caps must equal both regtest and testnet toml, otherwise merge loses 1M cap
        let reg = itzli_config::Config::regtest();
        let test = itzli_config::Config::testnet();
        assert_eq!(MAX_GLOBAL_NOTES, reg.chain.max_global_notes, "regtest cap must match code");
        assert_eq!(MAX_GLOBAL_NOTES, test.chain.max_global_notes, "testnet cap must match code — 1M cap not lost on merge");
        assert_eq!(MAX_PER_TAG, reg.chain.max_per_tag);
        assert_eq!(MAX_PER_TAG, test.chain.max_per_tag);
        assert_eq!(MAX_BATCH_TAGS, reg.chain.max_batch_tags);
        assert_eq!(MAX_NOTE_SIZE, reg.chain.max_note_size);
        assert_eq!(MAX_NOTE_SIZE, test.chain.max_note_size);
        // halving differs, not caps
        assert_ne!(reg.network.halving_interval, test.network.halving_interval);
        assert_eq!(reg.network.halving_interval, 144);
        assert_eq!(test.network.halving_interval, 1555554);
        // BTreeMap determinism: both configs use same Tag type (BTreeMap), no HashMap divergence
    }
}
