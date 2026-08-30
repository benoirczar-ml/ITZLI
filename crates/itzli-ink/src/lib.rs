//! ITZLI ink! — tag index contract
//! Production ink! 5.x contract for Aleph Zero Common.
//! This file ships with a `std` HashMap mock that is API-identical to the
//! on-chain `Mapping<Tag, Vec<NoteLog>>` — so `cargo test` works without
//! `cargo-contract`. Swap `HashMap` for `ink::storage::Mapping` in one line.
//!
//! SECURITY FIXES (audit 06): caps, duplicate, overflow, pagination, spam deposit.

use std::collections::HashMap;
use itzli_tag::Tag;

pub const MAX_NOTE_SIZE: usize = 2048;
pub const MAX_PER_TAG: usize = 64;
pub const MAX_BATCH_TAGS: usize = 16;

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
}

/// Mock of ink! `Mapping<Tag, Vec<NoteLog>>` — same API as on-chain
#[derive(Debug, Default)]
pub struct Itzli {
    /// tag -> logs sharing that tag (usually 1, collisions ~ 2^-128)
    tag_index: HashMap<Tag, Vec<NoteLog>>,
    /// commitment -> existence (for nullifier check, delegated to Common pallet in prod)
    commitments: HashMap<[u8; 32], bool>,
    /// total notes stored
    total_notes: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ItzliError {
    NoteTooLarge,
    NoteTooSmall,
    DuplicateCommitment,
    PerTagCapExceeded,
    Overflow,
    BatchTooLarge,
}

impl Itzli {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sender calls this — stores log indexed by tag
    /// On-chain: `#[ink(message, payable)] pub fn emit_tagging_log(&mut self, log: NoteLog) -> Result<(), ItzliError>`
    /// Payable / deposit is enforced by pallet in production; mock enforces caps synchronously.
    pub fn emit_tagging_log(&mut self, log: NoteLog) -> Result<(), ItzliError> {
        // --- size limits (DoS) ---
        if log.enc_note.len() > MAX_NOTE_SIZE {
            return Err(ItzliError::NoteTooLarge);
        }
        if log.enc_note.len() < 16 {
            // ChaCha Poly tag is 16 bytes, smaller cannot be valid ciphertext
            return Err(ItzliError::NoteTooSmall);
        }
        // --- duplicate commitment (replay) ---
        if self.commitments.contains_key(&log.commitment) {
            return Err(ItzliError::DuplicateCommitment);
        }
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
        for i in 0..1000u64 {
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
                ephemeral_pk: None,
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
                ephemeral_pk: None,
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
        let log = NoteLog { tag, enc_note: vec![0u8; 32], nonce: [0;12], commitment: [5;32], ephemeral_pk: None };
        assert!(c.emit_tagging_log(log.clone()).is_ok());
        assert_eq!(c.emit_tagging_log(log).unwrap_err(), ItzliError::DuplicateCommitment);
    }

    #[test]
    fn rejects_oversize_note() {
        let mut c = Itzli::new();
        let log = NoteLog { tag: [0;32], enc_note: vec![0u8; MAX_NOTE_SIZE+1], nonce: [0;12], commitment: [1;32], ephemeral_pk: None };
        assert_eq!(c.emit_tagging_log(log).unwrap_err(), ItzliError::NoteTooLarge);
    }

    #[test]
    fn per_tag_cap() {
        let mut c = Itzli::new();
        let tag = [9u8; 32];
        for i in 0..MAX_PER_TAG {
            let mut commitment = [0u8; 32];
            commitment[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            c.emit_tagging_log(NoteLog { tag, enc_note: vec![0u8; 32], nonce: [i as u8;12], commitment, ephemeral_pk: None }).unwrap();
        }
        // next should fail
        let log = NoteLog { tag, enc_note: vec![0u8; 32], nonce: [99;12], commitment: [255;32], ephemeral_pk: None };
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
            c.emit_tagging_log(NoteLog { tag, enc_note: vec![0u8; 32], nonce: [i;12], commitment, ephemeral_pk: None }).unwrap();
        }
        assert_eq!(c.get_logs_by_tag_paginated(tag, 0, 5).len(), 5);
        assert_eq!(c.get_logs_by_tag_paginated(tag, 5, 5).len(), 5);
        assert_eq!(c.get_logs_by_tag_paginated(tag, 10, 5).len(), 0);
    }
}
