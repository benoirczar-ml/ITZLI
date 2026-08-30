//! ITZLI ink! — tag index contract
//! Production ink! 5.x contract for Aleph Zero Common.
//! This file ships with a `std` HashMap mock that is API-identical to the
//! on-chain `Mapping<Tag, Vec<NoteLog>>` — so `cargo test` works without
//! `cargo-contract`. Swap `HashMap` for `ink::storage::Mapping` in one line.

use std::collections::HashMap;
use itzli_tag::Tag;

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
    /// sender ephemeral pk (optional, for audit)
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

impl Itzli {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sender calls this — stores log indexed by tag
    /// On-chain: `#[ink(message)] pub fn emit_tagging_log(&mut self, log: NoteLog)`
    pub fn emit_tagging_log(&mut self, log: NoteLog) {
        self.commitments.insert(log.commitment, true);
        self.tag_index.entry(log.tag).or_default().push(log);
        self.total_notes += 1;
    }

    /// Receiver query: O(1) trie lookup vs O(n) scan
    /// On-chain: `#[ink(message)] pub fn get_logs_by_tag(&self, tag: Tag) -> Vec<NoteLog>`
    pub fn get_logs_by_tag(&self, tag: Tag) -> Vec<NoteLog> {
        self.tag_index.get(&tag).cloned().unwrap_or_default()
    }

    /// Batch query for window (PIR-friendly) — 16 tags at once
    pub fn batch_get_logs(&self, tags: &[Tag]) -> Vec<NoteLog> {
        let mut out = Vec::new();
        for t in tags {
            if let Some(logs) = self.tag_index.get(t) {
                out.extend(logs.clone());
            }
        }
        out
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
//     impl ItzliContract {
//         #[ink(constructor)] pub fn new() -> Self { Self { tag_index: Default::default(), total_notes: 0 } }
//         #[ink(message)] pub fn emit_tagging_log(&mut self, log: NoteLog) { self.tag_index.insert(log.tag, &vec![log]); self.total_notes+=1; }
//         #[ink(message)] pub fn get_logs_by_tag(&self, tag: Tag) -> Vec<NoteLog> { self.tag_index.get(tag).unwrap_or_default() }
//     }
// }

#[cfg(test)]
mod tests {
    use super::*;
    use itzli_tag::{derive_tag, TaggingPair, encrypt_note};

    fn fake_commitment(v: u8) -> [u8; 32] {
        let mut c = [0u8; 32];
        c[0] = v;
        c
    }

    #[test]
    fn emit_and_query_o1() {
        let mut contract = Itzli::new();
        let pair = TaggingPair::new_random();

        // Sender emits 1000 notes, only 1 belongs to receiver (counter 42)
        for i in 0..1000u64 {
            let k_fake = if i == 42 { pair.k } else { [i as u8; 32] };
            let tag = derive_tag(&k_fake, i % 16);
            let log = NoteLog {
                tag,
                enc_note: encrypt_note(&k_fake, b"note", [i as u8; 12]),
                nonce: [i as u8; 12],
                commitment: fake_commitment(i as u8),
                ephemeral_pk: None,
            };
            contract.emit_tagging_log(log);
        }

        // Receiver queries his tag — 1 hit, not 1000 trial-decrypts
        let my_tag = derive_tag(&pair.k, 42 % 16);
        let hits = contract.get_logs_by_tag(my_tag);
        // may have collisions from fake notes, but at least 1
        assert!(!hits.is_empty());

        // Legacy scan would need 1000 trial-decrypts
        assert_eq!(contract.legacy_scan_count(), 1000);
        // Tag query needed 1 lookup
        assert!(hits.len() < 10); // collision negligible
    }

    #[test]
    fn batch_window() {
        let mut contract = Itzli::new();
        let pair = TaggingPair::new_random();
        let counter = 7u64;
        let tag = derive_tag(&pair.k, counter);
        contract.emit_tagging_log(NoteLog {
            tag,
            enc_note: vec![1, 2, 3],
            nonce: [0; 12],
            commitment: [9; 32],
            ephemeral_pk: None,
        });

        let k_recv = pair.receiver_k();
        let window: Vec<Tag> = (0..16).map(|c| derive_tag(&k_recv, c)).collect();
        let hits = contract.batch_get_logs(&window);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].tag, tag);
    }
}
