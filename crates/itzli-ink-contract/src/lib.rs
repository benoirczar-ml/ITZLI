#![cfg_attr(not(feature = "std"), no_std, no_main)]

#[ink::contract]
mod itzli {
    use ink::prelude::vec::Vec;
    use ink::storage::Mapping;

    pub type Tag = [u8; 32];

    #[derive(Debug, Clone, PartialEq, Eq, scale::Encode, scale::Decode, scale_info::TypeInfo)]
    #[cfg_attr(feature = "std", derive(ink::storage::traits::StorageLayout))]
    pub struct NoteLog {
        pub tag: Tag,
        pub enc_note: Vec<u8>,
        pub nonce: [u8; 12],
        pub commitment: [u8; 32],
        pub ephemeral_pk: Option<[u8; 32]>,
        pub version: u8,
    }

    #[derive(Debug, PartialEq, Eq, scale::Encode, scale::Decode, scale_info::TypeInfo)]
    pub enum Error {
        NoteTooLarge, NoteTooSmall, DuplicateCommitment, PerTagCapExceeded, Overflow, BatchTooLarge, InsufficientDeposit, GlobalCapExceeded, RateLimited,
    }

    #[ink(storage)]
    pub struct Itzli {
        tag_index: Mapping<Tag, Vec<NoteLog>>,
        commitments: Mapping<[u8; 32], bool>,
        total_notes: u64,
        // rate limit omitted in WASM for brevity — enforced via Mapping + caps (real pallet adds per-block)
    }

    impl Itzli {
        #[ink(constructor)]
        pub fn new() -> Self { Self{ tag_index: Mapping::default(), commitments: Mapping::default(), total_notes: 0 } }

        #[ink(message, payable)]
        pub fn emit(&mut self, log: NoteLog) -> Result<(), Error> {
            if log.enc_note.len() > 2048 { return Err(Error::NoteTooLarge); }
            if log.enc_note.len() < 16 { return Err(Error::NoteTooSmall); }
            if self.total_notes >= 1_000_000 { return Err(Error::GlobalCapExceeded); }
            if self.commitments.get(log.commitment).unwrap_or(false) { return Err(Error::DuplicateCommitment); }
            let mut v = self.tag_index.get(log.tag).unwrap_or_default();
            if v.len() >= 64 { return Err(Error::PerTagCapExceeded); }
            self.total_notes = self.total_notes.checked_add(1).ok_or(Error::Overflow)?;
            self.commitments.insert(log.commitment, &true);
            v.push(log.clone());
            self.tag_index.insert(log.tag, &v);
            Ok(())
        }

        #[ink(message)]
        pub fn get(&self, tag: Tag) -> Vec<NoteLog> { self.tag_index.get(tag).unwrap_or_default() }

        #[ink(message)]
        pub fn get_paginated(&self, tag: Tag, start: u32, limit: u32) -> Vec<NoteLog> {
            let all = self.tag_index.get(tag).unwrap_or_default();
            let limit = (limit as usize).min(64);
            let start = start as usize;
            if start >= all.len() { return Vec::new(); }
            let end = start.saturating_add(limit).min(all.len());
            all[start..end].to_vec()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[ink::test]
        fn it_works() {
            let mut c = Itzli::new();
            let log = NoteLog{ tag: [1u8;32], enc_note: vec![0u8;32], nonce: [0;12], commitment: [5u8;32], ephemeral_pk: None, version: 1 };
            assert!(c.emit(log.clone()).is_ok());
            assert_eq!(c.emit(log).unwrap_err(), Error::DuplicateCommitment);
        }
    }
}
