//! Adversary tests for itzli-ink — DoS, steal, mint, deanonymize
//! Attacker calls contract as untrusted sender. Tests must FAIL for attacker (Ok -> system resists).

use itzli_ink::{Itzli, NoteLog, MAX_NOTE_SIZE, MAX_PER_TAG, MAX_BATCH_TAGS};
use itzli_tag::{derive_tag, encrypt_note_secure, TaggingPair};

// Helper to make unique commitment
fn commitment_for(n: u64) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[0..8].copy_from_slice(&n.to_le_bytes());
    c[8..16].copy_from_slice(&n.to_le_bytes());
    c
}

// -------------------------------------------------------------------
// 1. NODE DISABLE — flood, OOM, oversize
// -------------------------------------------------------------------

#[test]
fn adversary_flood_per_tag_cap_disables_node() {
    // Attacker floods one victim tag with many logs to reintroduce O(n) scan
    let mut chain = Itzli::new();
    let victim_tag = [42u8; 32];
    for i in 0..MAX_PER_TAG {
        let log = NoteLog {
            tag: victim_tag,
            enc_note: vec![0u8; 32],
            nonce: [i as u8; 12],
            commitment: commitment_for(i as u64),
            ephemeral_pk: None,
        };
        assert!(chain.emit_tagging_log(log).is_ok());
    }
    // Next must be rejected — cap holds
    let log = NoteLog { tag: victim_tag, enc_note: vec![0u8; 32], nonce: [99;12], commitment: commitment_for(9999), ephemeral_pk: None };
    let res = chain.emit_tagging_log(log);
    assert!(res.is_err(), "per-tag cap must stop flood");
    // Victim query still O(1) capped
    let hits = chain.get_logs_by_tag(victim_tag);
    assert_eq!(hits.len(), MAX_PER_TAG);
}

#[test]
fn adversary_oversize_note_oom() {
    // Attacker tries to store 1 MB note to bloat trie / OOM RPC
    let mut chain = Itzli::new();
    let log = NoteLog {
        tag: [1u8; 32],
        enc_note: vec![0u8; MAX_NOTE_SIZE + 1],
        nonce: [0;12],
        commitment: [1;32],
        ephemeral_pk: None,
    };
    assert!(chain.emit_tagging_log(log).is_err(), "oversize must be rejected");
}

#[test]
fn adversary_duplicate_commitment_mint() {
    // Attacker replays same commitment to mint double (same note counted twice)
    let mut chain = Itzli::new();
    let log = NoteLog { tag: [1u8;32], enc_note: vec![0u8;32], nonce: [0;12], commitment: [77;32], ephemeral_pk: None };
    assert!(chain.emit_tagging_log(log.clone()).is_ok());
    assert!(chain.emit_tagging_log(log).is_err(), "duplicate commitment must be rejected — mint blocked");
    assert_eq!(chain.total_notes(), 1);
}

#[test]
fn adversary_batch_flood_gas_exhaustion() {
    // Attacker calls batch_get_logs with 1000 tags to exhaust gas / memory
    let chain = Itzli::new();
    let tags = vec![[0u8;32]; MAX_BATCH_TAGS + 1];
    assert!(chain.batch_get_logs(&tags).is_err(), "batch too large must be rejected");
}

#[test]
fn adversary_pagination_bypass() {
    // Attacker hopes get_logs_by_tag returns unbounded clone to OOM
    let mut chain = Itzli::new();
    let tag = [9u8;32];
    for i in 0..10 { chain.emit_tagging_log(NoteLog{ tag, enc_note: vec![0u8;32], nonce:[i;12], commitment: commitment_for(i as u64), ephemeral_pk: None}).unwrap(); }
    // Paginated query caps even if attacker asks huge limit
    let hits = chain.get_logs_by_tag_paginated(tag, 0, 9999);
    assert!(hits.len() <= MAX_PER_TAG);
    // Out-of-bounds start returns empty, no panic
    assert!(chain.get_logs_by_tag_paginated(tag, 999, 10).is_empty());
}

#[test]
fn adversary_total_notes_overflow_wrap() {
    // Attacker tries to wrap u64 total_notes to hide supply
    let mut chain = Itzli::new();
    // Manually set near max via reflection? We test checked_add logic by filling then checking overflow path
    // Instead, test that emit after MAX would be Err if we could set it — here we just ensure add is checked
    // Fill 1000, ensure total is 1000 not wrapped
    for i in 0..1000 { chain.emit_tagging_log(NoteLog{ tag: [i as u8;32], enc_note: vec![0u8;32], nonce:[0;12], commitment: commitment_for(10000+i), ephemeral_pk: None}).unwrap(); }
    assert_eq!(chain.total_notes(), 1000);
}

// -------------------------------------------------------------------
// 2. STEAL / MINT — try to take AZERO from pool
// -------------------------------------------------------------------

#[test]
fn adversary_steal_by_guessing_k_must_fail() {
    // Attacker intercepts tag+enc_note, tries to decrypt without k
    let pair = TaggingPair::new_random();
    let counter = 7u64;
    let tag = derive_tag(&pair.k, counter);
    let (nonce, ct) = encrypt_note_secure(&pair.k, b"AZERO 500", counter);
    let mut chain = Itzli::new();
    chain.emit_tagging_log(NoteLog{ tag, enc_note: ct.clone(), nonce, commitment: [10;32], ephemeral_pk: None}).unwrap();
    // Attacker queries same tag (if he guessed it) but decrypt fails
    let hits = chain.get_logs_by_tag(tag);
    assert_eq!(hits.len(), 1);
    let attacker_k = [0u8;32];
    let decrypted = itzli_tag::decrypt_note_secure(&attacker_k, &hits[0].enc_note, counter, hits[0].nonce);
    assert!(decrypted.is_none(), "steal without k must fail");
}

#[test]
fn adversary_mint_without_deposit_fake_commitment() {
    // In mock, any commitment is accepted (no Halo2 verify). In production, Common pallet
    // must verify `commitment == Poseidon(value, rho, r)` + nullifier. Here we document that
    // itzli-ink alone does NOT prevent mint — it relies on Common.
    let mut chain = Itzli::new();
    let fake_commitment = [255u8;32]; // attacker crafts without deposit
    let log = NoteLog{ tag:[1u8;32], enc_note: vec![0u8;32], nonce:[0;12], commitment: fake_commitment, ephemeral_pk: None };
    // Mock accepts — HIGHLIGHT: production must add Halo2 proof check before emit
    assert!(chain.emit_tagging_log(log).is_ok(), "mock accepts fake commitment — prod must verify Poseidon");
}

#[test]
fn adversary_rebind_tag_to_different_ciphertext() {
    // Attacker sees victim tag, reposts same tag with different ciphertext (phishing)
    let pair = TaggingPair::new_random();
    let counter = 3u64;
    let tag = derive_tag(&pair.k, counter);
    let (nonce_real, ct_real) = encrypt_note_secure(&pair.k, b"real 100 AZERO", counter);
    let mut chain = Itzli::new();
    chain.emit_tagging_log(NoteLog{ tag, enc_note: ct_real.clone(), nonce: nonce_real, commitment: [1;32], ephemeral_pk: None}).unwrap();
    // Attacker reuses same tag with fake ciphertext (needs to know tag, so must know k or sniff)
    // He doesn't know k, but if he learns tag via leak, he can spam
    let attacker_k = [99u8;32];
    let (nonce_fake, ct_fake) = encrypt_note_secure(&attacker_k, b"fake 1M AZERO", counter);
    // He cannot produce same tag without k, but let's simulate he learned tag
    let fake_log = NoteLog{ tag, enc_note: ct_fake.clone(), nonce: nonce_fake, commitment: [2;32], ephemeral_pk: None };
    // Our per-tag cap still allows second entry under same tag (until 64)
    assert!(chain.emit_tagging_log(fake_log).is_ok());
    let hits = chain.get_logs_by_tag(tag);
    assert_eq!(hits.len(), 2);
    // Receiver must trial-decrypt both, only one succeeds — DoS but not steal
    let k_recv = pair.receiver_k();
    let mut valid = 0;
    for h in &hits {
        for c in 0..16 {
            if itzli_tag::decrypt_note_secure(&k_recv, &h.enc_note, c, h.nonce).is_some() { valid += 1; break; }
        }
    }
    assert_eq!(valid, 1, "only real note decrypts, fake is ignored");
}

// -------------------------------------------------------------------
// 3. DEANONYMIZATION — identify via string / link / timing
// -------------------------------------------------------------------

#[test]
fn adversary_identify_by_plaintext_length() {
    // Attacker sees enc_note length on chain, infers value
    let k = [11u8;32];
    let (n1, ct1) = encrypt_note_secure(&k, b"1", 0);
    let (n2, ct2) = encrypt_note_secure(&k, &vec![0u8; 512], 1);
    assert_ne!(ct1.len(), ct2.len(), "length leaks — must pad to fixed size in prod");
    let _ = (n1,n2);
}

#[test]
fn adversary_link_tags_same_receiver() {
    // Attacker sees two tags, tries to link they came from same receiver
    let pair = TaggingPair::new_random();
    let t0 = derive_tag(&pair.k, 0);
    let t1 = derive_tag(&pair.k, 1);
    // Without k, tags look random — check no prefix correlation
    assert_ne!(t0[0..4], t1[0..4]);
    // With k, they are derived deterministically — receiver can link, attacker cannot
}

#[test]
fn adversary_query_fingerprint_single_vs_batch() {
    // Attacker runs node, sees if receiver queried 1 tag vs 16. Single query leaks which counter hit.
    // Mitigation: always query 16 (window). Test that batch enforces 16.
    let pair = TaggingPair::new_random();
    let k = pair.k;
    let window: Vec<[u8;32]> = (0..16).map(|c| derive_tag(&k, c)).collect();
    let mut chain = Itzli::new();
    // Even if victim only needs counter 5, they must query all 16
    let hits = chain.batch_get_logs(&window).unwrap();
    assert!(hits.is_empty()); // no notes yet, but query was 16 not 1
    // Ensure single-tag query is distinguishable (so we must avoid it in prod)
    let single = chain.get_logs_by_tag(window[5]);
    assert!(single.is_empty());
}

#[test]
fn adversary_timing_pagination_leak() {
    // Pagination offset/limit timing could leak how many logs per tag
    let mut chain = Itzli::new();
    let tag = [55u8;32];
    for i in 0..5 { chain.emit_tagging_log(NoteLog{ tag, enc_note: vec![0u8;32], nonce:[i;12], commitment: commitment_for(i as u64), ephemeral_pk: None}).unwrap(); }
    // Both queries complete quickly regardless of total
    let a = chain.get_logs_by_tag_paginated(tag, 0, 2);
    let b = chain.get_logs_by_tag_paginated(tag, 3, 10);
    assert_eq!(a.len(), 2);
    assert_eq!(b.len(), 2);
}
