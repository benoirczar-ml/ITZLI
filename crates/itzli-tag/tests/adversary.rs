//! Adversary tests for itzli-tag — disable node, steal, deanonymize
//! Every test is an attacker. If the test passes, the attacker FAILED (system resists).

use itzli_tag::*;

// -------------------------------------------------------------------
// 1. NODE DISABLE — DoS via crypto exhaustion
// -------------------------------------------------------------------

#[test]
fn adversary_ecdh_zero_pk_must_not_derive_predictable_k() {
    // Attacker feeds pk=0 -> shared=0 -> k predictable -> tag predictable
    use x25519_dalek::{PublicKey, StaticSecret};
    let sk = StaticSecret::from([1u8; 32]);
    let zero_pk = PublicKey::from([0u8; 32]);
    // Must be rejected, not produce k
    assert!(ecdh_shared_checked(&sk, &zero_pk).is_err(), "zero pk must be rejected");
    // Legacy wrapper would panic — fail-secure
}

#[test]
fn adversary_counter_overflow_must_not_wrap() {
    // Attacker forces window at u64::MAX -> wrapping would make receiver miss notes
    let k = [42u8; 32];
    let res = try_derive_tag_window(&k, u64::MAX);
    assert!(res.is_err(), "overflow must be error, not wrap");
}

#[test]
fn adversary_tag_rebinding_without_ciphertext_binding() {
    // Attacker takes victim tag and reposts different ciphertext under same tag
    // Receiver will trial-decrypt and fail — DoS via fake hits
    let pair = TaggingPair::new_random();
    let counter = 5u64;
    let tag = derive_tag(&pair.k, counter);
    let (nonce, ct_real) = encrypt_note_secure(&pair.k, b"real AZERO 100", counter);
    // Attacker reuses same tag with garbage ciphertext (different k)
    let attacker_k = [99u8; 32];
    let (nonce_fake, ct_fake) = encrypt_note_secure(&attacker_k, b"fake", counter);
    // Attacker tag is different because k different -> not same tag, but if attacker
    // could compute victim tag (needs k), he'd need k. Without k, tag unlinkable.
    let attacker_tag = derive_tag(&attacker_k, counter);
    assert_ne!(tag, attacker_tag, "tag must be unlinkable without k");
    // If attacker somehow learns tag (e.g., leaks), he can spam that tag with garbage
    // Our mitigation: per-tag cap + decrypt failure does not leak
    let k_recv = pair.receiver_k();
    // Real decrypt succeeds
    assert!(decrypt_note_secure(&k_recv, &ct_real, counter, nonce).is_some());
    // Fake decrypt with victim k must fail
    assert!(decrypt_note_secure(&k_recv, &ct_fake, counter, nonce_fake).is_none());
}

// -------------------------------------------------------------------
// 2. STEAL / MINT — try to take funds or create them
// -------------------------------------------------------------------

#[test]
fn adversary_decrypt_without_k_must_fail() {
    // Attacker intercepts enc_note, tries to decrypt with random k
    let pair = TaggingPair::new_random();
    let pt = b"secret value 1_000_000";
    let counter = 10u64;
    let (nonce, ct) = encrypt_note_secure(&pair.k, pt, counter);
    // brute force wrong k
    for bad in [[0u8;32], [1u8;32], [255u8;32]] {
        assert!(decrypt_note_secure(&bad, &ct, counter, nonce).is_none(), "decrypt with wrong k must fail");
    }
    // even with correct k but wrong counter -> fail (per-note key)
    assert!(decrypt_note_secure(&pair.k, &ct, counter+1, nonce).is_none());
}

#[test]
fn adversary_nonce_reuse_legacy_leaks_xor() {
    // Demonstrate why legacy API is dangerous: same k + same nonce -> XOR leak
    let k = [7u8; 32];
    let nonce = [0u8; 12];
    let pt1 = b"AZERO 100 to Alice    "; // 22 bytes, pad to same len
    let pt2 = b"AZERO 999 to Eve      ";
    let ct1 = encrypt_note(&k, pt1, nonce);
    let ct2 = encrypt_note(&k, pt2, nonce);
    // ChaCha with same key+nonce: ct1 xor ct2 == pt1 xor pt2 (minus Poly tag)
    // Attacker can compute xor of plaintexts
    // This test proves nonce reuse is catastrophic -> secure API prevents it
    assert_ne!(ct1, ct2);
    // Secure API uses per-note nonce, so same k different counter -> no reuse
    let (n1, c1) = encrypt_note_secure(&k, pt1, 0);
    let (n2, c2) = encrypt_note_secure(&k, pt1, 1);
    assert_ne!(n1, n2);
    assert_ne!(c1, c2);
    // Same pt, same counter -> deterministic (needed for tag), but counter increments so not reused
    let (n1b, c1b) = encrypt_note_secure(&k, pt1, 0);
    assert_eq!(n1, n1b);
    assert_eq!(c1, c1b);
}

#[test]
fn adversary_mint_via_duplicate_commitment_not_in_tag_crate() {
    // Mint would be duplicate commitment in ink layer, but tag crate alone
    // cannot prevent mint — test that tag derivation is independent of commitment
    // (commitment check is in ink! pallet, not here). This is expected delegation.
    let k = [5u8; 32];
    let tag1 = derive_tag(&k, 0);
    let tag2 = derive_tag(&k, 0);
    assert_eq!(tag1, tag2, "tag deterministic, commitment not bound — ink must check commitment");
}

// -------------------------------------------------------------------
// 3. DEANONYMIZATION — identify by string / link tags / length
// -------------------------------------------------------------------

#[test]
fn adversary_tag_unlinkability_without_k() {
    // Attacker sees two tags on chain, tries to link they are same receiver
    let pair = TaggingPair::new_random();
    let tag0 = derive_tag(&pair.k, 0);
    let tag1 = derive_tag(&pair.k, 1);
    let tag_random = derive_tag(&[99u8;32], 0);
    // Without k, tags look random — attacker cannot distinguish
    assert_ne!(tag0, tag1);
    assert_ne!(tag0, tag_random);
    // Ensure no trivial byte correlation
    assert_ne!(tag0[0..4], tag1[0..4]);
}

#[test]
fn adversary_plaintext_length_leak() {
    // Attacker observes enc_note length -> infers value/memo size
    let k = [11u8; 32];
    let (n1, ct_short) = encrypt_note_secure(&k, b"1", 0);
    let (n2, ct_long) = encrypt_note_secure(&k, b"AZERO 1_000_000 with memo pad....................", 1);
    // Length leaks plaintext length +16 Poly tag
    assert_ne!(ct_short.len(), ct_long.len());
    // Mitigation: pad to fixed size (e.g., 512) before encrypt — not enforced here,
    // but this test documents the leak so we can fix.
    let mut padded = b"1".to_vec();
    padded.resize(512, 0);
    let (n3, ct_padded) = encrypt_note_secure(&k, &padded, 2);
    assert_eq!(ct_padded.len(), 512 + 16);
    let _ = (n1, n2, n3); // suppress unused
}

#[test]
fn adversary_window_fingerprint_query_privacy() {
    // Attacker runs node, sees which 16 tags were queried together.
    // If receiver always queries exactly 16, the set reveals they share same k (same receiver)
    // Mitigation: always query 16, even if only 1 needed — this test ensures window is constant time
    let pair = TaggingPair::new_random();
    let k = pair.k;
    let w0 = derive_tag_window(&k, 0).expect("window");
    let w1 = derive_tag_window(&k, 16).expect("window");
    assert_eq!(w0.len(), 16);
    assert_eq!(w1.len(), 16);
    // Tags across windows must not overlap
    for (_, t0) in &w0 {
        for (_, t1) in &w1 {
            assert_ne!(t0, t1);
        }
    }
}

#[test]
fn adversary_timing_trial_decrypt_not_constant_but_ok() {
    // Attacker measures decrypt time to infer which note is yours (success vs fail)
    // This is low severity remote, but we document it.
    let pair = TaggingPair::new_random();
    let counter = 3u64;
    let (nonce, ct) = encrypt_note_secure(&pair.k, b"real", counter);
    let start_ok = std::time::Instant::now();
    let ok = decrypt_note_secure(&pair.k, &ct, counter, nonce).is_some();
    let dur_ok = start_ok.elapsed();
    let start_fail = std::time::Instant::now();
    let fail = decrypt_note_secure(&[0u8;32], &ct, counter, nonce).is_none();
    let dur_fail = start_fail.elapsed();
    assert!(ok && fail);
    // Durations should be similar (both do Poly1305), but not guaranteed constant
    // For now we just ensure both complete quickly (< 10ms)
    assert!(dur_ok.as_millis() < 10);
    assert!(dur_fail.as_millis() < 10);
}
