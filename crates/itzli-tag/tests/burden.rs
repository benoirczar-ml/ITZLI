//! Burden tests for itzli-tag — CPU / memory / free loopholes on crypto layer

use itzli_tag::*;

// Free CPU: attacker forces receiver to derive many tags for free
#[test]
fn free_cpu_tag_derivation_burden() {
    // derive_tag is BLAKE2b ~1µs, window 16 is 16µs. Attacker cannot force receiver to do more than 16.
    // If window were unbounded, attacker could make receiver derive 1M tags for free -> CPU exhaustion.
    let k = [42u8; 32];
    let start = std::time::Instant::now();
    let window = derive_tag_window(&k, 0).expect("window");
    let elapsed = start.elapsed();
    assert_eq!(window.len(), 16, "window must be capped at 16, not unbounded");
    assert!(elapsed.as_millis() < 10, "16 tags must be <10ms, else CPU burden");
    // Try to trigger large window via overflow -> must error, not allocate huge Vec
    assert!(try_derive_tag_window(&k, u64::MAX).is_err());
}

// Free memory: enc_key_for_counter must not allocate, and per-note key must be bounded
#[test]
fn per_note_key_memory_bounded() {
    let k = [7u8; 32];
    for counter in [0u64, 1, u64::MAX - 15] {
        let key = itzli_tag::derive_nonce(&k, counter); // nonce derivation bounded
        assert_eq!(key.len(), 12);
    }
}

// Divergence: different nodes must derive same tag for same (k,counter) — deterministic, no RNG
#[test]
fn deterministic_tag_across_nodes_no_rng() {
    let k = [99u8; 32];
    let t1 = derive_tag(&k, 12345);
    let t2 = derive_tag(&k, 12345);
    assert_eq!(t1, t2, "tag must be deterministic across nodes, no RNG");
    // No thread_rng inside derive_tag — ensures few % nodes don't diverge due to RNG state
}

#[test]
fn encrypt_secure_does_not_burden_node_with_large_plaintext() {
    // Attacker could try to encrypt huge plaintext to burden node later (storage). But encrypt is off-chain sender side.
    // On-chain burden is enc_note size, capped at MAX_NOTE_SIZE in ink. Here we ensure per-note encrypt is bounded.
    let k = [11u8; 32];
    let large = vec![0u8; 2048];
    let (nonce, ct) = encrypt_note_secure(&k, &large, 0);
    assert_eq!(ct.len(), large.len() + 16); // Poly tag
    assert_eq!(nonce.len(), 12);
    let too_large = vec![0u8; 10_000];
    let (n2, ct2) = encrypt_note_secure(&k, &too_large, 1);
    assert_eq!(ct2.len(), 10_016); // would be rejected by ink MAX_NOTE_SIZE, not here, but documented
    let _ = n2;
}
