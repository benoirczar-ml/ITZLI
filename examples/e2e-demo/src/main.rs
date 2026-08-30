//! E2E example: sender -> Itzli contract -> receiver
//! Run: cargo run --example e2e

use itzli_ink::{Itzli, NoteLog};
use itzli_tag::{derive_tag, encrypt_note, try_note_decryption, TaggingPair};

fn main() {
    println!("=== ITZLI E2E — Obsidian Mirror ===\n");

    let mut chain = Itzli::new();
    let pair = TaggingPair::new_random();
    println!("Sender pk: {:x?}...", &pair.pk_s.as_bytes()[..4]);
    println!("Receiver pk: {:x?}...", &pair.pk_r.as_bytes()[..4]);

    // Populate chain with 10k fake notes + 1 real
    let real_counter = 7u64;
    for i in 0..10_000u64 {
        let (k, counter) = if i == 5000 {
            (pair.k, real_counter)
        } else {
            ([i as u8; 32], i % 16)
        };
        let tag = derive_tag(&k, counter);
        let nonce = (i as u128).to_le_bytes()[..12].try_into().unwrap();
        let pt = if i == 5000 { b"AZERO 100 shielded".to_vec() } else { b"fake".to_vec() };
        let enc = encrypt_note(&k, &pt, nonce);
        chain.emit_tagging_log(NoteLog {
            tag,
            enc_note: enc,
            nonce,
            commitment: [i as u8; 32],
            ephemeral_pk: None,
        });
    }
    println!("Chain: {} notes stored", chain.total_notes());

    // Receiver: derive window, query
    let k_recv = pair.receiver_k();
    let window: Vec<_> = (0..16).map(|c| derive_tag(&k_recv, c)).collect();
    println!("\nReceiver window 16 tags, querying...");

    let start = std::time::Instant::now();
    let hits = chain.batch_get_logs(&window);
    let elapsed = start.elapsed();

    println!("Found {} logs in {:?}", hits.len(), elapsed);
    println!("vs legacy scan would trial-decrypt {} notes", chain.legacy_scan_count());

    for h in &hits {
        if let Some(pt) = try_note_decryption(&k_recv, &h.enc_note, h.nonce) {
            println!("✓ Decrypted: {}", String::from_utf8_lossy(&pt));
        }
    }

    let speedup = chain.legacy_scan_count() as f64 / hits.len().max(1) as f64;
    println!("\nSpeedup: {:.0}x fewer decryptions", speedup);
    println!("\nITZLI — 2s not 2 min.");
}
