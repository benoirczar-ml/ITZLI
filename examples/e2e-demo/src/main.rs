//! E2E example: sender -> Itzli contract -> receiver (secure per-note key)
//! Run: cargo run -p e2e-demo

use itzli_ink::{Itzli, NoteLog};
use itzli_tag::{derive_tag, encrypt_note_secure, decrypt_note_secure, TaggingPair};

fn main() {
    println!("=== ITZLI E2E — Obsidian Mirror (secure) ===\n");

    let mut chain = Itzli::new();
    let pair = TaggingPair::new_random();
    println!("Sender pk: {:x?}...", &pair.pk_s.as_bytes()[..4]);
    println!("Receiver pk: {:x?}...", &pair.pk_r.as_bytes()[..4]);

    // Populate chain with 10k fake notes + 1 real (using per-note secure encrypt)
    let real_counter = 7u64;
    for i in 0..10_000u64 {
        if i % 100 == 0 && i != 0 { chain.advance_block(); }
        let (k, counter) = if i == 5000 {
            (pair.k, real_counter)
        } else {
            // fake k unique per i to avoid commitment duplicate and key reuse in demo
            let mut fake_k = [0u8; 32];
            fake_k[0..8].copy_from_slice(&i.to_le_bytes());
            fake_k[8..16].copy_from_slice(&i.to_le_bytes());
            (fake_k, i % 16)
        };
        let tag = derive_tag(&k, counter);
        let pt = if i == 5000 { b"AZERO 100 shielded".to_vec() } else { format!("fake-{}", i).into_bytes().to_vec() };
        // pad to avoid size leak and meet MIN size 16
        let mut pt_padded = pt;
        if pt_padded.len() < 32 { pt_padded.resize(32, 0); }
        let (nonce, enc) = encrypt_note_secure(&k, &pt_padded, counter);
        let mut commitment = [0u8; 32];
        commitment[0..8].copy_from_slice(&i.to_le_bytes());
        commitment[8..16].copy_from_slice(&counter.to_le_bytes());
        chain
            .emit_tagging_log(NoteLog {
                tag,
                enc_note: enc,
                nonce,
                commitment,
                ephemeral_pk: None, version: 1,
            })
            .expect("emit");
    }
    println!("Chain: {} notes stored", chain.total_notes());

    // Receiver: derive window, query (always 16 tags for query privacy)
    let k_recv = pair.receiver_k();
    let window: Vec<_> = (0..16).map(|c| derive_tag(&k_recv, c)).collect();
    println!("\nReceiver window 16 tags, querying...");

    let start = std::time::Instant::now();
    let hits = chain.batch_get_logs(&window).expect("batch");
    let elapsed = start.elapsed();

    println!("Found {} logs in {:?}", hits.len(), elapsed);
    println!("vs legacy scan would trial-decrypt {} notes", chain.legacy_scan_count());

    for h in &hits {
        // Try each counter in window — decrypt_secure binds counter to nonce
        for counter in 0..16u64 {
            if let Some(pt) = decrypt_note_secure(&k_recv, &h.enc_note, counter, h.nonce) {
                // trim padding
                let s = String::from_utf8_lossy(&pt);
                println!("✓ Decrypted (counter {}): {}", counter, s.trim_end_matches('\0'));
                break;
            }
        }
    }

    let speedup = chain.legacy_scan_count() as f64 / hits.len().max(1) as f64;
    println!("\nSpeedup: {:.0}x fewer decryptions", speedup);
    println!("\nITZLI — 2s not 2 min. (per-note key, capped, paginated)");
}
