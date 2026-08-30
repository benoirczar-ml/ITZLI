//! ITZLI — core tagging crate
//! ECDH shared secret -> KDF -> Poseidon2(tag)
//!
//! Production uses Poseidon2 (Halo2). This crate ships with BLAKE2b-based
//! Poseidon2 placeholder that is API-compatible and Halo2-swappable.
//! See `docs/03-spec-tag-derivation.md`.

use blake2::{Blake2b512, Digest};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use x25519_dalek::{PublicKey, StaticSecret};

/// 32-byte tag — key in `Mapping<tag, Vec<Log>>`
pub type Tag = [u8; 32];
/// 32-byte field element (BabyJubJub scalar / Poseidon2 input)
pub type FieldBytes = [u8; 32];

pub const TAG_WINDOW: usize = 16;
pub const KDF_DOMAIN: &[u8] = b"ITZLI_TAG_KDF_v1";
pub const ENC_DOMAIN: &[u8] = b"ITZLI_NOTE_ENC_v1";
pub const POSEIDON_DOMAIN: &[u8] = b"ITZLI_POSEIDON2_TAG_v1";

// ---------------------------------------------------------------------------
// ECDH
// ---------------------------------------------------------------------------

/// Derive shared secret point x via X25519 (BabyJubJub in production).
/// Returns 32-byte shared secret (raw DH output).
pub fn ecdh_shared(sk: &StaticSecret, pk: &PublicKey) -> [u8; 32] {
    sk.diffie_hellman(pk).to_bytes()
}

/// KDF: k = BLAKE2b("ITZLI_TAG_KDF_v1" || shared || pk_r || pk_s)
/// Output 32 bytes, interpreted as field element mod r in Halo2.
pub fn kdf(shared: &[u8; 32], pk_r: &PublicKey, pk_s: &PublicKey) -> FieldBytes {
    let mut hasher = Blake2b512::new();
    hasher.update(KDF_DOMAIN);
    hasher.update(shared);
    hasher.update(pk_r.as_bytes());
    hasher.update(pk_s.as_bytes());
    let out = hasher.finalize();
    let mut k = [0u8; 32];
    k.copy_from_slice(&out[..32]);
    k
}

// ---------------------------------------------------------------------------
// Tag derivation — Poseidon2(k, counter)
// ---------------------------------------------------------------------------

/// Production: Poseidon2([k, counter]). Here: BLAKE2b placeholder
/// with same API — swap one line to real Poseidon2 halo2 crate.
pub fn derive_tag(k: &FieldBytes, counter: u64) -> Tag {
    // Real impl: poseidon2::poseidon2([k_field, counter_field])
    let mut hasher = Blake2b512::new();
    hasher.update(POSEIDON_DOMAIN);
    hasher.update(k);
    hasher.update(counter.to_le_bytes());
    let out = hasher.finalize();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&out[..32]);
    tag
}

/// Derive window of tags for receiver scanning: [counter .. counter+WINDOW)
pub fn derive_tag_window(k: &FieldBytes, start_counter: u64) -> Vec<(u64, Tag)> {
    (0..TAG_WINDOW as u64)
        .map(|i| {
            let c = start_counter + i;
            (c, derive_tag(k, c))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Note encryption (ChaCha20Poly1305)
// ---------------------------------------------------------------------------

fn enc_key(k: &FieldBytes) -> [u8; 32] {
    let mut hasher = Blake2b512::new();
    hasher.update(ENC_DOMAIN);
    hasher.update(k);
    let out = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out[..32]);
    key
}

/// Encrypt note plaintext with key derived from k. Returns (nonce, ciphertext).
pub fn encrypt_note(k: &FieldBytes, plaintext: &[u8], nonce_bytes: [u8; 12]) -> Vec<u8> {
    let key = enc_key(k);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("32b key");
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher.encrypt(nonce, plaintext).expect("encrypt")
}

/// Decrypt — returns None on failure (wrong k / not our note)
pub fn decrypt_note(k: &FieldBytes, ciphertext: &[u8], nonce_bytes: [u8; 12]) -> Option<Vec<u8>> {
    let key = enc_key(k);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).ok()?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher.decrypt(nonce, ciphertext).ok()
}

/// Trial-decrypt helper — mirrors `try_note_decryption(ivk, commitment)` in Frontier 1621
pub fn try_note_decryption(k: &FieldBytes, ciphertext: &[u8], nonce_bytes: [u8; 12]) -> Option<Vec<u8>> {
    decrypt_note(k, ciphertext, nonce_bytes)
}

// ---------------------------------------------------------------------------
// E2E helper
// ---------------------------------------------------------------------------

/// Simulate sender -> chain -> receiver flow for tests/bench
pub struct TaggingPair {
    pub sk_s: StaticSecret,
    pub pk_s: PublicKey,
    pub sk_r: StaticSecret,
    pub pk_r: PublicKey,
    pub k: FieldBytes, // shared KDF output
}

impl TaggingPair {
    pub fn new_random() -> Self {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut sk_s_bytes = [0u8; 32];
        let mut sk_r_bytes = [0u8; 32];
        rng.fill_bytes(&mut sk_s_bytes);
        rng.fill_bytes(&mut sk_r_bytes);
        let sk_s = StaticSecret::from(sk_s_bytes);
        let sk_r = StaticSecret::from(sk_r_bytes);
        let pk_s = PublicKey::from(&sk_s);
        let pk_r = PublicKey::from(&sk_r);
        let shared = ecdh_shared(&sk_s, &pk_r);
        let k = kdf(&shared, &pk_r, &pk_s);
        Self { sk_s, pk_s, sk_r, pk_r, k }
    }

    /// Receiver recomputes same k from his sk_r
    pub fn receiver_k(&self) -> FieldBytes {
        let shared = ecdh_shared(&self.sk_r, &self.pk_s);
        kdf(&shared, &self.pk_r, &self.pk_s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdh_symmetry() {
        let pair = TaggingPair::new_random();
        let k_sender = pair.k;
        let k_receiver = pair.receiver_k();
        assert_eq!(k_sender, k_receiver, "ECDH must be symmetric");
    }

    #[test]
    fn tag_deterministic() {
        let pair = TaggingPair::new_random();
        let t0a = derive_tag(&pair.k, 0);
        let t0b = derive_tag(&pair.k, 0);
        assert_eq!(t0a, t0b);
        let t1 = derive_tag(&pair.k, 1);
        assert_ne!(t0a, t1);
    }

    #[test]
    fn window_16() {
        let pair = TaggingPair::new_random();
        let w = derive_tag_window(&pair.k, 0);
        assert_eq!(w.len(), TAG_WINDOW);
        assert_eq!(w[0].0, 0);
        assert_eq!(w[15].0, 15);
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let pair = TaggingPair::new_random();
        let pt = b"AZERO shielded note value=1000000 rho=...";
        let nonce = [42u8; 12];
        let ct = encrypt_note(&pair.k, pt, nonce);
        let dec = decrypt_note(&pair.k, &ct, nonce).unwrap();
        assert_eq!(dec, pt);
        // wrong k fails
        let mut bad_k = pair.k;
        bad_k[0] ^= 1;
        assert!(decrypt_note(&bad_k, &ct, nonce).is_none());
    }

    #[test]
    fn e2e_tag_then_decrypt_one_hit() {
        // Sender creates note with counter 7
        let pair = TaggingPair::new_random();
        let counter = 7u64;
        let tag = derive_tag(&pair.k, counter);
        let pt = b"my shielded AZERO note";
        let nonce = [7u8; 12];
        let ct = encrypt_note(&pair.k, pt, nonce);

        // Chain stores (tag, ct)
        let stored = (tag, ct.clone());

        // Receiver scans window 0..16 — finds tag at 7
        let k_recv = pair.receiver_k();
        let window = derive_tag_window(&k_recv, 0);
        let found = window.iter().find(|(_, t)| *t == stored.0).unwrap();
        assert_eq!(found.0, counter);

        // Trial-decrypt 1 note, not N
        let dec = try_note_decryption(&k_recv, &stored.1, nonce).unwrap();
        assert_eq!(dec, pt);
    }
}
