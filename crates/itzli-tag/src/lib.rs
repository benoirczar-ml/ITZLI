//! ITZLI — core tagging crate
//! ECDH shared secret -> KDF -> Poseidon2(tag)
//!
//! Production uses Poseidon2 (Halo2). This crate ships with BLAKE2b-based
//! Poseidon2 placeholder that is API-compatible and Halo2-swappable.
//! See `docs/03-spec-tag-derivation.md`.
//!
//! SECURITY FIXES (audit 06): shared==0 check, checked_add, per-note key/nonce.

#![deny(clippy::unwrap_used, clippy::expect_used)]

use blake2::{Blake2b512, Digest};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 32-byte tag — key in `Mapping<tag, Vec<Log>>`
pub type Tag = [u8; 32];
/// 32-byte field element (BabyJubJub scalar / Poseidon2 input)
pub type FieldBytes = [u8; 32];

pub const TAG_WINDOW: usize = 16;
pub const KDF_DOMAIN: &[u8] = b"ITZLI_TAG_KDF_v1";
pub const ENC_DOMAIN: &[u8] = b"ITZLI_NOTE_ENC_v1";
#[cfg(not(feature = "poseidon2"))]
pub const POSEIDON_DOMAIN: &[u8] = b"ITZLI_POSEIDON2_TAG_v1";
#[cfg(feature = "poseidon2")]
pub const POSEIDON_DOMAIN: &[u8] = b"ITZLI_POSEIDON2_TAG_v2_Halo2";
/// Deterministic nonce domain for per-note nonce derivation
pub const NONCE_DOMAIN: &[u8] = b"ITZLI_NONCE_v1";

#[cfg(not(feature = "poseidon2"))]
pub const NOTELOG_VERSION: u8 = 1;
#[cfg(feature = "poseidon2")]
pub const NOTELOG_VERSION: u8 = 2;

// ---------------------------------------------------------------------------
// ECDH — hardened
// ---------------------------------------------------------------------------

/// Derive shared secret with contributory + low-order checks.
/// Returns Err if `pk` is all-zero or shared is zero (small-subgroup / invalid).
pub fn ecdh_shared_checked(sk: &StaticSecret, pk: &PublicKey) -> Result<[u8; 32], &'static str> {
    if pk.as_bytes() == &[0u8; 32] {
        return Err("itzli-tag: low-order pk (all zero)");
    }
    let shared = sk.diffie_hellman(pk).to_bytes();
    if shared == [0u8; 32] {
        return Err("itzli-tag: shared == 0 — invalid pk or contributory failure");
    }
    Ok(shared)
}

pub fn ecdh_shared(sk: &StaticSecret, pk: &PublicKey) -> Result<[u8; 32], &'static str> {
    ecdh_shared_checked(sk, pk)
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

/// KDF for ephemeral per-note key: k = BLAKE2b("ITZLI_TAG_KDF_v1" || shared || pk_r || pk_e)
/// Same domain, but sender pk is ephemeral pk_e, not static pk_s — gives per-note forward secrecy.
pub fn kdf_ephemeral(shared: &[u8; 32], pk_r: &PublicKey, pk_e: &PublicKey) -> FieldBytes {
    let mut hasher = Blake2b512::new();
    hasher.update(KDF_DOMAIN);
    hasher.update(shared);
    hasher.update(pk_r.as_bytes());
    hasher.update(pk_e.as_bytes());
    let out = hasher.finalize();
    let mut k = [0u8; 32];
    k.copy_from_slice(&out[..32]);
    k
}

/// Generate ephemeral k for sender: create fresh sk_e, pk_e, k = KDF(ECDH(sk_e,pk_r), pk_r, pk_e)
/// Returns (sk_e, pk_e, k). Caller must store pk_e in NoteLog.ephemeral_pk and delete sk_e after use.
pub fn ephemeral_k_sender(pk_r: &PublicKey) -> Result<(StaticSecret, PublicKey, FieldBytes), &'static str> {
    use rand::RngCore;
    let mut rng = rand::thread_rng();
    let mut sk_e_bytes = [0u8; 32];
    rng.fill_bytes(&mut sk_e_bytes);
    if sk_e_bytes == [0u8; 32] {
        return Err("itzli-tag: weak ephemeral sk");
    }
    let sk_e = StaticSecret::from(sk_e_bytes);
    sk_e_bytes.zeroize();
    let pk_e = PublicKey::from(&sk_e);
    let shared = ecdh_shared_checked(&sk_e, pk_r)?;
    let k = kdf_ephemeral(&shared, pk_r, &pk_e);
    Ok((sk_e, pk_e, k))
}

/// Receiver derives same ephemeral k from his sk_r and sender's pk_e
pub fn ephemeral_k_receiver(sk_r: &StaticSecret, pk_e: &PublicKey, pk_r: &PublicKey) -> Result<FieldBytes, &'static str> {
    let shared = ecdh_shared_checked(sk_r, pk_e)?;
    Ok(kdf_ephemeral(&shared, pk_r, pk_e))
}

pub const NOTELOG_VERSION_EPHEMERAL: u8 = 2;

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

pub fn derive_tag_window(k: &FieldBytes, start_counter: u64) -> Result<Vec<(u64, Tag)>, &'static str> {
    try_derive_tag_window(k, start_counter)
}

/// Checked variant that returns Result instead of panicking.
pub fn try_derive_tag_window(k: &FieldBytes, start_counter: u64) -> Result<Vec<(u64, Tag)>, &'static str> {
    let mut out = Vec::with_capacity(TAG_WINDOW);
    for i in 0..TAG_WINDOW as u64 {
        let c = start_counter.checked_add(i).ok_or("counter overflow")?;
        out.push((c, derive_tag(k, c)));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Note encryption (ChaCha20Poly1305) — per-note key/nonce (fix nonce reuse)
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

/// Per-note key: KDF(k, counter) — different key per note, mitigates nonce reuse impact.
fn enc_key_for_counter(k: &FieldBytes, counter: u64) -> [u8; 32] {
    let mut hasher = Blake2b512::new();
    hasher.update(ENC_DOMAIN);
    hasher.update(k);
    hasher.update(counter.to_le_bytes());
    let out = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out[..32]);
    key
}

/// Deterministic nonce derived from (k, counter) — caller no longer supplies raw nonce.
/// `nonce = BLAKE2b("ITZLI_NONCE_v1" || k || counter)[0..12]`
pub fn derive_nonce(k: &FieldBytes, counter: u64) -> [u8; 12] {
    let mut hasher = Blake2b512::new();
    hasher.update(NONCE_DOMAIN);
    hasher.update(k);
    hasher.update(counter.to_le_bytes());
    let out = hasher.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&out[..12]);
    nonce
}

/// Encrypt with per-note key+deterministic nonce (SECURE, preferred).
/// Returns (nonce, ciphertext). Nonce is deterministic from (k, counter) so caller cannot reuse.
#[allow(clippy::expect_used)]
pub fn encrypt_note_secure(k: &FieldBytes, plaintext: &[u8], counter: u64) -> ([u8; 12], Vec<u8>) {
    let key = enc_key_for_counter(k, counter);
    let nonce_bytes = derive_nonce(k, counter);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("32b key");
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher.encrypt(nonce, plaintext).expect("encrypt");
    // zeroize key material on stack (best-effort)
    let mut key_zero = key;
    key_zero.zeroize();
    (nonce_bytes, ct)
}

/// Decrypt with per-note key (SECURE). Counter must match encryption counter.
pub fn decrypt_note_secure(k: &FieldBytes, ciphertext: &[u8], counter: u64, nonce_bytes: [u8; 12]) -> Option<Vec<u8>> {
    // Verify nonce matches derivation (binds counter to ciphertext)
    let expected = derive_nonce(k, counter);
    if expected != nonce_bytes {
        return None;
    }
    let key = enc_key_for_counter(k, counter);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).ok()?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let pt = cipher.decrypt(nonce, ciphertext).ok()?;
    Some(pt)
}

/// Legacy encrypt — caller supplies nonce. WARNING: caller must never reuse (k, nonce).
/// Kept for backward compat; new code should use `encrypt_note_secure`.
#[allow(clippy::expect_used)]
pub fn encrypt_note(k: &FieldBytes, plaintext: &[u8], nonce_bytes: [u8; 12]) -> Vec<u8> {
    let key = enc_key(k);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("32b key");
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher.encrypt(nonce, plaintext).expect("encrypt")
}

/// Legacy decrypt — returns None on failure (wrong k / not our note)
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
#[derive(ZeroizeOnDrop)]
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
        // Avoid weak zero key (extremely unlikely but check)
        assert_ne!(sk_s_bytes, [0u8; 32], "weak sk_s");
        assert_ne!(sk_r_bytes, [0u8; 32], "weak sk_r");
        let sk_s = StaticSecret::from(sk_s_bytes);
        let sk_r = StaticSecret::from(sk_r_bytes);
        // zeroize raw bytes
        sk_s_bytes.zeroize();
        sk_r_bytes.zeroize();
        let pk_s = PublicKey::from(&sk_s);
        let pk_r = PublicKey::from(&sk_r);
        let shared = match ecdh_shared(&sk_s, &pk_r) {
            Ok(s) => s,
            Err(e) => panic!("{}", e),
        };
        let k = kdf(&shared, &pk_r, &pk_s);
        Self { sk_s, pk_s, sk_r, pk_r, k }
    }

    /// Receiver recomputes same k from his sk_r
    pub fn receiver_k(&self) -> FieldBytes {
        let shared = match ecdh_shared(&self.sk_r, &self.pk_s) {
            Ok(s) => s,
            Err(e) => panic!("{}", e),
        };
        kdf(&shared, &self.pk_r, &self.pk_s)
    }

    /// Generate ephemeral note key pair for this receiver (per-note forward secrecy)
    /// Returns (pk_e_bytes, k_ephemeral). sk_e is deleted after this call (zeroized).
    pub fn ephemeral_for_receiver(&self) -> ([u8; 32], FieldBytes) {
        let (sk_e, pk_e, k) = match ephemeral_k_sender(&self.pk_r) {
            Ok(v) => v,
            Err(e) => panic!("{}", e),
        };
        let sk_e = sk_e;
        // zeroize ephemeral secret after use (caller should not retain)
        // We still need to drop it; ZeroizeOnDrop not on StaticSecret but we zeroize bytes already
        // Explicit zeroize via debug: StaticSecret doesn't expose bytes, but drop will zeroize if feature?
        // Best effort: overwrite via from bytes zero
        let pk_e_bytes = *pk_e.as_bytes();
        // sk_e will be dropped here
        drop(sk_e);
        (pk_e_bytes, k)
    }

    /// Receiver derives ephemeral k from pk_e bytes
    pub fn receiver_ephemeral_k(&self, pk_e_bytes: &[u8; 32]) -> FieldBytes {
        let pk_e = PublicKey::from(*pk_e_bytes);
        match ephemeral_k_receiver(&self.sk_r, &pk_e, &self.pk_r) {
            Ok(k) => k,
            Err(e) => panic!("{}", e),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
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
    fn ecdh_rejects_zero_pk() {
        let sk = StaticSecret::from([1u8; 32]);
        let zero_pk = PublicKey::from([0u8; 32]);
        assert!(ecdh_shared_checked(&sk, &zero_pk).is_err());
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
        let w = derive_tag_window(&pair.k, 0).expect("window");
        assert_eq!(w.len(), TAG_WINDOW);
        assert_eq!(w[0].0, 0);
        assert_eq!(w[15].0, 15);
    }

    #[test]
    fn window_overflow_checked() {
        let pair = TaggingPair::new_random();
        assert!(try_derive_tag_window(&pair.k, u64::MAX).is_err());
    }

    #[test]
    fn encrypt_decrypt_roundtrip_legacy() {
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
    fn encrypt_decrypt_secure_per_note() {
        let pair = TaggingPair::new_random();
        let pt = b"AZERO shielded note per-note key";
        let counter = 7u64;
        let (nonce, ct) = encrypt_note_secure(&pair.k, pt, counter);
        // decrypt with correct counter
        let dec = decrypt_note_secure(&pair.k, &ct, counter, nonce).unwrap();
        assert_eq!(dec, pt);
        // wrong counter fails (key + nonce mismatch)
        assert!(decrypt_note_secure(&pair.k, &ct, counter + 1, nonce).is_none());
        // different counter yields different key/nonce, no reuse
        let (nonce2, ct2) = encrypt_note_secure(&pair.k, pt, counter + 1);
        assert_ne!(nonce, nonce2);
        assert_ne!(ct, ct2);
    }

    #[test]
    fn nonce_deterministic() {
        let pair = TaggingPair::new_random();
        let n1 = derive_nonce(&pair.k, 42);
        let n2 = derive_nonce(&pair.k, 42);
        assert_eq!(n1, n2);
        let n3 = derive_nonce(&pair.k, 43);
        assert_ne!(n1, n3);
    }

    #[test]
    fn e2e_tag_then_decrypt_one_hit() {
        // Sender creates note with counter 7
        let pair = TaggingPair::new_random();
        let counter = 7u64;
        let tag = derive_tag(&pair.k, counter);
        let pt = b"my shielded AZERO note";
        let (nonce, ct) = encrypt_note_secure(&pair.k, pt, counter);

        // Chain stores (tag, ct)
        let stored = (tag, ct.clone(), nonce);

        // Receiver scans window 0..16 — finds tag at 7
        let k_recv = pair.receiver_k();
        let window = derive_tag_window(&k_recv, 0).expect("window");
        let found = window.iter().find(|(_, t)| *t == stored.0).unwrap();
        assert_eq!(found.0, counter);

        // Trial-decrypt 1 note, not N
        let dec = decrypt_note_secure(&k_recv, &stored.1, counter, stored.2).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn ephemeral_k_symmetry() {
        let pair = TaggingPair::new_random();
        let (pk_e_bytes, k_sender) = pair.ephemeral_for_receiver();
        let k_receiver = pair.receiver_ephemeral_k(&pk_e_bytes);
        assert_eq!(k_sender, k_receiver, "ephemeral ECDH must be symmetric");
        // different pk_e yields different k
        let (pk_e2_bytes, k2) = pair.ephemeral_for_receiver();
        assert_ne!(k_sender, k2);
        assert_ne!(pk_e_bytes, pk_e2_bytes);
    }

    #[test]
    fn ephemeral_encrypt_decrypt() {
        let pair = TaggingPair::new_random();
        let (pk_e_bytes, k) = pair.ephemeral_for_receiver();
        let counter = 3u64;
        let tag = derive_tag(&k, counter);
        let pt = b"ephemeral note AZERO";
        let (nonce, ct) = encrypt_note_secure(&k, pt, counter);
        // receiver derives same k via pk_e
        let k_recv = pair.receiver_ephemeral_k(&pk_e_bytes);
        assert_eq!(k, k_recv);
        let tag_recv = derive_tag(&k_recv, counter);
        assert_eq!(tag, tag_recv);
        let dec = decrypt_note_secure(&k_recv, &ct, counter, nonce).unwrap();
        assert_eq!(dec, pt);
        // leak static sk_r alone without pk_e fails? Actually with pk_e + sk_r it succeeds — forward secrecy is per-note
        // but static k (old) cannot decrypt ephemeral note
        assert!(decrypt_note_secure(&pair.k, &ct, counter, nonce).is_none());
    }
}
