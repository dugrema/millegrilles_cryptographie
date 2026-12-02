//! Generate deterministic cross-language test vectors for the canonical V2 key
//! entry (docs/pqc_design.md §4, cle_entree.rs). Run: cargo run --example gen_vectors
//!
//! Every value printed here is fully deterministic (fixed seeds, fixed inputs) so
//! the Python and TypeScript implementations can assert byte-exact agreement.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as b64, Engine as _};
use ed25519_dalek::SigningKey;
use hex;
use millegrilles_cryptographie::cle_entree::*;

fn main() {
    // Fixed domains and a fixed 32-byte ephemeral public key stand-in.
    let domaines = vec!["domaine1".to_string(), "domaine2".to_string()];
    let eph_pub = [0x42u8; 32];

    // 1. Signed input: "mg-key-" || compact_json(domaines) || ephPub_raw
    let signed_input = construire_input_signe(&domaines, &eph_pub).unwrap();
    println!("signed_input_hex   = {}", hex::encode(&signed_input));

    // 2. blake2s-256(signed_input) — the digest that Ed25519 signs.
    let h = hacher_input_signe(&domaines, &eph_pub).unwrap();
    println!("hacher_input_hex   = {}", hex::encode(&h));

    // 3. keyId = Ed25519 sign of that digest, over a fixed seed.
    let seed = [0x01u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let keyid = calculer_keyid(&sk, &domaines, &eph_pub).unwrap();
    println!("ed25519_seed_hex   = {}", hex::encode(&seed));
    println!("ed25519_pub_hex    = {}", hex::encode(vk.as_bytes()));
    println!("keyid_b64url       = {}", b64.encode(&keyid));
    println!("keyid_len          = {}", keyid.len());

    // 4. Classical KDF: blake2s-256(shared || ephPub) -> key(32) + nonce(12).
    let shared = [0xC3u8; 32];
    let mut buf = Vec::new();
    buf.extend_from_slice(&shared);
    buf.extend_from_slice(&eph_pub);
    // kdf is private; reproduce it here using the same hash + slice rule.
    let mut k = [0u8; 32];
    millegrilles_cryptographie::hachages::hacher_bytes_into(
        &buf,
        millegrilles_cryptographie::hachages::HachageCode::Blake2s256,
        &mut k,
    );
    println!("kdf_shared_hex     = {}", hex::encode(&shared));
    println!("kdf_key_hex        = {}", hex::encode(&k));
    println!("kdf_nonce_hex      = {}", hex::encode(&k[0..12]));

    // 5. backupKeyId = base64url(blake2s256(pub)[0..16]).
    let backup_pub = [0xABu8; 56];
    println!("backup_pub_hex     = {}", hex::encode(&backup_pub));
    println!("backup_key_id      = {}", calculer_backup_key_id(&backup_pub));
}
