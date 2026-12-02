//! V2 key-entry primitives (docs/pqc_design.md §4, §9, §16).
//!
//! A `CleEntreeV2` is a flat JSON dict — no binary blob packing, no multibase
//! markers. All binary fields are base64url (RFC 4648, no padding). The
//! `keyId` IS the Ed25519 signature over `"mg-key-" || json(domaines) || ephPub`,
//! so it serves as both signature and key identifier (domain non-repudiation, §4.4).
//!
//! PQC is opt-in per key entry: classical-only entries omit `pqcPub`/`pqcAlgo`;
//! hybrid entries include them (X25519/X448 ECDH + ML-KEM, §9.2/§9.3).
//!
//! See docs/decisions.md D-001..D-009 for implementation rationale.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as b64url_engine, Engine as _};
use chacha20poly1305::{aead::{Aead, KeyInit, Nonce}, ChaCha20Poly1305};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use openssl::derive::Deriver;
use openssl::pkey::{Id, PKey, PKeyRef, Private, Public};
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::hachages::{HachageCode, hacher_bytes_into};
use crate::kem;

pub const CLE_ENTREE_VERSION: u8 = 2;

/// Prefix of the signed payload (§4.4).
pub const SIGNATURE_PREFIX: &[u8] = b"mg-key-";

pub const TAILLE_CLE_SECRETE: usize = 32;
pub const TAILLE_NONCE: usize = 12;
pub const TAILLE_KEYID: usize = 64;

// ---------------------------------------------------------------------------
// base64url helpers (§4.6)
// ---------------------------------------------------------------------------

pub fn b64url_encode(donnees: &[u8]) -> String {
    b64url_engine.encode(donnees)
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>, Error> {
    b64url_engine.decode(s).map_err(|_| Error::Str("cle_entree: base64url invalide"))
}

// ---------------------------------------------------------------------------
// Key entry wire structure (§4.2)
// ---------------------------------------------------------------------------

/// Unified V2 key entry, classical or hybrid.
///
/// Field names are camelCase to match the wire format exactly. `pqcPub`/`pqcAlgo`
/// are absent for classical-only entries.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CleEntreeV2 {
    /// Base64url 64-byte Ed25519 signature (also the key identifier).
    pub keyId: String,
    pub version: u8,
    pub domaines: Vec<String>,
    /// Base64url classical ephemeral public key (32B X25519, 56B X448).
    pub ephPub: String,
    /// Classical KEM algorithm: `"x25519"` or `"x448"` (§4.2, D-005).
    pub ephAlgo: String,
    /// Base64url 12-byte ChaCha20-Poly1305 nonce (prefix of the KDF hash).
    pub nonce: String,
    /// Base64url ChaCha20-Poly1305 ciphertext + tag.
    pub ct: String,
    /// Hybrid only: base64url ML-KEM ciphertext.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pqcPub: Option<String>,
    /// Hybrid only: `"mlkem-512"` | `"mlkem-768"` | `"mlkem-1024"`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pqcAlgo: Option<String>,
}

impl CleEntreeV2 {
    pub fn est_hybride(&self) -> bool {
        self.pqcPub.is_some() && self.pqcAlgo.is_some()
    }

    /// Serialize to the wire JSON string.
    pub fn vers_json(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(Error::SerdeJson)
    }

    pub fn depuis_json(s: &str) -> Result<Self, Error> {
        serde_json::from_str(s).map_err(Error::SerdeJson)
    }
}

// ---------------------------------------------------------------------------
// Signature (keyId) — §4.4
// ---------------------------------------------------------------------------

/// Reconstruct the signed payload (identical on signer and verifier side):
/// `"mg-key-" || json(domaines) || ephPub_raw` (compact serde_json, raw eph bytes).
pub fn construire_input_signe(domaines: &[String], eph_pub: &[u8]) -> Result<Vec<u8>, Error> {
    let json_domaines = serde_json::to_vec(domaines).map_err(Error::SerdeJson)?;
    let mut out = Vec::with_capacity(SIGNATURE_PREFIX.len() + json_domaines.len() + eph_pub.len());
    out.extend_from_slice(SIGNATURE_PREFIX);
    out.extend_from_slice(&json_domaines);
    out.extend_from_slice(eph_pub);
    Ok(out)
}

/// `blake2s-256("mg-key-" || json(domaines) || ephPub)`
pub fn hacher_input_signe(domaines: &[String], eph_pub: &[u8]) -> Result<[u8; 32], Error> {
    let input = construire_input_signe(domaines, eph_pub)?;
    let mut h = [0u8; 32];
    hacher_bytes_into(&input, HachageCode::Blake2s256, &mut h);
    Ok(h)
}

/// Compute the `keyId`: Ed25519 signature over `blake2s-256(signed_input)` (§4.4).
pub fn calculer_keyid(
    cle_ed25519_privee: &SigningKey,
    domaines: &[String],
    eph_pub: &[u8],
) -> Result<[u8; TAILLE_KEYID], Error> {
    let h = hacher_input_signe(domaines, eph_pub)?;
    let sig = cle_ed25519_privee.sign(&h);
    Ok(sig.to_bytes())
}

/// Verify the `keyId` signature (base64url) against reconstructed payload (§4.4).
pub fn verifier_keyid(
    cle_ed25519_publique: &VerifyingKey,
    keyid_b64url: &str,
    domaines: &[String],
    eph_pub: &[u8],
) -> Result<(), Error> {
    let sig_bytes = b64url_decode(keyid_b64url)?;
    if sig_bytes.len() != TAILLE_KEYID {
        return Err(Error::Str("cle_entree: taille keyId invalide (64 octets attendus)"));
    }
    let sig = Signature::try_from(sig_bytes.as_slice())?;
    let h = hacher_input_signe(domaines, eph_pub)?;
    cle_ed25519_publique
        .verify(&h, &sig)
        .map_err(|_| Error::Str("cle_entree: signature keyId invalide"))
}

// ---------------------------------------------------------------------------
// KDFs (§9.1/§9.2, D-004)
// ---------------------------------------------------------------------------

/// Classical KDF: `blake2s-256(shared || ephPub)` -> (chacha_key, nonce).
fn kdf_classique(shared: &[u8], eph_pub: &[u8]) -> ([u8; 32], [u8; TAILLE_NONCE]) {
    let mut buf = Vec::with_capacity(shared.len() + eph_pub.len());
    buf.extend_from_slice(shared);
    buf.extend_from_slice(eph_pub);
    let mut h = [0u8; 32];
    hacher_bytes_into(&buf, HachageCode::Blake2s256, &mut h);
    let mut nonce = [0u8; TAILLE_NONCE];
    nonce.copy_from_slice(&h[0..TAILLE_NONCE]);
    (h, nonce)
}

/// Hybrid KDF: `blake2s-256(mlkem_shared || x25519_shared || enc_pqc || ephPub)`.
fn kdf_hybride(
    mlkem_shared: &[u8],
    shared: &[u8],
    enc_pqc: &[u8],
    eph_pub: &[u8],
) -> ([u8; 32], [u8; TAILLE_NONCE]) {
    let mut buf =
        Vec::with_capacity(mlkem_shared.len() + shared.len() + enc_pqc.len() + eph_pub.len());
    buf.extend_from_slice(mlkem_shared);
    buf.extend_from_slice(shared);
    buf.extend_from_slice(enc_pqc);
    buf.extend_from_slice(eph_pub);
    let mut h = [0u8; 32];
    hacher_bytes_into(&buf, HachageCode::Blake2s256, &mut h);
    let mut nonce = [0u8; TAILLE_NONCE];
    nonce.copy_from_slice(&h[0..TAILLE_NONCE]);
    (h, nonce)
}

// ---------------------------------------------------------------------------
// ECDH helpers (X25519 / X448, independent keys — no Ed->X conversion)
// ---------------------------------------------------------------------------

fn algo_ephemere_vers_id(algo: &str) -> Result<Id, Error> {
    match algo {
        "x25519" => Ok(Id::X25519),
        "x448" => Ok(Id::X448),
        _ => Err(Error::Str("cle_entree: algorithme ephemere inconnu")),
    }
}

fn id_vers_algo_ephemere(id: Id) -> Result<&'static str, Error> {
    match id {
        Id::X25519 => Ok("x25519"),
        Id::X448 => Ok("x448"),
        _ => Err(Error::Str("cle_entree: cle publique classical non supportee")),
    }
}

fn generer_pair_ephemere(id: Id) -> Result<PKey<Private>, Error> {
    let cle = match id {
        Id::X25519 => PKey::generate_x25519(),
        Id::X448 => PKey::generate_x448(),
        _ => Err(openssl::error::ErrorStack::get()),
    }
    .map_err(Error::Openssl)?;
    Ok(cle)
}

/// Raw ECDH shared secret (not hashed — the KDF hashes the concatenation, §14.3).
fn ecdh_partage(cle_privee: &PKeyRef<Private>, peer_publique: &PKey<Public>) -> Result<Vec<u8>, Error> {
    let mut deriver = Deriver::new(cle_privee).map_err(Error::Openssl)?;
    deriver.set_peer(peer_publique).map_err(Error::Openssl)?;
    let mut secret = vec![0u8; peer_publique.size()];
    deriver.derive(&mut secret).map_err(Error::Openssl)?;
    secret.truncate(peer_publique.size());
    Ok(secret)
}

// ---------------------------------------------------------------------------
// Encryption (§9.1 classical, §9.2 hybrid)
// ---------------------------------------------------------------------------

/// Encrypt a 32-byte secret to a recipient's classical (X25519/X448) public key.
///
/// `recipient_x_pub` is the key extracted from certificate extension OID
/// 1.2.3.4.6 (§7.2). The returned entry is classical-only (no `pqcPub`).
pub fn chiffrer_cle_secrete_v2(
    cle_secrete: &[u8; TAILLE_CLE_SECRETE],
    recipient_x_pub: &PKey<Public>,
    sender_ed_priv: &SigningKey,
    domaines: &[String],
) -> Result<CleEntreeV2, Error> {
    let eph_algo = id_vers_algo_ephemere(recipient_x_pub.id())?;

    // 2. Ephemeral keypair (same curve as the recipient classical key).
    let eph = generer_pair_ephemere(recipient_x_pub.id())?;
    let eph_pub_raw = eph.raw_public_key().map_err(Error::Openssl)?;

    // 3. ECDH shared secret.
    let shared = ecdh_partage(eph.as_ref(), recipient_x_pub)?;

    // 4. Sign the payload -> keyId.
    let keyid = calculer_keyid(sender_ed_priv, domaines, &eph_pub_raw)?;

    // 5. KDF + 6. Encrypt.
    let (chacha_key, nonce) = kdf_classique(&shared, &eph_pub_raw);
    let aead = ChaCha20Poly1305::new_from_slice(&chacha_key).expect("cle de 32 octets");
    let ct = aead
        .encrypt(Nonce::<ChaCha20Poly1305>::from_slice(&nonce), cle_secrete.as_ref())
        .map_err(|e| Error::from(e))?;

    // 7. Entry dict.
    Ok(CleEntreeV2 {
        keyId: b64url_encode(&keyid),
        version: CLE_ENTREE_VERSION,
        domaines: domaines.to_vec(),
        ephPub: b64url_encode(&eph_pub_raw),
        ephAlgo: eph_algo.to_string(),
        nonce: b64url_encode(&nonce),
        ct: b64url_encode(&ct),
        pqcPub: None,
        pqcAlgo: None,
    })
}

/// Encrypt a 32-byte secret to a recipient with both a classical public key
/// (OID 1.2.3.4.6) and an ML-KEM public key (OID 1.2.3.4.7, raw bytes).
///
/// Produces a hybrid entry: the key is protected by the hybrid KDF over both
/// shared secrets (defense-in-depth, §5/§14.3).
pub fn chiffrer_cle_secrete_v2_hybride(
    cle_secrete: &[u8; TAILLE_CLE_SECRETE],
    recipient_x_pub: &PKey<Public>,
    recipient_pq_pub_raw: &[u8],
    pqc_algo: &str,
    sender_ed_priv: &SigningKey,
    domaines: &[String],
) -> Result<CleEntreeV2, Error> {
    let eph_algo = id_vers_algo_ephemere(recipient_x_pub.id())?;
    let param = kem::MlkemParam::from_algo(pqc_algo)?;

    // 2. Ephemeral classical keypair.
    let eph = generer_pair_ephemere(recipient_x_pub.id())?;
    let eph_pub_raw = eph.raw_public_key().map_err(Error::Openssl)?;

    // 3. ML-KEM encapsulation.
    let (enc_pqc, shared_mlkem) = kem::encapsuler_raw(param, recipient_pq_pub_raw)?;

    // 4. Classical ECDH.
    let shared_x = ecdh_partage(eph.as_ref(), recipient_x_pub)?;

    // 5. Sign the payload -> keyId (covers ephPub only, not pqcPub — §14.4).
    let keyid = calculer_keyid(sender_ed_priv, domaines, &eph_pub_raw)?;

    // 6. Hybrid KDF + 7. Encrypt.
    let (chacha_key, nonce) = kdf_hybride(&shared_mlkem, &shared_x, &enc_pqc, &eph_pub_raw);
    let aead = ChaCha20Poly1305::new_from_slice(&chacha_key).expect("cle de 32 octets");
    let ct = aead
        .encrypt(Nonce::<ChaCha20Poly1305>::from_slice(&nonce), cle_secrete.as_ref())
        .map_err(|e| Error::from(e))?;

    // 8. Hybrid entry dict.
    Ok(CleEntreeV2 {
        keyId: b64url_encode(&keyid),
        version: CLE_ENTREE_VERSION,
        domaines: domaines.to_vec(),
        ephPub: b64url_encode(&eph_pub_raw),
        ephAlgo: eph_algo.to_string(),
        nonce: b64url_encode(&nonce),
        ct: b64url_encode(&ct),
        pqcPub: Some(b64url_encode(&enc_pqc)),
        pqcAlgo: Some(param.algo().to_string()),
    })
}

// ---------------------------------------------------------------------------
// Decryption (§9.3)
// ---------------------------------------------------------------------------

/// Common first steps on both decrypt paths: structural checks, `keyId`
/// signature verification, and field decoding.
/// Returns (eph_pub_raw, eph_algo, nonce, ct).
fn valider_et_dechiffrer_champs(
    entry: &CleEntreeV2,
    cle_ed25519_duv: &VerifyingKey,
) -> Result<(Vec<u8>, Id, Vec<u8>, Vec<u8>), Error> {
    if entry.version != CLE_ENTREE_VERSION {
        return Err(Error::Str("cle_entree: version d'entree de cle inattendue"));
    }

    // 1. Verify the keyId signature against the reconstructed payload.
    let eph_pub_raw = b64url_decode(&entry.ephPub)?;
    verifier_keyid(cle_ed25519_duv, &entry.keyId, &entry.domaines, &eph_pub_raw)?;

    let eph_algo = algo_ephemere_vers_id(&entry.ephAlgo)?;
    let nonce = b64url_decode(&entry.nonce)?;
    let ct = b64url_decode(&entry.ct)?;
    if nonce.len() != TAILLE_NONCE {
        return Err(Error::Str("cle_entree: taille nonce invalide (12 octets attendus)"));
    }
    Ok((eph_pub_raw, eph_algo, nonce, ct))
}

/// Decrypt a classical-only V2 entry with the recipient's X25519/X448 private key.
pub fn dechiffrer_cle_secrete_v2(
    entry: &CleEntreeV2,
    recipient_x_priv: &PKey<Private>,
    cle_ed25519_duv: &VerifyingKey,
) -> Result<[u8; TAILLE_CLE_SECRETE], Error> {
    if entry.est_hybride() {
        return Err(Error::Str(
            "cle_entree: entree hybride — utiliser dechiffrer_cle_secrete_v2_hybride",
        ));
    }
    dechiffrer_classique_interne(entry, recipient_x_priv, cle_ed25519_duv)
}

fn dechiffrer_classique_interne(
    entry: &CleEntreeV2,
    recipient_x_priv: &PKey<Private>,
    cle_ed25519_duv: &VerifyingKey,
) -> Result<[u8; TAILLE_CLE_SECRETE], Error> {
    let (eph_pub_raw, eph_algo, nonce, ct) = valider_et_dechiffrer_champs(entry, cle_ed25519_duv)?;

    if recipient_x_priv.id() != eph_algo {
        return Err(Error::Str("cle_entree: ephAlgo ne correspond pas a la cle privee"));
    }

    let eph_pub = PKey::public_key_from_raw_bytes(&eph_pub_raw, eph_algo)
        .map_err(Error::Openssl)?;
    let shared = ecdh_partage(recipient_x_priv.as_ref(), &eph_pub)?;
    let (chacha_key, expected_nonce) = kdf_classique(&shared, &eph_pub_raw);
    if nonce != expected_nonce {
        return Err(Error::Str("cle_entree: nonce ne correspond pas au KDF"));
    }

    let aead = ChaCha20Poly1305::new_from_slice(&chacha_key).expect("cle de 32 octets");
    let plaintext = aead
        .decrypt(Nonce::<ChaCha20Poly1305>::from_slice(&nonce), ct.as_ref())
        .map_err(|e| Error::from(e))?;
    if plaintext.len() != TAILLE_CLE_SECRETE {
        return Err(Error::Str("cle_entree: cle secrete dechiffree de taille inattendue"));
    }
    let mut out = [0u8; TAILLE_CLE_SECRETE];
    out.copy_from_slice(&plaintext);
    Ok(out)
}

/// Decrypt a hybrid V2 entry with the recipient's classical private key and
/// ML-KEM private key (PKCS#8 DER, e.g. read from a `*_private.pem`).
pub fn dechiffrer_cle_secrete_v2_hybride(
    entry: &CleEntreeV2,
    recipient_x_priv: &PKey<Private>,
    cle_pq_privee: &PKeyRef<Private>,
    cle_ed25519_duv: &VerifyingKey,
) -> Result<[u8; TAILLE_CLE_SECRETE], Error> {
    if !entry.est_hybride() {
        return Err(Error::Str(
            "cle_entree: entree sans champs PQC — utiliser dechiffrer_cle_secrete_v2",
        ));
    }

    let (eph_pub_raw, eph_algo, nonce, ct) = valider_et_dechiffrer_champs(entry, cle_ed25519_duv)?;

    if recipient_x_priv.id() != eph_algo {
        return Err(Error::Str("cle_entree: ephAlgo ne correspond pas a la cle privee"));
    }

    let enc_pqc = b64url_decode(entry.pqcPub.as_deref().unwrap_or(""))?;
    // Validate the declared algorithm; decapsuler_pkey enforces the key type.
    let _param = kem::MlkemParam::from_algo(entry.pqcAlgo.as_deref().unwrap_or(""))?;

    // ML-KEM decapsulation, then classical ECDH (order of fields in the KDF is
    // fixed by the design; order of computation here is irrelevant).
    let shared_mlkem = kem::decapsuler_pkey(cle_pq_privee, &enc_pqc)?;

    let eph_pub = PKey::public_key_from_raw_bytes(&eph_pub_raw, eph_algo)
        .map_err(Error::Openssl)?;
    let shared_x = ecdh_partage(recipient_x_priv.as_ref(), &eph_pub)?;

    let (chacha_key, expected_nonce) = kdf_hybride(&shared_mlkem, &shared_x, &enc_pqc, &eph_pub_raw);
    if nonce != expected_nonce {
        return Err(Error::Str("cle_entree: nonce ne correspond pas au KDF"));
    }

    let aead = ChaCha20Poly1305::new_from_slice(&chacha_key).expect("cle de 32 octets");
    let plaintext = aead
        .decrypt(Nonce::<ChaCha20Poly1305>::from_slice(&nonce), ct.as_ref())
        .map_err(|e| Error::from(e))?;
    if plaintext.len() != TAILLE_CLE_SECRETE {
        return Err(Error::Str("cle_entree: cle secrete dechiffree de taille inattendue"));
    }
    let mut out = [0u8; TAILLE_CLE_SECRETE];
    out.copy_from_slice(&plaintext);
    Ok(out)
}

// ---------------------------------------------------------------------------
// backupKeyId (§6.2.6, §11.6.2, D-008)
// ---------------------------------------------------------------------------

/// `backupKeyId = base64url(first 16 bytes of BLAKE2s-256(pub_key_bytes))` — 22 chars
/// (un-padded base64url, per §4.6).
///
/// BLAKE2s par choix (D-008 : BLAKE partout ou possible). `pub_key_bytes` are the
/// decoded raw `pubKeyClassical` bytes from the `setBackupPublicKey` command
/// (§11.6.2) — all parties hash the same bytes.
pub fn calculer_backup_key_id(pub_key_bytes: &[u8]) -> String {
    let mut h = [0u8; 32];
    hacher_bytes_into(pub_key_bytes, HachageCode::Blake2s256, &mut h);
    b64url_encode(&h[0..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey as EdSigningKey;

    fn cle_publique(privee: &PKey<Private>) -> PKey<Public> {
        let id = privee.id();
        let raw = privee.raw_public_key().unwrap();
        PKey::public_key_from_raw_bytes(&raw, id).unwrap()
    }

    fn sender_keys() -> (EdSigningKey, VerifyingKey) {
        let mut seed = [0u8; 32];
        openssl::rand::rand_bytes(&mut seed).unwrap();
        let sk = EdSigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    fn domaines() -> Vec<String> {
        vec!["domaine1".to_string(), "domaine2".to_string()]
    }

    #[test]
    fn roundtrip_classique_x25519() {
        let (sk, vk) = sender_keys();
        let recipient_prive = PKey::generate_x25519().unwrap();
        let recipient = cle_publique(&recipient_prive);

        let cle = [0xA5u8; TAILLE_CLE_SECRETE];
        let entry = chiffrer_cle_secrete_v2(&cle, &recipient, &sk, &domaines()).unwrap();

        assert_eq!(entry.version, 2);
        assert_eq!(entry.ephAlgo, "x25519");
        assert!(entry.pqcPub.is_none() && entry.pqcAlgo.is_none());
        // keyId base64url: 64 bytes -> 86 chars, alphabet pur.
        assert_eq!(entry.keyId.len(), 86);
        assert!(entry.keyId.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_'));

        let decrypted = dechiffrer_cle_secrete_v2(&entry, &recipient_prive, &vk).unwrap();
        assert_eq!(cle, decrypted);
    }

    #[test]
    fn roundtrip_classique_x448() {
        let (sk, vk) = sender_keys();
        let recipient_prive = PKey::generate_x448().unwrap();
        let recipient = cle_publique(&recipient_prive);

        let cle = [0x37u8; TAILLE_CLE_SECRETE];
        let entry = chiffrer_cle_secrete_v2(&cle, &recipient, &sk, &domaines()).unwrap();
        assert_eq!(entry.ephAlgo, "x448");

        let decrypted = dechiffrer_cle_secrete_v2(&entry, &recipient_prive, &vk).unwrap();
        assert_eq!(cle, decrypted);
    }

    #[test]
    fn roundtrip_hybride_x25519_mlkem768() {
        let (sk, vk) = sender_keys();
        let recipient_x_prive = PKey::generate_x25519().unwrap();
        let recipient_x = cle_publique(&recipient_x_prive);
        let (recipient_pq_priv, _pub_der, pub_raw) =
            kem::generer_mlkem(kem::MlkemParam::Mlkem768).unwrap();

        let cle = [0x11u8; TAILLE_CLE_SECRETE];
        let entry = chiffrer_cle_secrete_v2_hybride(
            &cle,
            &recipient_x,
            &pub_raw,
            "mlkem-768",
            &sk,
            &domaines(),
        )
        .unwrap();

        assert_eq!(entry.pqcAlgo.as_deref(), Some("mlkem-768"));
        let enc_pqc = b64url_decode(entry.pqcPub.as_ref().unwrap()).unwrap();
        assert_eq!(enc_pqc.len(), 1088); // ML-KEM-768 ciphertext

        let decrypted =
            dechiffrer_cle_secrete_v2_hybride(
                &entry,
                &recipient_x_prive,
                recipient_pq_priv.as_ref(),
                &vk,
            )
                .unwrap();
        assert_eq!(cle, decrypted);
    }

    #[test]
    fn roundtrip_json_wire() {
        let (sk, vk) = sender_keys();
        let recipient_prive = PKey::generate_x25519().unwrap();
        let recipient = cle_publique(&recipient_prive);
        let cle = [0x42u8; TAILLE_CLE_SECRETE];

        let entry = chiffrer_cle_secrete_v2(&cle, &recipient, &sk, &domaines()).unwrap();
        let json = entry.vers_json().unwrap();
        assert!(!json.contains("pqcPub"));
        let parsed = CleEntreeV2::depuis_json(&json).unwrap();
        assert_eq!(parsed, entry);

        let decrypted = dechiffrer_cle_secrete_v2(&parsed, &recipient_prive, &vk).unwrap();
        assert_eq!(cle, decrypted);
    }

    #[test]
    fn signature_verifie_domaines() {
        let (sk, vk) = sender_keys();
        let recipient_prive = PKey::generate_x25519().unwrap();
        let recipient = cle_publique(&recipient_prive);
        let cle = [0x00u8; TAILLE_CLE_SECRETE];

        let mut entry = chiffrer_cle_secrete_v2(&cle, &recipient, &sk, &domaines()).unwrap();
        // Tampering with the domain list must break keyId verification.
        entry.domaines = vec!["domaine2".to_string()];
        let err = dechiffrer_cle_secrete_v2(&entry, &recipient_prive, &vk).unwrap_err();
        assert!(format!("{err:?}").contains("signature keyId invalide"));
    }

    #[test]
    fn signature_verifie_ephpub() {
        let (sk, vk) = sender_keys();
        let recipient_prive = PKey::generate_x25519().unwrap();
        let recipient = cle_publique(&recipient_prive);
        let cle = [0x00u8; TAILLE_CLE_SECRETE];

        let mut entry = chiffrer_cle_secrete_v2(&cle, &recipient, &sk, &domaines()).unwrap();
        entry.ephPub = b64url_encode(&[0u8; 32]);
        let err = dechiffrer_cle_secrete_v2(&entry, &recipient_prive, &vk).unwrap_err();
        assert!(format!("{err:?}").contains("signature keyId invalide"));
    }

    #[test]
    fn mauvais_envoyeur_rejete() {
        let (sk, _vk) = sender_keys();
        let (_sk2, vk2) = sender_keys();
        let recipient_prive = PKey::generate_x25519().unwrap();
        let recipient = cle_publique(&recipient_prive);
        let cle = [0x00u8; TAILLE_CLE_SECRETE];

        let entry = chiffrer_cle_secrete_v2(&cle, &recipient, &sk, &domaines()).unwrap();
        assert!(dechiffrer_cle_secrete_v2(&entry, &recipient_prive, &vk2).is_err());
    }

    #[test]
    fn input_signe_canonique() {
        let dom = domaines();
        let eph = [0x42u8; 32];
        let input = construire_input_signe(&dom, &eph).unwrap();
        let attendu = b"mg-key-[\"domaine1\",\"domaine2\"]";
        assert_eq!(&input[..attendu.len()], attendu);
        assert_eq!(input.len(), attendu.len() + 32);
        assert_eq!(&input[input.len() - 32..], &eph);
    }

    #[test]
    fn backup_key_id_blake2s_22_caracteres() {
        let id = calculer_backup_key_id(&[0xABu8; 56]);
        // 16 bytes of base64url *sans remplissage* = 22 caracteres
        // (topology's `base64_url::encode` is also un-padded).
        assert_eq!(id.len(), 22);
        // Deterministic.
        assert_eq!(id, calculer_backup_key_id(&[0xABu8; 56]));
        // Different keys -> different ids.
        assert_ne!(id, calculer_backup_key_id(&[0xACu8; 56]));
    }
}
