//! V2 key-entry primitives (docs/pqc_design.md §4, §9, §16).
//!
//! A `CleEntreeV2` is a flat JSON dict — no binary blob packing, no multibase
//! markers. All binary fields are base64url (RFC 4648, no padding). The
//! `keyId` IS the Ed25519 signature over `"mg-key-" || json(domaines) || ephPub`,
//! so it serves as both signature and key identifier (domain non-repudiation, §4.4).
//!
//! PQC is opt-in per key entry: classical-only entries omit `pqcEncPub`/`pqcEncAlgo`;
//! hybrid entries include them (X25519/X448 ECDH + ML-KEM, §9.2/§9.3).
//!
//! **Boundary rule (structfix §3.4)**: entry structs are nested values in
//! envelopes/documents — never serialized to a string and stuffed into a
//! string field.
//!
//! See docs/decisions.md D-001..D-009 for implementation rationale.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as b64url_engine, Engine as _};
use chacha20poly1305::{aead::{Aead, KeyInit, Nonce}, ChaCha20Poly1305};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use openssl::derive::Deriver;
use openssl::pkey::{PKey, PKeyRef, Private, Public};
use serde::{Deserialize, Serialize};

use crate::cle_x::{self, AlgoCleX};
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
/// Field names are camelCase to match the wire format exactly. `pqcEncPub`/`pqcEncAlgo`
/// are absent for classical-only entries.
///
/// **Boundary rule (structfix §3.4)**: this struct is **never** converted to a
/// string for storage or transport — envelope and persistence code serializes it
/// as a nested value (`clesV2` map entries, BSON subdocuments). `vers_json()` /
/// `depuis_json()` exist for logging/debug and legacy compatibility only.
/// Important: The fields MUST remain in alphabetical order for message json validation to work in
/// the Dechiffrage section of the MilleGrilles message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CleEntreeV2 {
    /// Base64url ChaCha20-Poly1305 ciphertext + tag.
    pub ct: String,
    pub domaines: Vec<String>,
    /// Classical KEM algorithm: `"x25519"`, `"x448"`, `"secp384r1"` or
    /// `"secp521r1"` (§4.2, D-005 — noms [`AlgoCleX::nom`]).
    pub encAlgo: String,
    /// Base64url classical ephemeral public key (32B X25519, 56B X448,
    /// 96B P-384, 132B P-521 — X||Y pour les courbes EC, voir [`cle_x`]).
    pub encPub: String,
    /// Base64url 64-byte Ed25519 signature (also the key identifier).
    pub keyId: String,
    /// Base64url 12-byte ChaCha20-Poly1305 nonce (random, CSPRNG-generated, D-004).
    pub nonce: String,
    /// Hybrid only: `"mlkem-512"` | `"mlkem-768"` | `"mlkem-1024"`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pqcEncAlgo: Option<String>,
    /// Hybrid only: base64url ML-KEM ciphertext.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pqcEncPub: Option<String>,
    pub version: u8,
}

impl CleEntreeV2 {
    pub fn est_hybride(&self) -> bool {
        self.pqcEncPub.is_some() && self.pqcEncAlgo.is_some()
    }

    /// Serialize to a JSON string. **Debug/logging and legacy shims only**
    /// (structfix §3.4) — envelope and persistence code must nest the struct
    /// as a value, never embed its serialization in a string field.
    pub fn vers_json(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(Error::SerdeJson)
    }

    /// Parse from a JSON string. **Debug/logging and legacy shims only**
    /// (structfix §3.4).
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

/// Classical KDF: `blake2s-256(shared || ephPub)` -> chacha_key (nonce is random, D-004).
fn kdf_classique(shared: &[u8], eph_pub: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(shared.len() + eph_pub.len());
    buf.extend_from_slice(shared);
    buf.extend_from_slice(eph_pub);
    let mut h = [0u8; 32];
    hacher_bytes_into(&buf, HachageCode::Blake2s256, &mut h);
    h
}

/// Hybrid KDF: `blake2s-256(pqckey_shared || x25519_shared || enc_pqc || ephPub)`.
fn kdf_hybride(
    pqckey_shared: &[u8],
    shared: &[u8],
    enc_pqc: &[u8],
    eph_pub: &[u8],
) -> [u8; 32] {
    let mut buf =
        Vec::with_capacity(pqckey_shared.len() + shared.len() + enc_pqc.len() + eph_pub.len());
    buf.extend_from_slice(pqckey_shared);
    buf.extend_from_slice(shared);
    buf.extend_from_slice(enc_pqc);
    buf.extend_from_slice(eph_pub);
    let mut h = [0u8; 32];
    hacher_bytes_into(&buf, HachageCode::Blake2s256, &mut h);
    h
}

// ---------------------------------------------------------------------------
// ECDH helpers (X25519 / X448 / P-384 / P-521, independent keys — no Ed->X
// conversion). La discrimination par algorithme passe par [`AlgoCleX`] (module
// cle_x) : les cles EC partagent `Id::EC` cote OpenSSL, la courbe est dans le
// groupe, et `EVP_PKEY_size` n'est pas la longueur du secret ECDH pour EC.
// ---------------------------------------------------------------------------

fn algo_ephemere_vers_algo(nom: &str) -> Result<AlgoCleX, Error> {
    AlgoCleX::depuis_nom(nom).ok_or(Error::Str("cle_entree: algorithme ephemere inconnu"))
}

/// Raw ECDH shared secret (not hashed — the KDF hashes the concatenation, §14.3).
/// La longueur du secret est portee par [`AlgoCleX::ecdh_secret_len`].
fn ecdh_partage(
    cle_privee: &PKeyRef<Private>,
    peer_publique: &PKey<Public>,
    algo: AlgoCleX,
) -> Result<Vec<u8>, Error> {
    let mut deriver = Deriver::new(cle_privee).map_err(Error::Openssl)?;
    deriver.set_peer(peer_publique).map_err(Error::Openssl)?;
    let mut secret = vec![0u8; algo.ecdh_secret_len()];
    deriver.derive(&mut secret).map_err(Error::Openssl)?;
    Ok(secret)
}

// ---------------------------------------------------------------------------
// Encryption (§9.1 classical, §9.2 hybrid)
// ---------------------------------------------------------------------------

/// Encrypt a 32-byte secret to a recipient's classical public key (X25519,
/// X448, P-384 or P-521).
///
/// `recipient_x_pub` is the key extracted from certificate extension OID
/// 1.2.3.4.7 (§7.2). The returned entry is classical-only (no `pqcEncPub`).
pub fn chiffrer_cle_secrete_v2(
    cle_secrete: &[u8; TAILLE_CLE_SECRETE],
    recipient_x_pub: &PKey<Public>,
    sender_ed_priv: &SigningKey,
    domaines: &[String],
) -> Result<CleEntreeV2, Error> {
    let eph_algo = cle_x::algo_depuis_cle(recipient_x_pub.as_ref())?;

    // 2. Ephemeral keypair (same curve as the recipient classical key).
    let eph = cle_x::generer_pair_ephemere(eph_algo)?;
    let eph_pub_raw = cle_x::cle_publique_brute(eph.as_ref(), eph_algo)?;

    // 3. ECDH shared secret.
    let shared = ecdh_partage(eph.as_ref(), recipient_x_pub, eph_algo)?;

    // 4. Sign the payload -> keyId.
    let keyid = calculer_keyid(sender_ed_priv, domaines, &eph_pub_raw)?;

    // 5. KDF (key only) + 6. Random nonce + 7. Encrypt.
    let chacha_key = kdf_classique(&shared, &eph_pub_raw);
    let mut nonce_bytes = [0u8; TAILLE_NONCE];
    openssl::rand::rand_bytes(&mut nonce_bytes).expect("rand_bytes failed"); // Random nonce (D-004)
    let aead = ChaCha20Poly1305::new_from_slice(&chacha_key).expect("cle de 32 octets");
    let ct = aead
        .encrypt(Nonce::<ChaCha20Poly1305>::from_slice(&nonce_bytes), cle_secrete.as_ref())
        .map_err(|e| Error::from(e))?;

    // 7. Entry dict.
    Ok(CleEntreeV2 {
        keyId: b64url_encode(&keyid),
        version: CLE_ENTREE_VERSION,
        domaines: domaines.to_vec(),
        encPub: b64url_encode(&eph_pub_raw),
        encAlgo: eph_algo.nom().to_string(),
        nonce: b64url_encode(&nonce_bytes),
        ct: b64url_encode(&ct),
        pqcEncPub: None,
        pqcEncAlgo: None,
    })
}

/// Encrypt a 32-byte secret to a recipient with both a classical public key
/// (OID 1.2.3.4.7 — X25519, X448, P-384 or P-521) and an ML-KEM public key
/// (OID 1.2.3.4.8, raw bytes).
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
    let eph_algo = cle_x::algo_depuis_cle(recipient_x_pub.as_ref())?;
    let param = kem::MlkemParam::from_algo(pqc_algo)?;

    // 2. Ephemeral classical keypair.
    let eph = cle_x::generer_pair_ephemere(eph_algo)?;
    let eph_pub_raw = cle_x::cle_publique_brute(eph.as_ref(), eph_algo)?;

    // 3. ML-KEM encapsulation.
    let (enc_pqc, shared_pqckey) = kem::encapsuler_raw(param, recipient_pq_pub_raw)?;

    // 4. Classical ECDH.
    let shared_x = ecdh_partage(eph.as_ref(), recipient_x_pub, eph_algo)?;

    // 5. Sign the payload -> keyId (covers ephPub only, not pqcPub — §14.4).
    let keyid = calculer_keyid(sender_ed_priv, domaines, &eph_pub_raw)?;

    // 6. Hybrid KDF (key only) + 7. Random nonce + 8. Encrypt.
    let chacha_key = kdf_hybride(&shared_pqckey, &shared_x, &enc_pqc, &eph_pub_raw);
    let mut nonce_bytes = [0u8; TAILLE_NONCE];
    openssl::rand::rand_bytes(&mut nonce_bytes).expect("rand_bytes failed"); // Random nonce (D-004)
    let aead = ChaCha20Poly1305::new_from_slice(&chacha_key).expect("cle de 32 octets");
    let ct = aead
        .encrypt(Nonce::<ChaCha20Poly1305>::from_slice(&nonce_bytes), cle_secrete.as_ref())
        .map_err(|e| Error::from(e))?;

    // 8. Hybrid entry dict.
    Ok(CleEntreeV2 {
        keyId: b64url_encode(&keyid),
        version: CLE_ENTREE_VERSION,
        domaines: domaines.to_vec(),
        encPub: b64url_encode(&eph_pub_raw),
        encAlgo: eph_algo.nom().to_string(),
        nonce: b64url_encode(&nonce_bytes),
        ct: b64url_encode(&ct),
        pqcEncPub: Some(b64url_encode(&enc_pqc)),
        pqcEncAlgo: Some(param.algo().to_string()),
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
) -> Result<(Vec<u8>, AlgoCleX, Vec<u8>, Vec<u8>), Error> {
    if entry.version != CLE_ENTREE_VERSION {
        return Err(Error::Str("cle_entree: version d'entree de cle inattendue"));
    }

    // 1. Verify the keyId signature against the reconstructed payload.
    let eph_pub_raw = b64url_decode(&entry.encPub)?;
    verifier_keyid(cle_ed25519_duv, &entry.keyId, &entry.domaines, &eph_pub_raw)?;

    let eph_algo = algo_ephemere_vers_algo(&entry.encAlgo)?;
    let nonce = b64url_decode(&entry.nonce)?;
    let ct = b64url_decode(&entry.ct)?;
    if nonce.len() != TAILLE_NONCE {
        return Err(Error::Str("cle_entree: taille nonce invalide (12 octets attendus)"));
    }
    Ok((eph_pub_raw, eph_algo, nonce, ct))
}

/// Verifie que la cle privee du destinataire porte bien l'algorithme attendu
/// (`eph_algo` de l'entree) — fail-closed.
fn verifier_correspondance_cle_privee(
    recipient_x_priv: &PKey<Private>,
    eph_algo: AlgoCleX,
) -> Result<(), Error> {
    let algo_priv = cle_x::algo_depuis_cle(recipient_x_priv.as_ref())
        .map_err(|_| Error::Str("cle_entree: cle privee du destinataire non supportee"))?;
    if algo_priv != eph_algo {
        return Err(Error::Str("cle_entree: ephAlgo ne correspond pas a la cle privee"));
    }
    Ok(())
}

/// Decrypt a classical-only V2 entry with the recipient's classical private
/// key (X25519, X448, P-384 or P-521).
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

    verifier_correspondance_cle_privee(recipient_x_priv, eph_algo)?;

    let eph_pub = cle_x::pkey_publique_depuis_brut(eph_algo, &eph_pub_raw)?;
    let shared = ecdh_partage(recipient_x_priv.as_ref(), &eph_pub, eph_algo)?;
    let chacha_key = kdf_classique(&shared, &eph_pub_raw);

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

    verifier_correspondance_cle_privee(recipient_x_priv, eph_algo)?;

    let enc_pqc = b64url_decode(entry.pqcEncPub.as_deref().unwrap_or(""))?;
    // Validate the declared algorithm; decapsuler_pkey enforces the key type.
    let _param = kem::MlkemParam::from_algo(entry.pqcEncAlgo.as_deref().unwrap_or(""))?;

    // ML-KEM decapsulation, then classical ECDH (order of fields in the KDF is
    // fixed by the design; order of computation here is irrelevant).
    let shared_pqckey = kem::decapsuler_pkey(cle_pq_privee, &enc_pqc)?;

    let eph_pub = cle_x::pkey_publique_depuis_brut(eph_algo, &eph_pub_raw)?;
    let shared_x = ecdh_partage(recipient_x_priv.as_ref(), &eph_pub, eph_algo)?;

    let chacha_key = kdf_hybride(&shared_pqckey, &shared_x, &enc_pqc, &eph_pub_raw);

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

// ---------------------------------------------------------------------------
// Backup wrap (§11.3, D-020/D-021)
// ---------------------------------------------------------------------------

/// Payload encrypted to the **system backup key** (X448 + ML-KEM), stored in
/// the CA transaction `backup_ct` field (§6.2.6). Self-contained: carries
/// everything needed to re-derive `data_key` from the backup secret key.
///
/// Unlike key entries, the backup wrap has **no keyId signature** — the CA
/// creates it server-side (the client has no backup key access, D-013).
///
/// KDF (§11.3): `data_key = BLAKE2s-256(x448_shared || pqckey_shared)`.
/// Note this differs from the key-entry hybrid KDF (D-004): the backup wrap
/// does not mix the ciphertext / ephemeral-pub into the KDF input.
///
/// Field names use the unified camelCase vocabulary shared with `CleEntreeV2`
/// (structfix §3.3: `encPub`, `encAlgo`, `pqcEncPub`, `pqcEncAlgo`, `nonce`,
/// `ct`) — the former snake_case names (`eph_pub`, `pqc_pub`, ...) drifted
/// from the wire struct and are gone. Storage (KeyMaster CA tables / redo-log)
/// maps these fields to top-level BinData subdocument fields (DB doc §2.2/A2),
/// **not** to a JSON string.
///
/// **Boundary rule (structfix §3.4)**: never serialized to a string for
/// storage or transport — `vers_json()`/`depuis_json()` are debug/legacy only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EntreeBackupV1 {
    /// Base64url X448 ephemeral public key (56 bytes).
    pub encPub: String,
    /// Classical KEM algorithm — `"x448"` for the system backup key (§11.4).
    pub encAlgo: String,
    /// Base64url ML-KEM ciphertext.
    pub pqcEncPub: String,
    /// ML-KEM parameter, e.g. `"mlkem-1024"` (§11.4).
    pub pqcEncAlgo: String,
    /// Base64url 12-byte ChaCha20-Poly1305 nonce (random, CSPRNG, D-004).
    pub nonce: String,
    /// Base64url ChaCha20-Poly1305 ciphertext + tag of the 32-byte secret.
    pub ct: String,
}

impl EntreeBackupV1 {
    /// Serialize to a JSON string. **Debug/logging and legacy shims only**
    /// (structfix §3.4) — persistence must nest the struct (BSON subdocument),
    /// never embed its serialization in a string field.
    pub fn vers_json(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(Error::SerdeJson)
    }

    /// Parse from a JSON string. **Debug/logging and legacy shims only**
    /// (structfix §3.4).
    pub fn depuis_json(s: &str) -> Result<Self, Error> {
        serde_json::from_str(s).map_err(Error::SerdeJson)
    }
}

/// Encrypt a 32-byte secret to the system backup key (X448 ECDH + ML-KEM
/// encapsulation). Used by the CA to produce `backup_ct` (D-021).
///
/// `backup_x_pub` must be X448 (§11.4); `backup_pq_pub_raw` is the raw
/// (non-SPKI) ML-KEM public key as distributed by CoreTopologie.
pub fn chiffrer_cle_secrete_backup(
    cle_secrete: &[u8; TAILLE_CLE_SECRETE],
    backup_x_pub: &PKey<Public>,
    backup_pq_pub_raw: &[u8],
    pqc_algo: &str,
) -> Result<EntreeBackupV1, Error> {
    let algo = cle_x::algo_depuis_cle(backup_x_pub.as_ref())?;
    if algo != AlgoCleX::X448 {
        return Err(Error::Str("cle_entree: cle classique de backup doit etre X448 (§11.4)"));
    }
    let param = kem::MlkemParam::from_algo(pqc_algo)?;

    // X448 ephemeral keypair + ECDH.
    let eph = cle_x::generer_pair_ephemere(algo)?;
    let eph_pub_raw = cle_x::cle_publique_brute(eph.as_ref(), algo)?;
    let shared_x = ecdh_partage(eph.as_ref(), backup_x_pub, algo)?;

    // ML-KEM encapsulation.
    let (enc_pqc, shared_pqckey) = kem::encapsuler_raw(param, backup_pq_pub_raw)?;

    // data_key = BLAKE2s-256(x448_shared || pqckey_shared) (§11.3).
    let data_key = kdf_backup(&shared_x, &shared_pqckey);

    // Random nonce + encrypt.
    let mut nonce_bytes = [0u8; TAILLE_NONCE];
    openssl::rand::rand_bytes(&mut nonce_bytes).expect("rand_bytes failed"); // Random nonce (D-004)
    let aead = ChaCha20Poly1305::new_from_slice(&data_key).expect("cle de 32 octets");
    let ct = aead
        .encrypt(Nonce::<ChaCha20Poly1305>::from_slice(&nonce_bytes), cle_secrete.as_ref())
        .map_err(|e| Error::from(e))?;

    Ok(EntreeBackupV1 {
        encPub: b64url_encode(&eph_pub_raw),
        // Stamp the algorithm from the backup key itself (§11.4 gate above),
        // never a hard-coded literal — swift migration to a new classical
        // algorithm only touches the gate.
        encAlgo: algo.nom().to_string(),
        pqcEncPub: b64url_encode(&enc_pqc),
        pqcEncAlgo: param.algo().to_string(),
        nonce: b64url_encode(&nonce_bytes),
        ct: b64url_encode(&ct),
    })
}

/// Decrypt a backup-wrapped secret with the backup secret key (X448 private +
/// ML-KEM private). This is the restore path (D-022, offline recovery).
pub fn dechiffrer_cle_secrete_backup(
    entree: &EntreeBackupV1,
    backup_x_priv: &PKey<Private>,
    backup_pq_priv: &PKeyRef<Private>,
) -> Result<[u8; TAILLE_CLE_SECRETE], Error> {
    let algo = cle_x::algo_depuis_cle(backup_x_priv.as_ref())?;
    if algo != AlgoCleX::X448 {
        return Err(Error::Str("cle_entree: cle classique de backup doit etre X448 (§11.4)"));
    }
    let _param = kem::MlkemParam::from_algo(&entree.pqcEncAlgo)?;

    let eph_pub_raw = b64url_decode(&entree.encPub)?;
    let enc_pqc = b64url_decode(&entree.pqcEncPub)?;
    let nonce = b64url_decode(&entree.nonce)?;
    let ct = b64url_decode(&entree.ct)?;
    if nonce.len() != TAILLE_NONCE {
        return Err(Error::Str("cle_entree: taille nonce invalide (12 octets attendus)"));
    }

    // ML-KEM decapsulation + X448 ECDH.
    let shared_pqckey = kem::decapsuler_pkey(backup_pq_priv, &enc_pqc)?;
    let eph_pub = cle_x::pkey_publique_depuis_brut(algo, &eph_pub_raw)?;
    let shared_x = ecdh_partage(backup_x_priv.as_ref(), &eph_pub, algo)?;

    // data_key = BLAKE2s-256(x448_shared || pqckey_shared) (§11.3).
    let data_key = kdf_backup(&shared_x, &shared_pqckey);

    let aead = ChaCha20Poly1305::new_from_slice(&data_key).expect("cle de 32 octets");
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

/// Backup KDF (§11.3): `blake2s-256(x448_shared || pqckey_shared)`.
fn kdf_backup(shared_x: &[u8], shared_pqckey: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(shared_x.len() + shared_pqckey.len());
    buf.extend_from_slice(shared_x);
    buf.extend_from_slice(shared_pqckey);
    let mut h = [0u8; 32];
    hacher_bytes_into(&buf, HachageCode::Blake2s256, &mut h);
    h
}

// ---------------------------------------------------------------------------
// Arbitrary-length backup wrap (D-037 — Ksym CA entry)
// ---------------------------------------------------------------------------

/// X448 public key size in bytes (ephemeral, in the packed blob).
const X448_PUB_LEN: usize = 56;
/// ChaCha20-Poly1305 tag size in bytes.
const POLY1305_TAG_LEN: usize = 16;

/// Result of [`chiffrer_payload_backup`] — the two wrap halves, plus the
/// stamped PQC algorithm. Callers store the halves as separate fields
/// (e.g. the KeyMaster configuration table's `enc_key` / `pqc_key.ct`).
#[derive(Debug, Clone, PartialEq)]
pub struct PayloadBackupChiffre {
    /// Packed classical blob: `[eph_pub_x448: 56][nonce: 12][ct+tag: var]`.
    pub blob: Vec<u8>,
    /// ML-KEM encapsulation ciphertext (1568 bytes for ML-KEM-1024).
    pub enc_pqc: Vec<u8>,
    /// PQC algorithm — stamped from the parsed parameter, never hard-coded.
    pub pqc_algo: String,
}

/// Encrypt an **arbitrary-length** payload to the system backup key using the
/// true hybrid construction of §11.3 (same as [`chiffrer_cle_secrete_backup`],
/// minus the 32-byte payload cap): ephemeral X448 ECDH + ML-KEM encapsulation,
/// `data_key = kdf_backup(shared_x, shared_pqckey) = BLAKE2s-256(x448_shared ||
/// pqckey_shared)`, ChaCha20-Poly1305 with a random 12-byte nonce.
///
/// Used by the KeyMaster for the configuration table's CA entry (D-037): the
/// serialized Ksym (~6 KB) must be protected such that decryption requires
/// **both** backup private keys. Fail-closed by construction — there is no
/// classical-only path: a wrong (or missing) key on either side yields a wrong
/// KDF input and fails the AEAD tag.
///
/// `backup_x_pub` must be X448 (§11.4); `backup_pq_pub_raw` is the raw
/// (non-SPKI) ML-KEM public key as distributed by CoreTopologie.
pub fn chiffrer_payload_backup(
    payload: &[u8],
    backup_x_pub: &PKey<Public>,
    backup_pq_pub_raw: &[u8],
    pqc_algo: &str,
) -> Result<PayloadBackupChiffre, Error> {
    let algo = cle_x::algo_depuis_cle(backup_x_pub.as_ref())?;
    if algo != AlgoCleX::X448 {
        return Err(Error::Str("cle_entree: cle classique de backup doit etre X448 (§11.4)"));
    }
    let param = kem::MlkemParam::from_algo(pqc_algo)?;

    // X448 ephemeral keypair + ECDH.
    let eph = cle_x::generer_pair_ephemere(algo)?;
    let eph_pub_raw = cle_x::cle_publique_brute(eph.as_ref(), algo)?;
    let shared_x = ecdh_partage(eph.as_ref(), backup_x_pub, algo)?;

    // ML-KEM encapsulation.
    let (enc_pqc, shared_pqckey) = kem::encapsuler_raw(param, backup_pq_pub_raw)?;

    // data_key = BLAKE2s-256(x448_shared || pqckey_shared) (§11.3).
    let data_key = kdf_backup(&shared_x, &shared_pqckey);

    // Random nonce + encrypt (arbitrary length).
    let mut nonce_bytes = [0u8; TAILLE_NONCE];
    openssl::rand::rand_bytes(&mut nonce_bytes).expect("rand_bytes failed"); // Random nonce (D-004)
    let aead = ChaCha20Poly1305::new_from_slice(&data_key).expect("cle de 32 octets");
    let ct = aead
        .encrypt(Nonce::<ChaCha20Poly1305>::from_slice(&nonce_bytes), payload)
        .map_err(|e| Error::from(e))?;

    // Packed blob: [eph_pub][nonce: 12][ct+tag: var].
    let mut blob = Vec::with_capacity(eph_pub_raw.len() + TAILLE_NONCE + ct.len());
    blob.extend_from_slice(&eph_pub_raw);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);

    Ok(PayloadBackupChiffre {
        blob,
        enc_pqc,
        pqc_algo: param.algo().to_string(),
    })
}

/// Decrypt a payload produced by [`chiffrer_payload_backup`] with the backup
/// secret key. **Both** private halves are required (D-037): the X448 ECDH and
/// the ML-KEM decapsulation both feed the KDF — missing or wrong either one
/// fails the AEAD tag (no classical-only fallback exists).
///
/// This is the restore path (D-022, offline recovery).
///
/// `blob` format: `[eph_pub_x448: 56][nonce: 12][ct+tag: var]`; `enc_pqc` is
/// the ML-KEM encapsulation ciphertext.
pub fn dechiffrer_payload_backup(
    blob: &[u8],
    enc_pqc: &[u8],
    backup_x_priv: &PKey<Private>,
    backup_pq_priv: &PKeyRef<Private>,
) -> Result<Vec<u8>, Error> {
    let algo = cle_x::algo_depuis_cle(backup_x_priv.as_ref())?;
    if algo != AlgoCleX::X448 {
        return Err(Error::Str("cle_entree: cle classique de backup doit etre X448 (§11.4)"));
    }
    if blob.len() < X448_PUB_LEN + TAILLE_NONCE + POLY1305_TAG_LEN {
        return Err(Error::Str("cle_entree: blob de backup trop court"));
    }

    // Extract ephemeral public key, nonce and ciphertext.
    let eph_pub_raw = &blob[..X448_PUB_LEN];
    let nonce = &blob[X448_PUB_LEN..X448_PUB_LEN + TAILLE_NONCE];
    let ct = &blob[X448_PUB_LEN + TAILLE_NONCE..];

    // ML-KEM decapsulation (backup ML-KEM private key).
    let shared_pqckey = kem::decapsuler_pkey(backup_pq_priv, enc_pqc)?;

    // X448 ECDH (backup X448 private key) against the published ephemeral key.
    let eph_pub = cle_x::pkey_publique_depuis_brut(algo, eph_pub_raw)?;
    let shared_x = ecdh_partage(backup_x_priv.as_ref(), &eph_pub, algo)?;

    // data_key = BLAKE2s-256(x448_shared || pqckey_shared) (§11.3).
    let data_key = kdf_backup(&shared_x, &shared_pqckey);

    let aead = ChaCha20Poly1305::new_from_slice(&data_key).expect("cle de 32 octets");
    aead.decrypt(Nonce::<ChaCha20Poly1305>::from_slice(nonce), ct)
        .map_err(|e| Error::from(e))
}

// ---------------------------------------------------------------------------
// Domain backup secret derivation (§4.0, D-020)
// ---------------------------------------------------------------------------

/// Result of deriving a **domain backup secret** from the system backup public
/// key (D-020, layer 2).
///
/// The secret is `kdf_backup(shared_x, shared_pqckey)` — identical to the
/// `data_key` of §11.3 — and is derived (not generated), so it is recoverable
/// from the backup secret key alone. `enc_pub` / `pqc_enc_pub` are the
/// re-derivation material: they are published in the backup file header so an
/// offline restore can recompute the secret via ECDH symmetry (D-022) without
/// the ephemeral private key or the ML-KEM encapsulation randomness.
#[derive(Debug, Clone, PartialEq)]
pub struct DerivationSecretBackup {
    /// 32-byte domain backup secret.
    pub secret: [u8; TAILLE_CLE_SECRETE],
    /// Base64url raw classical ephemeral public key (X448: 56 bytes) — header field.
    pub enc_pub: String,
    /// Base64url PQC ciphertext — header field.
    pub pqc_enc_pub: String,
    /// PQC parameter used (`"mlkem-1024"`, …) — header field.
    pub pqc_enc_algo: String,
}

/// Derive the domain backup secret from the system backup **public** key
/// (X448 ECDH + ML-KEM encapsulation). Generates a fresh ephemeral X448 keypair
/// and a fresh ML-KEM encapsulation; returns the secret plus the re-derivation
/// material (`enc_pub`, `pqc_enc_pub`) to publish in the backup header.
///
/// `backup_x_pub` must be X448 (§11.4); `backup_pq_pub_raw` is the raw (non-SPKI)
/// ML-KEM public key as distributed by CoreTopologie.
pub fn derivar_secret_backup_domaine(
    backup_x_pub: &PKey<Public>,
    backup_pq_pub_raw: &[u8],
    pqc_algo: &str,
) -> Result<DerivationSecretBackup, Error> {
    let algo = cle_x::algo_depuis_cle(backup_x_pub.as_ref())?;
    if algo != AlgoCleX::X448 {
        return Err(Error::Str("cle_entree: cle classique de backup doit etre X448 (§11.4)"));
    }
    let param = kem::MlkemParam::from_algo(pqc_algo)?;

    // X448 ephemeral keypair + ECDH against the backup public key.
    let eph = cle_x::generer_pair_ephemere(algo)?;
    let eph_pub_raw = cle_x::cle_publique_brute(eph.as_ref(), algo)?;
    let shared_x = ecdh_partage(eph.as_ref(), backup_x_pub, algo)?;

    // ML-KEM encapsulation against the backup public key.
    let (enc_pqc, shared_pqckey) = kem::encapsuler_raw(param, backup_pq_pub_raw)?;

    // secret = data_key = BLAKE2s-256(x448_shared || pqckey_shared) (§11.3).
    let secret = kdf_backup(&shared_x, &shared_pqckey);

    Ok(DerivationSecretBackup {
        secret,
        enc_pub: b64url_encode(&eph_pub_raw),
        pqc_enc_pub: b64url_encode(&enc_pqc),
        pqc_enc_algo: param.algo().to_string(),
    })
}

/// Offline recovery (D-022): re-derive the domain backup secret from the backup
/// file header re-derivation material and the backup **secret** key.
///
/// Uses ECDH symmetry — `ECDH(backup_x_priv, eph_pub) == ECDH(eph_priv,
/// backup_x_pub)` — and ML-KEM decapsulation, so the ephemeral private key and
/// encapsulation randomness are not needed:
/// `shared_x = ECDH(backup_x_priv, eph_pub)`, `shared_pq = Decaps(backup_pq_priv, enc)`.
pub fn deduire_secret_backup_domaine(
    backup_x_priv: &PKey<Private>,
    backup_pq_priv: &PKeyRef<Private>,
    enc_pub_b64: &str,
    pqc_enc_b64: &str,
) -> Result<[u8; TAILLE_CLE_SECRETE], Error> {
    let algo = cle_x::algo_depuis_cle(backup_x_priv.as_ref())?;
    if algo != AlgoCleX::X448 {
        return Err(Error::Str("cle_entree: cle classique de backup doit etre X448 (§11.4)"));
    }

    let eph_pub_raw = b64url_decode(enc_pub_b64)?;
    let enc_pqc = b64url_decode(pqc_enc_b64)?;

    // ML-KEM decapsulation.
    let shared_pqckey = kem::decapsuler_pkey(backup_pq_priv, &enc_pqc)?;

    // X448 ECDH against the published ephemeral public key.
    let eph_pub = cle_x::pkey_publique_depuis_brut(algo, &eph_pub_raw)?;
    let shared_x = ecdh_partage(backup_x_priv.as_ref(), &eph_pub, algo)?;

    Ok(kdf_backup(&shared_x, &shared_pqckey))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey as EdSigningKey;

    fn cle_publique(privee: &PKey<Private>) -> PKey<Public> {
        let algo = cle_x::algo_depuis_cle(privee.as_ref()).unwrap();
        let raw = cle_x::cle_publique_brute(privee.as_ref(), algo).unwrap();
        cle_x::pkey_publique_depuis_brut(algo, &raw).unwrap()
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
        assert_eq!(entry.encAlgo, "x25519");
        assert!(entry.pqcEncPub.is_none() && entry.pqcEncAlgo.is_none());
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
        assert_eq!(entry.encAlgo, "x448");

        let decrypted = dechiffrer_cle_secrete_v2(&entry, &recipient_prive, &vk).unwrap();
        assert_eq!(cle, decrypted);
    }

    #[test]
    fn roundtrip_classique_p384() {
        let (sk, vk) = sender_keys();
        let recipient_prive = cle_x::generer_pair_ephemere(AlgoCleX::P384).unwrap();
        let recipient = cle_publique(&recipient_prive);

        let cle = [0x5Bu8; TAILLE_CLE_SECRETE];
        let entry = chiffrer_cle_secrete_v2(&cle, &recipient, &sk, &domaines()).unwrap();
        assert_eq!(entry.encAlgo, "secp384r1");
        assert_eq!(b64url_decode(&entry.encPub).unwrap().len(), 96); // X||Y

        let decrypted = dechiffrer_cle_secrete_v2(&entry, &recipient_prive, &vk).unwrap();
        assert_eq!(cle, decrypted);
    }

    #[test]
    fn roundtrip_classique_p521() {
        let (sk, vk) = sender_keys();
        let recipient_prive = cle_x::generer_pair_ephemere(AlgoCleX::P521).unwrap();
        let recipient = cle_publique(&recipient_prive);

        let cle = [0x6Du8; TAILLE_CLE_SECRETE];
        let entry = chiffrer_cle_secrete_v2(&cle, &recipient, &sk, &domaines()).unwrap();
        assert_eq!(entry.encAlgo, "secp521r1");
        assert_eq!(b64url_decode(&entry.encPub).unwrap().len(), 132); // X||Y

        let decrypted = dechiffrer_cle_secrete_v2(&entry, &recipient_prive, &vk).unwrap();
        assert_eq!(cle, decrypted);
    }

    #[test]
    fn roundtrip_hybride_p384_mlkem768() {
        let (sk, vk) = sender_keys();
        let recipient_x_prive = cle_x::generer_pair_ephemere(AlgoCleX::P384).unwrap();
        let recipient_x = cle_publique(&recipient_x_prive);
        let (recipient_pq_priv, _pub_der, pub_raw) =
            kem::generer_mlkem(kem::MlkemParam::Mlkem768).unwrap();

        let cle = [0x7Eu8; TAILLE_CLE_SECRETE];
        let entry = chiffrer_cle_secrete_v2_hybride(
            &cle,
            &recipient_x,
            &pub_raw,
            "mlkem-768",
            &sk,
            &domaines(),
        )
        .unwrap();

        assert_eq!(entry.encAlgo, "secp384r1");
        assert_eq!(entry.pqcEncAlgo.as_deref(), Some("mlkem-768"));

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
    fn roundtrip_hybride_p521_mlkem1024() {
        let (sk, vk) = sender_keys();
        let recipient_x_prive = cle_x::generer_pair_ephemere(AlgoCleX::P521).unwrap();
        let recipient_x = cle_publique(&recipient_x_prive);
        let (recipient_pq_priv, _pub_der, pub_raw) =
            kem::generer_mlkem(kem::MlkemParam::Mlkem1024).unwrap();

        let cle = [0x91u8; TAILLE_CLE_SECRETE];
        let entry = chiffrer_cle_secrete_v2_hybride(
            &cle,
            &recipient_x,
            &pub_raw,
            "mlkem-1024",
            &sk,
            &domaines(),
        )
        .unwrap();

        assert_eq!(entry.encAlgo, "secp521r1");
        assert_eq!(entry.pqcEncAlgo.as_deref(), Some("mlkem-1024"));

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

        assert_eq!(entry.pqcEncAlgo.as_deref(), Some("mlkem-768"));
        let enc_pqc = b64url_decode(entry.pqcEncPub.as_ref().unwrap()).unwrap();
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
        entry.encPub = b64url_encode(&[0u8; 32]);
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

    #[test]
    fn backup_wrap_roundtrip_x448_mlkem1024() {
        let backup_x_prive = PKey::generate_x448().unwrap();
        let backup_x_pub = cle_publique(&backup_x_prive);
        let (backup_pq_priv, _pub_der, pub_raw) =
            kem::generer_mlkem(kem::MlkemParam::Mlkem1024).unwrap();

        let cle = [0x5Cu8; TAILLE_CLE_SECRETE];
        let entree = chiffrer_cle_secrete_backup(&cle, &backup_x_pub, &pub_raw, "mlkem-1024").unwrap();

        assert_eq!(entree.encAlgo, "x448");
        assert_eq!(entree.pqcEncAlgo, "mlkem-1024");
        assert_eq!(b64url_decode(&entree.encPub).unwrap().len(), 56); // X448 pub
        assert_eq!(b64url_decode(&entree.pqcEncPub).unwrap().len(), 1568); // ML-KEM-1024 ct

        // JSON wire round-trip (debug/legacy path only — structfix §3.4:
        // persistence nests the struct, it never stores its JSON string).
        let json = entree.vers_json().unwrap();
        let parsed = EntreeBackupV1::depuis_json(&json).unwrap();
        assert_eq!(parsed, entree);

        let decrypted =
            dechiffrer_cle_secrete_backup(&parsed, &backup_x_prive, backup_pq_priv.as_ref()).unwrap();
        assert_eq!(cle, decrypted);
    }

    #[test]
    fn backup_wrap_rejet_cle_non_x448() {
        let backup_x_prive = PKey::generate_x25519().unwrap();
        let backup_x_pub = cle_publique(&backup_x_prive);
        let cle = [0x00u8; TAILLE_CLE_SECRETE];
        let err = chiffrer_cle_secrete_backup(&cle, &backup_x_pub, &[0u8; 1568], "mlkem-1024").unwrap_err();
        assert!(format!("{err:?}").contains("X448"));
    }

    #[test]
    fn derivation_secret_domaine_roundtrip() {
        // System backup keypair (X448 + ML-KEM-1024), as registered in CoreTopologie.
        let backup_x_prive = PKey::generate_x448().unwrap();
        let backup_x_pub = cle_publique(&backup_x_prive);
        let (backup_pq_priv, _pub_der, pub_raw) =
            kem::generer_mlkem(kem::MlkemParam::Mlkem1024).unwrap();

        // Domain derives its backup secret from the *public* backup key.
        let derivation =
            derivar_secret_backup_domaine(&backup_x_pub, &pub_raw, "mlkem-1024").unwrap();
        assert_eq!(derivation.pqc_enc_algo, "mlkem-1024");
        assert_eq!(b64url_decode(&derivation.enc_pub).unwrap().len(), 56); // X448 pub
        assert_eq!(b64url_decode(&derivation.pqc_enc_pub).unwrap().len(), 1568); // ML-KEM-1024 ct

        // Offline recovery (D-022): re-derive from header material + backup secret key.
        let rederive =
            deduire_secret_backup_domaine(
                &backup_x_prive,
                backup_pq_priv.as_ref(),
                &derivation.enc_pub,
                &derivation.pqc_enc_pub,
            )
            .unwrap();
        assert_eq!(derivation.secret, rederive);
    }

    #[test]
    fn derivation_secret_domaine_differe_par_cle() {
        // Two different backup keys must yield different domain secrets.
        let backup_x_prive = PKey::generate_x448().unwrap();
        let backup_x_pub = cle_publique(&backup_x_prive);
        let (_pq1, _d1, raw1) = kem::generer_mlkem(kem::MlkemParam::Mlkem1024).unwrap();
        let (_pq2, _d2, raw2) = kem::generer_mlkem(kem::MlkemParam::Mlkem1024).unwrap();

        let d1 = derivar_secret_backup_domaine(&backup_x_pub, &raw1, "mlkem-1024").unwrap();
        let d2 = derivar_secret_backup_domaine(&backup_x_pub, &raw2, "mlkem-1024").unwrap();
        assert_ne!(d1.secret, d2.secret);
    }

    #[test]
    fn derivation_secret_domaine_rejet_non_x448() {
        let backup_x_prive = PKey::generate_x25519().unwrap();
        let backup_x_pub = cle_publique(&backup_x_prive);
        let err =
            derivar_secret_backup_domaine(&backup_x_pub, &[0u8; 1568], "mlkem-1024").unwrap_err();
        assert!(format!("{err:?}").contains("X448"));
    }

    // ── D-037: arbitrary-length backup wrap (Ksym CA entry) ─────────────────

    fn backup_keypairs() -> (PKey<Private>, PKey<Public>, PKey<Private>, Vec<u8>) {
        let backup_x_prive = PKey::generate_x448().unwrap();
        let backup_x_pub = cle_publique(&backup_x_prive);
        let (backup_pq_priv, _pub_der, pub_raw) =
            kem::generer_mlkem(kem::MlkemParam::Mlkem1024).unwrap();
        (backup_x_prive, backup_x_pub, backup_pq_priv, pub_raw)
    }

    #[test]
    fn payload_backup_roundtrip_arbitrary_length() {
        let (backup_x_prive, backup_x_pub, backup_pq_priv, pub_raw) = backup_keypairs();

        // Serialized-Ksym-sized payload (~6 KB — well past the 32-byte cap).
        let payload = vec![0xABu8; 6_144];
        let chiffre =
            chiffrer_payload_backup(&payload, &backup_x_pub, &pub_raw, "mlkem-1024").unwrap();

        // Stamped from the parsed parameter; blob layout [eph: 56][nonce: 12][ct+tag].
        assert_eq!(chiffre.pqc_algo, "mlkem-1024");
        assert_eq!(chiffre.blob.len(), 56 + 12 + payload.len() + 16);
        assert_eq!(chiffre.enc_pqc.len(), 1568); // ML-KEM-1024 ct

        let dechiffre = dechiffrer_payload_backup(
            &chiffre.blob,
            &chiffre.enc_pqc,
            &backup_x_prive,
            backup_pq_priv.as_ref(),
        )
        .unwrap();
        assert_eq!(dechiffre, payload);
    }

    #[test]
    fn payload_backup_exige_les_deux_cles_privees() {
        // D-037 core property: the ML-KEM half is NOT decorative — a wrong
        // ML-KEM private key yields a wrong KDF input and fails the AEAD tag.
        let (backup_x_prive, backup_x_pub, backup_pq_priv, pub_raw) = backup_keypairs();
        let (autre_pq_priv, _, _autre_raw) = kem::generer_mlkem(kem::MlkemParam::Mlkem1024).unwrap();

        let payload = vec![0x11u8; 1024];
        let chiffre =
            chiffrer_payload_backup(&payload, &backup_x_pub, &pub_raw, "mlkem-1024").unwrap();

        assert!(
            dechiffrer_payload_backup(
                &chiffre.blob,
                &chiffre.enc_pqc,
                &backup_x_prive,
                autre_pq_priv.as_ref(),
            )
            .is_err(),
            "mauvaise cle ML-KEM devrait echouer"
        );
    }

    #[test]
    fn payload_backup_echoue_cle_x448_incorrecte() {
        // A wrong X448 private key fails too — even with the correct ML-KEM key.
        let (backup_x_prive, backup_x_pub, backup_pq_priv, pub_raw) = backup_keypairs();
        let autre_x_prive = PKey::generate_x448().unwrap();

        let payload = vec![0x22u8; 1024];
        let chiffre =
            chiffrer_payload_backup(&payload, &backup_x_pub, &pub_raw, "mlkem-1024").unwrap();

        assert!(
            dechiffrer_payload_backup(
                &chiffre.blob,
                &chiffre.enc_pqc,
                &autre_x_prive,
                backup_pq_priv.as_ref(),
            )
            .is_err(),
            "mauvaise cle X448 devrait echouer"
        );
    }

    #[test]
    fn payload_backup_tamper_echoue() {
        let (backup_x_prive, backup_x_pub, backup_pq_priv, pub_raw) = backup_keypairs();

        let payload = vec![0x33u8; 256];
        let chiffre =
            chiffrer_payload_backup(&payload, &backup_x_pub, &pub_raw, "mlkem-1024").unwrap();

        // Tampered ciphertext -> AEAD failure.
        let mut blob = chiffre.blob.clone();
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        assert!(
            dechiffrer_payload_backup(&blob, &chiffre.enc_pqc, &backup_x_prive, backup_pq_priv.as_ref())
                .is_err()
        );

        // Tampered encapsulation -> wrong shared secret -> AEAD failure.
        let mut enc = chiffre.enc_pqc.clone();
        enc[10] ^= 0xFF;
        assert!(
            dechiffrer_payload_backup(&chiffre.blob, &enc, &backup_x_prive, backup_pq_priv.as_ref())
                .is_err()
        );

        // Truncated blob -> explicit refusal.
        assert!(
            dechiffrer_payload_backup(
                &chiffre.blob[..10],
                &chiffre.enc_pqc,
                &backup_x_prive,
                backup_pq_priv.as_ref()
            )
            .is_err()
        );
    }

    #[test]
    fn payload_backup_rejet_cle_non_x448() {
        let backup_x_prive = PKey::generate_x25519().unwrap();
        let backup_x_pub = cle_publique(&backup_x_prive);
        let err =
            chiffrer_payload_backup(&[0u8; 64], &backup_x_pub, &[0u8; 1568], "mlkem-1024").unwrap_err();
        assert!(format!("{err:?}").contains("X448"));
    }
}
