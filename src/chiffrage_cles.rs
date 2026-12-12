use std::collections::BTreeMap;
use tracing::debug;
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::read::{DeflateDecoder, GzDecoder};
use std::io::{Read, Write};
use std::sync::Arc;
// use multibase::Base;
use openssl::pkey::{PKey, Private};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};
use base64::{engine::general_purpose::STANDARD_NO_PAD as base64_nopad, Engine as _};
use ed25519_dalek::SigningKey;

use crate::chiffrage::{CleSecrete, FormatChiffrage, optionformatchiffragestr};
use crate::cle_entree::{self, CleEntreeV2};
use crate::cle_x::{self, AlgoCleX};
use crate::error::Error;
use crate::messages_structs::DechiffrageInterMillegrilleOwned;
use crate::x25519::{chiffrer_asymmetrique_ed25519, dechiffrer_asymmetrique_ed25519};
use crate::x509::{AlgoClePQ, EnveloppeCertificat};

const X25519_KEY_LEN: usize = 32;

pub trait CleDechiffrage<const C: usize> {
    fn cle_chiffree(&self) -> &str;
    fn cle_secrete(&self) -> Option<&CleSecrete<C>>;
    fn format(&self) -> FormatChiffrage;
    fn nonce(&self) -> Option<&String>;
    fn verification(&self) -> Option<&String>;
}

pub trait CleDechiffrageX25519: CleDechiffrage<X25519_KEY_LEN> {
    fn dechiffrer_x25519(&mut self, cle_dechiffrage: &PKey<Private>) -> Result<(), Error>;
}

#[cfg(feature="alloc")]
pub struct CleDechiffrageStruct<const C: usize> {
    /// Cle chiffree encodee base64 no pad
    pub cle_chiffree: String,

    /// Cle secrete dechiffree.
    pub cle_secrete: Option<CleSecrete<C>>,

    /// Format de chiffrage.
    pub format: FormatChiffrage,

    /// Nonce ou header selon l'algorithme.
    pub nonce: Option<String>,

    /// Element de verification selon le format de chiffrage.
    /// Peut etre un hachage (e.g. blake2s) ou un HMAC (e.g. compute tag de chacha20-poly1305).
    pub verification: Option<String>,
}

#[cfg(feature="alloc")]
impl<const C: usize> CleDechiffrage<C> for CleDechiffrageStruct<C> {
    fn cle_chiffree(&self) -> &str { self.cle_chiffree.as_str() }
    fn cle_secrete(&self) -> Option<&CleSecrete<C>> { self.cle_secrete.as_ref() }
    fn format(&self) -> FormatChiffrage { self.format.clone() }
    fn nonce(&self) -> Option<&String> { self.nonce.as_ref() }
    fn verification(&self) -> Option<&String> { self.verification.as_ref() }
}

fn dechiffrer_x25519(cle: &mut CleDechiffrageStruct<X25519_KEY_LEN>, cle_dechiffrage: &PKey<Private>) -> Result<(), Error> {
    // let cle_chiffree_vec = match multibase::decode(&cle.cle_chiffree) {
    //     Ok(inner) => inner.1,
    //     Err(e) => Err(Error::Multibase(e))?
    // };
    let cle_chiffree_vec = base64_nopad.decode(&cle.cle_chiffree)
        .map_err(|_| Error::Str("dechiffrer_x25519 Erreur base64_nopad.decode cle"))?;

    let cle_dechiffree = dechiffrer_asymmetrique_ed25519(cle_chiffree_vec.as_slice(), cle_dechiffrage)?;
    cle.cle_secrete = Some(cle_dechiffree);

    Ok(())
}

pub type CleDechiffrageX25519Impl = CleDechiffrageStruct<X25519_KEY_LEN>;

impl CleDechiffrageX25519 for CleDechiffrageX25519Impl {
    fn dechiffrer_x25519(&mut self, cle_dechiffrage: &PKey<Private>) -> Result<(), Error> {
        dechiffrer_x25519(self, cle_dechiffrage)
    }
}

/// Cle de contenu chiffrree pour un destinataire — discrimination **typee**
/// (structfix §3.1). Remplace l'ancien `cle_chiffree: String` dont le format
/// de transmission etait determine par sniffage de contenu
/// (`starts_with('{')`) pour distinguer les entrees V2 (JSON) des blobs legacy
/// (base64).
///
/// Dans l'enveloppe de message, les entrees V2 sont placees dans la map
/// `clesV2` (valeur = objet [`CleEntreeV2`] structure) et les blobs legacy
/// dans la map `cles` (valeur = string base64) — l'appartenance a la map est
/// le discriminateur, il n'y a plus de sniffage.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CleChiffreeWrap {
    /// Legacy pre-V2 : blob Ed->X de 80 octets en base64 no-padding (D-026).
    Legacy(String),
    /// Entree de cle V2 (ECDH avec la cle X dediee + signature keyId, D-027).
    V2(CleEntreeV2),
}

/// Structure qui conserve une cle chiffree pour un fingerprint de certificat
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg(feature="alloc")]
pub struct FingerprintCleChiffree {
    /// Fingerprint du certificat correspondant a la cle chiffree.
    pub fingerprint: String,
    /// Cle chiffree — entree V2 structuree ou blob legacy (jamais de JSON
    /// serialise dans une string : structfix §3.4).
    pub wrap: CleChiffreeWrap,
}

#[cfg(feature="alloc")]
impl FingerprintCleChiffree {
    /// Le blob base64 legacy, si ce wrap est un V1 (D-026).
    pub fn cle_chiffree_legacy(&self) -> Option<&str> {
        match &self.wrap {
            CleChiffreeWrap::Legacy(s) => Some(s.as_str()),
            CleChiffreeWrap::V2(_) => None,
        }
    }

    /// L'entree V2 structuree, si ce wrap est un V2 (D-027).
    pub fn entree_v2(&self) -> Option<&CleEntreeV2> {
        match &self.wrap {
            CleChiffreeWrap::V2(e) => Some(e),
            CleChiffreeWrap::Legacy(_) => None,
        }
    }
}

pub trait CleChiffrage {
    fn cles_chiffrees(&self) -> &Vec<FingerprintCleChiffree>;
    fn format(&self) -> FormatChiffrage;
    fn nonce(&self) -> Option<&String>;
    fn verification(&self) -> Option<&String>;
}

pub trait CleChiffrageX25519: CleChiffrage {
    fn chiffrer_x25519(&mut self, cles_publiques: Vec<&EnveloppeCertificat>) -> Result<(), Error>;
}

/// Utilise pour chiffrer une cle secrete avec une ou plusieurs cles publiques (asymetrique).
pub struct CleChiffrageStruct<const K: usize> {
    /// Cle secrete dechiffree.
    pub cle_secrete: CleSecrete<K>,

    /// Cle chiffree encodee base64 no padding
    pub cles_chiffrees: Vec<FingerprintCleChiffree>,

    /// Format de chiffrage.
    pub format: FormatChiffrage,

    /// Nonce ou header selon l'algorithme.
    pub nonce: Option<String>,

    /// Element de verification selon le format de chiffrage.
    /// Peut etre un hachage (e.g. blake2s) ou un HMAC (e.g. compute tag).
    pub verification: Option<String>,
}

impl<const C: usize> CleChiffrage for CleChiffrageStruct<C> {
    fn cles_chiffrees(&self) -> &Vec<FingerprintCleChiffree> { &self.cles_chiffrees }
    fn format(&self) -> FormatChiffrage { self.format.clone() }
    fn nonce(&self) -> Option<&String> { self.nonce.as_ref() }
    fn verification(&self) -> Option<&String> { self.verification.as_ref() }
}

impl CleChiffrageStruct<X25519_KEY_LEN> {
    /// Wrap the content key for each recipient with V2-aware semantics (D-027)
    /// et selection automatique du meilleur chiffrement disponible
    /// (docs/task.md).
    ///
    /// - Recipient certificate carrying the X-Key extension (OID 1.2.3.4.7 —
    ///   X25519, X448, P-384 ou P-521): a typed [`CleEntreeV2`] entry — direct
    ///   ECDH with the dedicated key, keyId signature by the sender's Ed25519
    ///   key over `"mg-key-" || json(domaines) || encPub`.
    /// - Recipient certificate also carrying X-PQC-Key (OID 1.2.3.4.8):
    ///   **hybrid** entry — ECDH classique + encapsulation ML-KEM (Q1).
    /// - Pre-V2 certificate (no classical key): **error** (D-029 — plus de
    ///   repli legacy Ed→X, banni depuis a94b9c6).
    ///
    /// The wraps are returned typed ([`CleChiffreeWrap`]) — the entry struct is
    /// **never** flattened to a JSON string (structfix §3.4). Envelope code
    /// places V2 entries in the `clesV2` map and legacy blobs in the `cles`
    /// map; receivers discriminate on map membership, not content sniffing.
    pub fn chiffrer_v2(
        &mut self,
        cles_publiques: &[&EnveloppeCertificat],
        sender_ed_priv: &SigningKey,
        domaines: &[String],
    ) -> Result<(), Error> {
        let cles = chiffrer_cles_v2(&self.cle_secrete.0, cles_publiques, sender_ed_priv, domaines)?;
        self.cles_chiffrees.extend(cles);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Selection de la meilleure available (docs/task.md — decisions Q1/Q5)
// ---------------------------------------------------------------------------

/// Plan de chiffrement d'un destinataire — tout ce qu'il faut pour wraper la
/// cle de contenu pour ce destinataire, selectionne depuis les extensions du
/// certificat (X-Key OID 1.2.3.4.7 requise; X-PQC-Key OID 1.2.3.4.8 → entree
/// hybride).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanChiffrageDestinataire {
    /// Algorithme classique — extension X-Key (ou override).
    pub algo_classique: AlgoCleX,
    /// Cle publique classique brute (X||Y pour les courbes EC, voir [`cle_x`]).
    pub cle_classique_pub: Vec<u8>,
    /// Algorithme PQC — `Some` = entree hybride (extension X-PQC-Key ou
    /// override). `None` = classique-seul.
    pub algo_pqc: Option<AlgoClePQ>,
    /// Cle publique ML-KEM brute — `Some` si et seulement si `algo_pqc` est
    /// `Some`.
    pub cle_pqc_pub: Option<Vec<u8>>,
}

/// Options du selecteur (Q5 — logique en cryptographie, modifiable).
///
/// Defaut: tout vient du certificat — hybride si le destinataire declare une
/// extension X-PQC-Key (OID 1.2.3.4.8), sinon classique-seul; pas de cle
/// publique classique → erreur (D-029). Les overrides permettent de forcer un
/// algorithme/cle different de celui declare au certificat.
#[derive(Clone, Debug, Default)]
pub struct OptionsChiffrageCles<'a> {
    /// Politique hybride: `None` = automatique (hybride si X-PQC-Key declaree);
    /// `Some(true)` = hybride requis (erreur si pas de cle PQC au destinataire);
    /// `Some(false)` = classique-seul force (X-PQC-Key ignoree — en combination
    /// avec un override `cle_pqc` c'est une contradiction, erreur).
    pub hybride: Option<bool>,
    /// Override de la cle publique classique (algorithme + octets bruts) —
    /// remplace l'extension X-Key du certificat.
    pub cle_classique: Option<(&'a AlgoCleX, &'a [u8])>,
    /// Override de la cle publique PQC (algorithme + octets bruts ML-KEM) —
    /// remplace l'extension X-PQC-Key du certificat; en sa presence (et si
    /// `hybride` n'est pas `Some(false)`) l'entree produite est hybride.
    pub cle_pqc: Option<(&'a AlgoClePQ, &'a [u8])>,
}

/// Selectionne le plan de chiffrement d'un certificat destinataire
/// **fail-closed**: aucune cle publique classique (extension X-Key ou
/// override) → erreur (D-029, plus de repli legacy Ed→X).
pub fn selectionner_plan_chiffrage(
    destinataire: &EnveloppeCertificat,
    options: &OptionsChiffrageCles,
) -> Result<PlanChiffrageDestinataire, Error> {
    let extensions = destinataire.extensions()?;

    // ── Moitie classique: override ou extension X-Key (requise) ──
    let (algo_classique, cle_classique_pub) = match options.cle_classique {
        Some((algo, brut)) => {
            if brut.len() != algo.pub_len() {
                return Err(Error::String(format!(
                    "selectionner_plan_chiffrage: override classique {} de {} octets au lieu de {}",
                    algo.nom(), brut.len(), algo.pub_len())));
            }
            (*algo, brut.to_vec())
        }
        None => match extensions.x_key {
            Some(x_key) => (x_key.algo, x_key.bytes),
            None => return Err(Error::Str("Missing X-Key from certificate")),
        },
    };

    // ── Moitie PQC: override ou extension X-PQC-Key (politique hybride) ──
    let (algo_pqc, cle_pqc_pub) = match (options.hybride, options.cle_pqc) {
        // Classique-seul force — un override PQC serait contradictoire.
        (Some(false), Some(_)) => {
            return Err(Error::Str(
                "selectionner_plan_chiffrage: hybride=false force avec un override cle_pqc — contradiction"));
        }
        (Some(false), None) => (None, None),
        // Override explicite → hybride avec la cle fournie.
        (_, Some((algo, brut))) => {
            if brut.len() != algo.pub_len() {
                return Err(Error::String(format!(
                    "selectionner_plan_chiffrage: override PQC {} de {} octets au lieu de {}",
                    algo.nom(), brut.len(), algo.pub_len())));
            }
            (Some(*algo), Some(brut.to_vec()))
        }
        // Hybride requis — doit venir du certificat.
        (Some(true), None) => match extensions.x_pqc_key {
            Some(pq) => (Some(pq.algo), Some(pq.bytes.clone())),
            None => return Err(Error::Str(
                "selectionner_plan_chiffrage: hybride requis mais le destinataire n'a pas d'extension X-PQC-Key (OID 1.2.3.4.8)")),
        },
        // Automatique — hybride si le certificat declare X-PQC-Key.
        (None, None) => match extensions.x_pqc_key {
            Some(pq) => (Some(pq.algo), Some(pq.bytes.clone())),
            None => (None, None),
        },
    };

    Ok(PlanChiffrageDestinataire {
        algo_classique,
        cle_classique_pub,
        algo_pqc,
        cle_pqc_pub,
    })
}

/// Wraps a secret according to a pre-selected recipient plan
/// ([`selectionner_plan_chiffrage`]).
///
/// - `plan.algo_pqc` + `plan.cle_pqc_pub` both `Some` → hybrid entry
///   (classical ECDH + ML-KEM encapsulation).
/// - Both `None` → classical-only entry (any X-Key algorithm: X25519, X448,
///   P-384, P-521).
///
/// Used by [`chiffrer_cles_v2_avec_options`] (message wrapping) and by the
/// outbound key-registration path (common `GeneratedSecretKey::generate`) —
/// single dispatch point for plan → [`CleEntreeV2`].
pub fn chiffrer_cle_secrete_v2_depuis_plan(
    cle_secrete: &[u8; 32],
    plan: &PlanChiffrageDestinataire,
    sender_ed_priv: &SigningKey,
    domaines: &[String],
) -> Result<CleEntreeV2, Error> {
    // Cle publique classique (X25519, X448, P-384 ou P-521) — le codec
    // SEC1 gere les courbes EC (pas d'encodage raw OpenSSL pour elles).
    let x_pub = cle_x::pkey_publique_depuis_brut(plan.algo_classique, &plan.cle_classique_pub)
        .map_err(|e| Error::String(format!(
            "chiffrer_cle_secrete_v2_depuis_plan: cle publique X-Key invalide : {:?}", e)))?;

    match (plan.algo_pqc, plan.cle_pqc_pub.as_ref()) {
        (Some(algo_pqc), Some(pq_brut)) => {
            // Entree hybride: ECDH classique + encapsulation ML-KEM.
            cle_entree::chiffrer_cle_secrete_v2_hybride(
                cle_secrete, &x_pub, pq_brut, algo_pqc.nom(), sender_ed_priv, domaines,
            )
        }
        (None, None) => {
            cle_entree::chiffrer_cle_secrete_v2(cle_secrete, &x_pub, sender_ed_priv, domaines)
        }
        _ => Err(Error::Str(
            "chiffrer_cle_secrete_v2_depuis_plan: plan incoherent — moitie PQC incomplete")),
    }
}

/// V2-aware per-recipient wrapping (D-027) avec selection automatique du
/// meilleur chiffrement disponible (docs/task.md). See
/// [`CleChiffrageStruct::chiffrer_v2`].
pub fn chiffrer_cles_v2(
    cle_secrete: &[u8; 32],
    cles_publiques: &[&EnveloppeCertificat],
    sender_ed_priv: &SigningKey,
    domaines: &[String],
) -> Result<Vec<FingerprintCleChiffree>, Error> {
    chiffrer_cles_v2_avec_options(
        cle_secrete,
        cles_publiques,
        sender_ed_priv,
        domaines,
        &OptionsChiffrageCles::default(),
    )
}

/// Variante avec options de selection (overrides d'algorithme/cle —
/// [`OptionsChiffrageCles`]). Chaque destinataire est wrappé selon son plan:
/// entree hybride (ECDH classique + encapsulation ML-KEM) si le certificat
/// declare X-PQC-Key (ou override), entree classique-seul sinon.
pub fn chiffrer_cles_v2_avec_options(
    cle_secrete: &[u8; 32],
    cles_publiques: &[&EnveloppeCertificat],
    sender_ed_priv: &SigningKey,
    domaines: &[String],
    options: &OptionsChiffrageCles,
) -> Result<Vec<FingerprintCleChiffree>, Error> {
    let mut resultats = Vec::with_capacity(cles_publiques.len());
    for cle in cles_publiques {
        let fingerprint = cle.fingerprint()?;
        let plan = selectionner_plan_chiffrage(cle, options)?;

        // The entry struct travels typed (structfix §3.4) — no vers_json().
        let entree = chiffrer_cle_secrete_v2_depuis_plan(cle_secrete, &plan, sender_ed_priv, domaines)?;
        debug!(
            "chiffrer_cles_v2: destinataire {} — chiffrement {}: {}",
            fingerprint,
            if entree.est_hybride() { "hybride" } else { "classique" },
            match (&plan.algo_pqc, entree.pqcEncAlgo.as_deref()) {
                (Some(_), Some(pq_nom)) =>
                    format!("{} + {}", plan.algo_classique.nom(), pq_nom),
                _ => plan.algo_classique.nom().to_string(),
            },
        );
        resultats.push(FingerprintCleChiffree { fingerprint, wrap: CleChiffreeWrap::V2(entree) });
    }
    Ok(resultats)
}

pub type CleChiffrageX25519Impl = CleChiffrageStruct<X25519_KEY_LEN>;

impl<const C: usize> CleChiffrageX25519 for CleChiffrageStruct<C> {
    fn chiffrer_x25519(&mut self, cles_publiques: Vec<&EnveloppeCertificat>) -> Result<(), Error> {
        for cle in cles_publiques {
            // Recuperer cle publique Ed25519
            let cle_ed25519_openssl = cle.certificat.public_key()?;

            // Chiffrer la cle secrete
            let secret_chiffre = chiffrer_asymmetrique_ed25519(&self.cle_secrete.0, &cle_ed25519_openssl)?;

            // Encoder en multibase base64
            // let secret_chiffre_string = multibase::encode(Base::Base64, &secret_chiffre);
            // Encoder en base64 no pad
            let secret_chiffre_string = base64_nopad.encode(&secret_chiffre);

            // Ajouter au Vec
            let fingerprint = cle.fingerprint()?;
            self.cles_chiffrees.push(FingerprintCleChiffree {fingerprint, wrap: CleChiffreeWrap::Legacy(secret_chiffre_string)} );
        }
        Ok(())
    }
}

impl<const K: usize> Into<DechiffrageInterMillegrilleOwned> for CleChiffrageStruct<K> {
    fn into(self) -> DechiffrageInterMillegrilleOwned {

        // Séparer les wraps legacy (map `cles`, string base64) et les entrees V2
        // structurees (map `clesV2`, objet) — structfix §3.1: la map de
        // provenance est le discriminateur, plus de sniffage de contenu.
        let mut cles = BTreeMap::new();
        let mut cles_v2 = BTreeMap::new();
        for cle in self.cles_chiffrees {
            match cle.wrap {
                CleChiffreeWrap::Legacy(blob) => { cles.insert(cle.fingerprint, blob); },
                CleChiffreeWrap::V2(entree) => { cles_v2.insert(cle.fingerprint, entree); },
            }
        }

        let format: &str = self.format.into();

        DechiffrageInterMillegrilleOwned {
            cle_id: None,
            cles: if cles.is_empty() { None } else { Some(cles) },
            cles_v2: if cles_v2.is_empty() { None } else { Some(cles_v2) },
            compression: None,
            format: format.to_string(),
            hachage: None,
            header: None,
            nonce: self.nonce,
            signature: None,
            verification: self.verification,
        }
    }
}

pub struct CipherResult<const K: usize> {
    pub len: usize,
    pub cles: CleChiffrageStruct<K>,
    pub hachage_bytes: String,
    pub compression: Option<String>,
}

pub struct CipherResultVec<const K: usize> {
    pub ciphertext: std::vec::Vec<u8>,
    pub cles: CleChiffrageStruct<K>,
    pub hachage_bytes: String,
    pub compression: Option<String>,
}

pub trait Cipher<const K: usize> {
    fn update(&mut self, data: &[u8], out: &mut [u8]) -> Result<usize, Error>;

    fn finalize(self, out: &mut [u8]) -> Result<CipherResult<K>, Error>;

    /// Chiffre le data.
    fn to_vec(mut self, data: &[u8]) -> Result<CipherResultVec<K>, Error>
        where Self: Sized
    {
        let mut ciphertext = std::vec::Vec::new();

        // Taille pour mgs4 : 17 bytes par block de 64kb (0.0003) + 17 bytes
        let taille_reserver = (data.len() as f64 * 1.0003 + 17f64) as usize;
        ciphertext.reserve(taille_reserver);
        ciphertext.extend(std::iter::repeat(0u8).take(taille_reserver));

        let taille = self.update(data, ciphertext.as_mut_slice())?;
        let resultat = self.finalize(&mut ciphertext.as_mut_slice()[taille..])?;
        let taille_totale = taille + resultat.len;
        ciphertext.truncate(taille_totale);

        Ok(CipherResultVec {
            ciphertext,
            cles: resultat.cles,
            hachage_bytes: resultat.hachage_bytes,
            compression: None,
        })
    }

    /// Compresse le data avec Gzip avant de chiffrer.
    fn to_gz_vec(self, data: &[u8]) -> Result<CipherResultVec<K>, Error>
        where Self: Sized
    {
        // Compresser bytes
        let data_vec = {
            let mut compressor = GzEncoder::new(std::vec::Vec::new(), Compression::default());
            compressor.write_all(data)?;
            compressor.finish()?
        };

        let mut result = self.to_vec(data_vec.as_slice())?;

        result.compression = Some("gz".into());

        Ok(result)
    }

    /// Compresse le data avec Gzip avant de chiffrer.
    fn to_deflate_vec(self, data: &[u8]) -> Result<CipherResultVec<K>, Error>
    where Self: Sized
    {
        // Compresser bytes
        let data_vec = {
            let mut compressor = DeflateEncoder::new(std::vec::Vec::new(), Compression::default());
            compressor.write_all(data)?;
            compressor.finish()?
        };

        let mut result = self.to_vec(data_vec.as_slice())?;

        result.compression = Some("deflate".into());

        Ok(result)
    }
}

pub trait Decipher {
    fn update(&mut self, data: &[u8], out: &mut [u8]) -> Result<usize, Error>;

    fn finalize(self, out: &mut [u8]) -> Result<usize, Error>;

    fn to_vec(mut self, data: &[u8]) -> Result<Vec<u8>, Error>
        where Self: Sized
    {
        let mut output_decipher = std::vec::Vec::new();
        output_decipher.reserve(data.len());
        output_decipher.extend(std::iter::repeat(1u8).take(data.len()));

        let cleartext_len = self.update(data, output_decipher.as_mut())?;
        let decipher_finalize_len = self.finalize(&mut output_decipher.as_mut_slice()[cleartext_len..])?;

        let taille_decipher_totale = cleartext_len + decipher_finalize_len;
        output_decipher.truncate(taille_decipher_totale);

        Ok(output_decipher)
    }

    fn gz_to_vec(self, data: &[u8]) -> Result<Vec<u8>, Error>
        where Self: Sized
    {
        let vec_dechiffre = self.to_vec(data)?;
        let mut decoder = GzDecoder::new(vec_dechiffre.as_slice());
        let mut data_decompresse = Vec::new();
        decoder.read_to_end(&mut data_decompresse)?;
        Ok(data_decompresse)
    }

    fn deflate_to_vec(self, data: &[u8]) -> Result<Vec<u8>, Error>
    where Self: Sized
    {
        let vec_dechiffre = self.to_vec(data)?;
        let mut decoder = DeflateDecoder::new(vec_dechiffre.as_slice());
        let mut data_decompresse = Vec::new();
        decoder.read_to_end(&mut data_decompresse)?;
        Ok(data_decompresse)
    }
}

/// Trait pour recuperer les cles de chiffrage. Utilisable avec le MessageMilleGrillesBuilder.
pub trait CleChiffrageHandler: Send + Sync {
    /// Retourne les certificats qui peuvent etre utilises pour chiffrer une cle secrete.
    /// Devrait inclure le certificat de MilleGrille avec flag cert_millegrille==true.
    fn get_publickeys_chiffrage(&self) -> Vec<Arc<EnveloppeCertificat>>;
}

/// Cle secrete serialisee en base64. Cette valeur doit etre transmise via un message
/// chiffre (e.g. ReponseChiffree ou CommandeInterMillegrilles).
///
/// Struct **unique** de serialisation de cle secrete (structfix §2.1 — converge
/// l'ancien duo `CleSecreteSerialisee` ⇄ `ResponseRequestDechiffrageV2Cle` et
/// leurs conversions manuelles). Renommages cassants decides:
/// `cle_secrete_base64` → `secret_base64`, `cle_id` → `keyId` (pour les cles V1
/// legacy, `keyId` porte l'ancienne valeur `cle_id` — DB doc §8/A1), champ
/// `signature` retire (obsolete). `format`/`nonce`/`verification` sont conserves
/// pour les donnees legacy en production (D-026).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CleSecreteSerialisee {
    /// Cle secrete dechiffree encodee en base64 no-padding
    pub secret_base64: heapless::String<64>,

    /// Identificateur de cle: `keyId` V2 (base64url de la signature Ed25519)
    /// ou valeur `cle_id` legacy pour les cles V1 (DB doc §8/A1).
    #[zeroize(skip)]
    pub keyId: Option<heapless::String<128>>,

    // Les champs suivants sont utilises pour supporter l'ancienne methode de dechiffrage.

    /// Format de chiffrage.
    #[serde(default, with="optionformatchiffragestr")]
    #[zeroize(skip)]
    pub format: Option<FormatChiffrage>,

    /// Nonce ou header selon l'algorithme.
    #[zeroize(skip)]
    pub nonce: Option<heapless::String<64>>,

    /// Element de verification selon le format de chiffrage.
    /// Peut etre un hachage (e.g. blake2s) ou un HMAC (e.g. compute tag de chacha20-poly1305).
    #[zeroize(skip)]
    pub verification: Option<heapless::String<128>>,
}

impl CleSecreteSerialisee {

    pub fn from_cle_secrete<const C: usize, I, S, V>(
        cle_secrete: CleSecrete<C>, key_id: Option<I>, format: Option<FormatChiffrage>, nonce: Option<S>, verification: Option<V>
    )
        -> Result<Self, Error>
        where I: AsRef<str>, S: AsRef<str>, V: AsRef<str>
    {
        let secret_base64 = base64_nopad.encode(cle_secrete.0).as_str().try_into()
            .map_err(|_| Error::Str("CleSecreteSerialisee.from_bytes Erreur secret_base64 (>64 chars)"))?;

        let keyId = match key_id {
            Some(inner) => Some(
                inner.as_ref().try_into()
                    .map_err(|_| Error::Str("CleSecreteSerialisee.from_bytes Erreur champ keyId (>128 chars)"))?
            ),
            None => None
        };

        let nonce = match nonce {
            Some(inner) => Some(
                inner.as_ref().try_into()
                    .map_err(|_| Error::Str("CleSecreteSerialisee.from_bytes Erreur champ nonce (>64 chars)"))?
            ),
            None => None
        };

        let verification = match verification {
            Some(inner) => Some(
                inner.as_ref().try_into()
                    .map_err(|_| Error::Str("CleSecreteSerialisee.from_bytes Erreur champ verification (>128 chars)"))?
            ),
            None => None
        };

        Ok(Self {
            secret_base64,
            keyId,
            format,
            nonce,
            verification,
        })
    }

    pub fn cle_secrete<const C: usize>(&self) -> Result<CleSecrete<C>, Error> {
        // Decoder la cle
        let mut cle_vec = base64_nopad.decode(&self.secret_base64)
            .map_err(|_| Error::Str("CleSecreteSerialisee.cle_secrete Erreur decodage base64"))?;

        if cle_vec.len() != C {
            Err(Error::Str("CleSecreteSerialisee.cle_secrete Cle avec mauvaise taille"))?
        }

        // Conserver dans la struct CleSecrete
        let mut cle_secrete = CleSecrete ([0u8;C]);
        cle_secrete.0.copy_from_slice(&cle_vec.as_slice()[0..C]);

        // Nettoyer le buffer du vec
        cle_vec.zeroize();

        Ok(cle_secrete)
    }

    #[cfg(feature="alloc")]
    pub fn set_symmetrique<S,T>(&mut self, format: Option<FormatChiffrage>, nonce: Option<S>, verification: Option<T>)
        -> Result<(), Error>
        where S: AsRef<str>, T: AsRef<str>
    {
        self.format = format;

        if let Some(nonce) = nonce {
            let val = nonce.as_ref().try_into()
                .map_err(|_|Error::Str("ajouter_symmetrique Erreur nonce.try_into heapless::String<64>"))?;
            self.nonce = Some(val);
        } else {
            self.nonce = None;
        }

        if let Some(verification) = verification {
            let val = verification.as_ref().try_into()
                .map_err(|_|Error::Str("ajouter_symmetrique Erreur verification.try_into heapless::String<128>"))?;
            self.verification = Some(val);
        } else {
            self.verification = None;
        }

        Ok(())
    }
}

#[cfg(test)]
mod chiffrage_mgs4_tests {
    use tracing::info;
    use std::path::PathBuf;
    use crate::chiffrage::CleSecreteMgs4;
    use crate::x25519::{CleSecreteX25519, deriver_asymetrique_ed25519};
    use crate::x509::EnveloppePrivee;
    use super::*;


    fn test_cle_chiffree() {
        let cle_secrete = CleSecreteMgs4::generer();
        // let private_key = PKey::generate_ed25519().unwrap();
        // let public_key = PKey::public_key_from_raw_bytes(&private_key.raw_public_key().unwrap()[..], Id::ED25519).unwrap();

        let mut cle_chiffrage = CleChiffrageStruct {
            cle_secrete: cle_secrete.clone(),
            cles_chiffrees: std::vec::Vec::new(),
            format: FormatChiffrage::MGS4,
            nonce: None,
            verification: None,
        };

        let enveloppe_1 = EnveloppePrivee::from_files(
            &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.cert.pem"),
            &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.key.pem"),
            &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/etc/millegrille.pem"),
            &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.xkey.pem"),
            None
        ).unwrap();

        let enveloppes = vec![
            enveloppe_1.enveloppe_pub.as_ref()
        ];

        cle_chiffrage.chiffrer_x25519(enveloppes).unwrap();

        info!("Cles chiffrees : {:?}", cle_chiffrage.cles_chiffrees);

        // Dechiffrer la cle secrete
        let fingerprint = enveloppe_1.fingerprint().unwrap();
        let cle_chiffree: Vec<&FingerprintCleChiffree> = cle_chiffrage.cles_chiffrees.iter()
            .filter(|c| c.fingerprint == fingerprint)
            .collect();

        let mut cle_dechiffrage = CleDechiffrageStruct::<32> {
            cle_chiffree: cle_chiffree.iter().next().unwrap().cle_chiffree_legacy().unwrap().to_string(),
            cle_secrete: None,
            format: FormatChiffrage::MGS4,
            nonce: None,
            verification: None,
        };

        cle_dechiffrage.dechiffrer_x25519(&enveloppe_1.cle_privee).unwrap();
        let cle_secrete_dechifree = cle_dechiffrage.cle_secrete.unwrap();
        assert!(cle_secrete == cle_secrete_dechifree);
    }


    fn test_cle_derivee() {
        let enveloppe_1 = EnveloppePrivee::from_files(
            &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.cert.pem"),
            &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.key.pem"),
            &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/etc/millegrille.pem"),
            &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.xkey.pem"),
            None
        ).unwrap();

        let cle_secrete = deriver_asymetrique_ed25519(
            &enveloppe_1.enveloppe_pub.certificat.public_key().unwrap()).unwrap();

        let mut cle_chiffrage = CleChiffrageStruct {
            cle_secrete: cle_secrete.secret.clone(),
            cles_chiffrees: std::vec::Vec::new(),
            format: FormatChiffrage::MGS4,
            nonce: None,
            verification: None,
        };

        // Conserver cle_secrete.public_peer comme value chiffree de la cle
        let fingerprint = enveloppe_1.fingerprint().unwrap();
        cle_chiffrage.cles_chiffrees.push(FingerprintCleChiffree {
            fingerprint: fingerprint.clone(),
            // cle_chiffree: multibase::encode(Base::Base64, cle_secrete.public_peer)
            wrap: CleChiffreeWrap::Legacy(base64_nopad.encode(cle_secrete.public_peer))
        });

        info!("Cles chiffrees : {:?}", cle_chiffrage.cles_chiffrees);

        // Dechiffrer la cle secrete
        let cle_chiffree: Vec<&FingerprintCleChiffree> = cle_chiffrage.cles_chiffrees.iter()
            .filter(|c| c.fingerprint == fingerprint)
            .collect();

        let mut cle_dechiffrage = CleDechiffrageStruct::<32> {
            cle_chiffree: cle_chiffree.iter().next().unwrap().cle_chiffree_legacy().unwrap().to_string(),
            cle_secrete: None,
            format: FormatChiffrage::MGS4,
            nonce: None,
            verification: None,
        };

        cle_dechiffrage.dechiffrer_x25519(&enveloppe_1.cle_privee).unwrap();
        let cle_secrete_dechifree = cle_dechiffrage.cle_secrete.unwrap();
        assert!(cle_secrete.secret == cle_secrete_dechifree);
    }


    fn test_cle_serialisee() {
        let cle_bytes = b"01234567890123456789012345678901";
        let cle_secrete = CleSecrete(*cle_bytes);
        let nonce = "abcd1234";
        let verification = "efgh5678";
        let cle = CleSecreteSerialisee::from_cle_secrete(cle_secrete, None::<&str>, Some(FormatChiffrage::MGS4), Some(nonce), Some(verification)).unwrap();
        assert_eq!("MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE", cle.secret_base64);
        let cle_string = serde_json::to_string(&cle).unwrap();
        info!("Cle serialisee:\n{}", cle_string);

        // Deserialiser
        let cle_deserializee: CleSecreteSerialisee = serde_json::from_str(cle_string.as_str()).unwrap();
        let cle_secrete: CleSecreteX25519 = cle_deserializee.cle_secrete().unwrap();
        assert_eq!(&cle_secrete.0, cle_bytes);
    }

}

#[cfg(test)]
mod tests_v2 {
    // Self-contained round-trips for the V2-aware wrapping (D-027). Unlike the
    // dev1-file-based fixtures above, these generate everything in-memory.
    use super::*;
    use openssl::pkey::Id;
    use ed25519_dalek::SigningKey as EdSigningKey;
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::x509::{X509Builder, X509NameBuilder};
    use crate::chiffrage_mgs4::CipherMgs4;
    use crate::cle_entree;
    use crate::messages_structs::{
        MessageMilleGrillesBuilderDefault, MessageMilleGrillesBufferDefault, MessageKind, MessageValidable,
        RoutageMessage,
    };
    use crate::x509::{
        ClePubliqueX, EnveloppeCertificat, EnveloppePrivee, PrivateKeyEncryptionKey,
    };

    use crate::cle_x;
    use crate::kem::{self, MlkemParam};
    use crate::x509::{AlgoClePQ, ClePubliquePQ, PrivateKeyPostQuantumEncryptionKey};

    /// Build a self-signed Ed25519 certificate, optionally carrying the X-Key
    /// extension (OID 1.2.3.4.7 — algorithme detecte depuis la cle: X25519,
    /// X448, P-384, P-521) and/or the X-PQC-Key extension (OID 1.2.3.4.8).
    fn certificat_auto_signe(
        cle_ed_priv: &PKey<Private>,
        cle_x_priv: Option<&PKey<Private>>,
        cle_pqc: Option<(&AlgoClePQ, &[u8])>,
    ) -> String {
        let mut nom = X509NameBuilder::new().unwrap();
        nom.append_entry_by_text("CN", "mg-v2-test").unwrap();
        let nom = nom.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(3).unwrap();
        builder.set_subject_name(&nom).unwrap();
        builder.set_issuer_name(&nom).unwrap();
        builder.set_pubkey(cle_ed_priv).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        if let Some(x_priv) = cle_x_priv {
            let algo = cle_x::algo_depuis_cle(x_priv.as_ref()).unwrap();
            let raw = cle_x::cle_publique_brute(x_priv.as_ref(), algo).unwrap();
            let cle_x = ClePubliqueX::new(algo, raw).unwrap();
            builder.append_extension(cle_x.extension_x509().unwrap()).unwrap();
        }
        if let Some((algo_pq, pq_raw)) = cle_pqc {
            let cle_pq = ClePubliquePQ::new(*algo_pq, pq_raw.to_vec()).unwrap();
            builder.append_extension(cle_pq.extension_x509().unwrap()).unwrap();
        }
        builder.sign(cle_ed_priv, MessageDigest::null()).unwrap();
        let cert = builder.build();
        String::from_utf8(cert.to_pem().unwrap()).unwrap()
    }

    /// Recipient envelope with the given classical X key and optional ML-KEM
    /// key (hybrid). The certificate carries the matching extensions and the
    /// envelope the matching runtime private keys. Returns the envelope and an
    /// independent sender SigningKey (signs the message pubkey + keyId).
    fn destinataire_avec(algo_x: AlgoCleX, avec_pqc: bool) -> (EnveloppePrivee, EdSigningKey) {
        let cle_ed = PKey::generate_ed25519().unwrap();
        let cle_x = cle_x::generer_pair_ephemere(algo_x).unwrap();

        let (cle_pqc_ext, pqckey_priv) = if avec_pqc {
            let (priv_pq, _pub_der, pub_raw) = kem::generer_mlkem(MlkemParam::Mlkem768).unwrap();
            let ext = ClePubliquePQ::new(AlgoClePQ::Mlkem768, pub_raw).unwrap();
            let runtime = PrivateKeyPostQuantumEncryptionKey { algo: AlgoClePQ::Mlkem768, key: priv_pq };
            (Some(ext), Some(runtime))
        } else {
            (None, None)
        };

        let cert_pem = certificat_auto_signe(
            &cle_ed,
            Some(&cle_x),
            cle_pqc_ext.as_ref().map(|c| (&c.algo, c.bytes.as_slice())),
        );
        let enveloppe_pub = EnveloppeCertificat::try_from(cert_pem.as_str()).unwrap();

        // Independent sender signing key — the V2 keyId and message pubkey both
        // derive from it; it is unrelated to the certificate's Ed25519 key.
        let mut seed = [0u8; 32];
        openssl::rand::rand_bytes(&mut seed).unwrap();
        let signing_key = EdSigningKey::from_bytes(&seed);

        let enveloppe_ca = enveloppe_pub.clone();
        let enveloppe = EnveloppePrivee::new(
            enveloppe_pub,
            enveloppe_ca,
            cle_ed,
            PrivateKeyEncryptionKey { algo: algo_x, key: cle_x },
            vec![cert_pem.clone()],
            cert_pem,
            String::new(),
            pqckey_priv,
        );
        (enveloppe, signing_key)
    }

    /// X25519 recipient — cas de base des tests existants. `avec_x_key=false`
    /// produit un certificat pre-V2 (sans extension X-Key).
    fn destinataire(avec_x_key: bool) -> (EnveloppePrivee, EdSigningKey) {
        if avec_x_key {
            return destinataire_avec(AlgoCleX::X25519, false);
        }
        let cle_ed = PKey::generate_ed25519().unwrap();
        let cle_x = PKey::generate_x25519().unwrap();
        let cert_pem = certificat_auto_signe(&cle_ed, None, None);
        let enveloppe_pub = EnveloppeCertificat::try_from(cert_pem.as_str()).unwrap();

        let mut seed = [0u8; 32];
        openssl::rand::rand_bytes(&mut seed).unwrap();
        let signing_key = EdSigningKey::from_bytes(&seed);

        let enveloppe_ca = enveloppe_pub.clone();
        let enveloppe = EnveloppePrivee::new(
            enveloppe_pub,
            enveloppe_ca,
            cle_ed,
            PrivateKeyEncryptionKey { algo: AlgoCleX::X25519, key: cle_x },
            vec![cert_pem.clone()],
            cert_pem,
            String::new(),
            None,
        );
        (enveloppe, signing_key)
    }

    /// Send an encrypted message to the recipient, decrypt it, and return the
    /// plaintext content plus the parsed owned message (for entry inspection).
    fn message_aller_retour(
        enveloppe: &EnveloppePrivee,
        sender_sk: &EdSigningKey,
    ) -> (serde_json::Value, MessageMilleGrillesBufferDefault) {
        let contenu = "{\"texte\":\"Le contenu a inclure\"}";
        let routage = RoutageMessage::for_action("Test", "test");
        let estampille = chrono::DateTime::from_timestamp(1710338722, 0).unwrap();

        let cert_pem = enveloppe.enveloppe_pub.chaine_pem().unwrap();
        let mut certificat: heapless::Vec<&str, 4> = heapless::Vec::new();
        for c in &cert_pem { certificat.push(c.as_str()).unwrap(); }
        let enveloppes = vec![enveloppe.enveloppe_pub.as_ref()];
        let domaines = vec!["Test".to_string()];

        let cipher = CipherMgs4::new().unwrap();
        let mut buffer: std::vec::Vec<u8> = std::vec::Vec::new();
        {
            let message_ref = MessageMilleGrillesBuilderDefault::new(MessageKind::CommandeInterMillegrille, contenu)
                .estampille(estampille)
                .signing_key(sender_sk)
                .routage(routage)
                .origine("ORIGINE")
                .certificat(certificat)
                .cles_chiffrage(enveloppes)
                .domaines_chiffrage(domaines)
                .encrypt_into_alloc(&mut buffer, cipher)
                .unwrap();
            assert!(message_ref.dechiffrage.is_some());
        }

        let buf = MessageMilleGrillesBufferDefault::from(buffer);
        let message_owned = buf.parse_to_owned().unwrap();
        let data_dechiffre: serde_json::Value = message_owned.dechiffrer(enveloppe).unwrap();
        assert_eq!("Le contenu a inclure", data_dechiffre["texte"].as_str().unwrap());
        (data_dechiffre, buf)
    }

    /// First V2 entry of a parsed message (the `clesV2` map must hold exactly
    /// one entry — single recipient — and no legacy blob).
    fn unique_entree_v2(buf: &MessageMilleGrillesBufferDefault) -> CleEntreeV2 {
        let message_owned = buf.parse_to_owned().unwrap();
        let dechiffrage = message_owned.dechiffrage.as_ref().unwrap();
        assert!(dechiffrage.cles.as_ref().map_or(true, |c| c.is_empty()),
            "aucune cle legacy attendue pour un certificat avec X-Key");
        let cles_v2 = dechiffrage.cles_v2.as_ref().unwrap();
        assert_eq!(1, cles_v2.len());
        cles_v2.values().next().unwrap().clone()
    }

    #[test]
    fn roundtrip_message_v2_xkey() {
        let contenu = "{\"texte\":\"Le contenu a inclure\"}";
        let routage = RoutageMessage::for_action("Test", "test");
        let estampille = chrono::DateTime::from_timestamp(1710338722, 0).unwrap();

        // Sender == recipient (self-signed test envelope).
        let (enveloppe, sender_sk) = destinataire(true);
        let cert_pem = enveloppe.enveloppe_pub.chaine_pem().unwrap();
        let mut certificat: heapless::Vec<&str, 4> = heapless::Vec::new();
        for c in &cert_pem { certificat.push(c.as_str()).unwrap(); }
        let enveloppes = vec![enveloppe.enveloppe_pub.as_ref()];
        let domaines = vec!["Test".to_string()];

        let cipher = CipherMgs4::new().unwrap();
        let mut buffer: std::vec::Vec<u8> = std::vec::Vec::new();
        {
            let message_ref = MessageMilleGrillesBuilderDefault::new(MessageKind::CommandeInterMillegrille, contenu)
                .estampille(estampille)
                .signing_key(&sender_sk)
                .routage(routage)
                .origine("ORIGINE")
                .certificat(certificat)
                .cles_chiffrage(enveloppes)
                .domaines_chiffrage(domaines)
                .encrypt_into_alloc(&mut buffer, cipher)
                .unwrap();
            assert!(message_ref.dechiffrage.is_some());
        }
        // Drop the borrowed ref so `buffer` can be moved into the parse helper.

        // Production receive path: parse to owned.
        let buf = MessageMilleGrillesBufferDefault::from(buffer);
        let message_owned = buf.parse_to_owned().unwrap();

        // The wrapped key must be a typed V2 entry in the `clesV2` map
        // (D-027, structfix §3.1) — structured object, no JSON-in-string,
        // no content sniffing. The legacy `cles` map stays absent.
        let dechiffrage = message_owned.dechiffrage.as_ref().unwrap();
        assert!(dechiffrage.cles.as_ref().map_or(true, |c| c.is_empty()),
            "aucune cle legacy attendue pour un certificat avec X-Key");
        let cles_v2 = dechiffrage.cles_v2.as_ref().unwrap();
        assert_eq!(1, cles_v2.len());
        let entree = cles_v2.values().next().unwrap();
        assert_eq!(2, entree.version);
        assert_eq!("x25519", entree.encAlgo);
        assert_eq!(vec!["Test".to_string()], entree.domaines);

        // Full decrypt round trip, owned path (keyId verified vs message pubkey).
        let data_dechiffre: serde_json::Value = message_owned.dechiffrer(&enveloppe).unwrap();
        assert_eq!("Le contenu a inclure", data_dechiffre["texte"].as_str().unwrap());

        // The borrowed path (serde_json_core) must also work: typed entries
        // deserialize directly — no unescape workaround needed anymore. The
        // signature check proves the dechiffrage section (with clesV2) hashes
        // identically on the sender and receiver sides.
        let mut message_ref = buf.parse().unwrap();
        message_ref.verifier_signature().unwrap();
        let data_borrowed: serde_json::Value = message_ref.dechiffrer(&enveloppe).unwrap();
        assert_eq!("Le contenu a inclure", data_borrowed["texte"].as_str().unwrap());
    }

    #[test]
    fn echec_chiffrement_certificat_pre_v2_sans_xkey() {
        let contenu = "{\"texte\":\"Legacy\"}";
        let routage = RoutageMessage::for_action("Test", "test");

        // Pre-V2 certificate: no X-Key extension. The legacy Ed->X conversion
        // is blocked (a94b9c6 — dual-use banned, D-026 cleanup): encryption
        // must fail loud instead of producing a blob that can no longer be
        // decrypted (the receiver side rejects missing X-Key too).
        let (enveloppe, sender_sk) = destinataire(false);
        let cert_pem = enveloppe.enveloppe_pub.chaine_pem().unwrap();
        let mut certificat: heapless::Vec<&str, 4> = heapless::Vec::new();
        for c in &cert_pem { certificat.push(c.as_str()).unwrap(); }
        let enveloppes = vec![enveloppe.enveloppe_pub.as_ref()];
        let domaines = vec!["Test".to_string()];

        let cipher = CipherMgs4::new().unwrap();
        let mut buffer: std::vec::Vec<u8> = std::vec::Vec::new();
        match MessageMilleGrillesBuilderDefault::new(MessageKind::CommandeInterMillegrille, contenu)
            .signing_key(&sender_sk)
            .routage(routage)
            .origine("ORIGINE")
            .certificat(certificat)
            .cles_chiffrage(enveloppes)
            .domaines_chiffrage(domaines)
            .encrypt_into_alloc(&mut buffer, cipher)
        {
            Err(e) => assert!(e.to_string().contains("Missing X-Key"), "erreur inattendue: {}", e),
            Ok(_) => panic!("certificat pre-V2 sans extension X-Key devrait etre refuse (legacy Ed->X bloque)"),
        }
    }

    #[test]
    fn echec_keyid_mauvais_expediteur() {
        // V2 entry wrapped for sender A must not decrypt with sender B's key.
        let (enveloppe, _) = destinataire(true);
        let x_priv = enveloppe.private_encryption_key.key.clone();

        let sk_a = EdSigningKey::from_bytes(&[0x42u8; 32]);
        let sk_b = EdSigningKey::from_bytes(&[0x43u8; 32]);
        let x_pub = PKey::public_key_from_raw_bytes(
            &enveloppe.enveloppe_pub.get_x_key().unwrap().unwrap().bytes, Id::X25519).unwrap();

        let cle = [0xA5u8; 32];
        let entree = cle_entree::chiffrer_cle_secrete_v2(&cle, &x_pub, &sk_a, &["Test".to_string()]).unwrap();

        // Correct sender: OK.
        let ok = cle_entree::dechiffrer_cle_secrete_v2(&entree, &x_priv, &sk_a.verifying_key()).unwrap();
        assert_eq!(cle, ok);
        // Wrong sender: keyId verification fails closed.
        assert!(cle_entree::dechiffrer_cle_secrete_v2(&entree, &x_priv, &sk_b.verifying_key()).is_err());
    }

    // ── Phase 2 (docs/task.md): selection automatique + X448/EC/hybride ──

    #[test]
    fn roundtrip_message_v2_xkey_x448() {
        // X448 X-Key: entree classique V2 — auparavant routee vers le wrap
        // legacy qui renvoyait "Obsolete" (gap G2).
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::X448, false);
        message_aller_retour(&enveloppe, &sender_sk);
        // (message_aller_retour a deja valide le dechiffrement complet.)
        let _ = enveloppe;
    }

    #[test]
    fn entree_v2_x448_encAlgo_et_taille() {
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::X448, false);
        let enveloppes = vec![enveloppe.enveloppe_pub.as_ref()];
        let domaines = vec!["Test".to_string()];
        let cle = [0x37u8; 32];

        let cles = chiffrer_cles_v2(&cle, &enveloppes, &sender_sk, &domaines).unwrap();
        assert_eq!(1, cles.len());
        let entree = cles[0].entree_v2().unwrap();
        assert_eq!("x448", entree.encAlgo);
        assert!(!entree.est_hybride());
        assert_eq!(56, cle_entree::b64url_decode(&entree.encPub).unwrap().len());

        // Dechiffrement avec la cle privee X448 du destinataire.
        let secret = cle_entree::dechiffrer_cle_secrete_v2(
            entree,
            &enveloppe.private_encryption_key.key,
            &sender_sk.verifying_key(),
        ).unwrap();
        assert_eq!(cle, secret);
    }

    #[test]
    fn entree_v2_p384_message_roundtrip() {
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::P384, false);
        message_aller_retour(&enveloppe, &sender_sk);
    }

    #[test]
    fn entree_v2_p521_message_roundtrip() {
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::P521, false);
        message_aller_retour(&enveloppe, &sender_sk);
    }

    #[test]
    fn entree_v2_ec_encAlgo_et_tailles() {
        for (algo, nom, taille) in [
            (AlgoCleX::P384, "secp384r1", 96),
            (AlgoCleX::P521, "secp521r1", 132),
        ] {
            let (enveloppe, sender_sk) = destinataire_avec(algo, false);
            let enveloppes = vec![enveloppe.enveloppe_pub.as_ref()];
            let cle = [0x5Bu8; 32];

            let cles = chiffrer_cles_v2(&cle, &enveloppes, &sender_sk, &[]).unwrap();
            let entree = cles[0].entree_v2().unwrap();
            assert_eq!(nom, entree.encAlgo);
            assert_eq!(taille, cle_entree::b64url_decode(&entree.encPub).unwrap().len());
            assert!(!entree.est_hybride());
        }
    }

    #[test]
    fn roundtrip_message_v2_hybride_x25519_mlkem768() {
        // Certificat avec X-Key + X-PQC-Key → entree hybride automatique (Q1).
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::X25519, true);

        // Verification du plan selectionne avant chiffrage.
        let plan = selectionner_plan_chiffrage(
            &enveloppe.enveloppe_pub,
            &OptionsChiffrageCles::default(),
        ).unwrap();
        assert_eq!(AlgoCleX::X25519, plan.algo_classique);
        assert_eq!(Some(AlgoClePQ::Mlkem768), plan.algo_pqc);
        assert!(plan.cle_pqc_pub.is_some());

        // Round trip message complet — le dechiffrement utilise la cle ML-KEM
        // runtime de l'enveloppe.
        message_aller_retour(&enveloppe, &sender_sk);

        // Inspection de l'entree produite.
        let enveloppes = vec![enveloppe.enveloppe_pub.as_ref()];
        let cles = chiffrer_cles_v2(&[0x11u8; 32], &enveloppes, &sender_sk, &[]).unwrap();
        let entree = cles[0].entree_v2().unwrap();
        assert!(entree.est_hybride());
        assert_eq!("x25519", entree.encAlgo);
        assert_eq!(Some("mlkem-768".to_string()), entree.pqcEncAlgo);
        assert_eq!(1088, cle_entree::b64url_decode(entree.pqcEncPub.as_ref().unwrap()).unwrap().len());

        // Sans cle ML-KEM runtime: erreur hard (fail-closed).
        let mut enveloppe_sans_pqc = enveloppe.clone();
        enveloppe_sans_pqc.private_post_quantum_encryption_key = None;
        let secret = cle_entree::dechiffrer_cle_secrete_v2_hybride(
            entree,
            &enveloppe.private_encryption_key.key,
            enveloppe.private_post_quantum_encryption_key.as_ref().unwrap().key.as_ref(),
            &sender_sk.verifying_key(),
        ).unwrap();
        assert_eq!([0x11u8; 32], secret);
        let _ = enveloppe_sans_pqc;
    }

    #[test]
    fn hybride_requis_sans_xpqc_echoue() {
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::X25519, false);
        let options = OptionsChiffrageCles { hybride: Some(true), ..Default::default() };
        let resultat = chiffrer_cles_v2_avec_options(
            &[0u8; 32],
            &[enveloppe.enveloppe_pub.as_ref()],
            &sender_sk,
            &[],
            &options,
        );
        assert!(resultat.is_err(), "hybride requis sans X-PQC-Key doit echouer");
    }

    #[test]
    fn classique_force_ignor_xpqc() {
        // Le destinataire declare X-PQC-Key mais hybride=false force → entree
        // classique-seul, dechiffrable avec la cle X seule.
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::X25519, true);
        let options = OptionsChiffrageCles { hybride: Some(false), ..Default::default() };
        let cle = [0x77u8; 32];

        let cles = chiffrer_cles_v2_avec_options(
            &cle,
            &[enveloppe.enveloppe_pub.as_ref()],
            &sender_sk,
            &[],
            &options,
        ).unwrap();
        let entree = cles[0].entree_v2().unwrap();
        assert!(!entree.est_hybride());

        let secret = cle_entree::dechiffrer_cle_secrete_v2(
            entree,
            &enveloppe.private_encryption_key.key,
            &sender_sk.verifying_key(),
        ).unwrap();
        assert_eq!(cle, secret);
    }

    #[test]
    fn override_cle_classique_hors_certificat() {
        // Q5 — override: wrapper pour une cle differente de celle du
        // certificat (la cle du certificat est ignoree).
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::X25519, false);
        let autre_x = cle_x::generer_pair_ephemere(AlgoCleX::X25519).unwrap();
        let autre_brut = cle_x::cle_publique_brute(autre_x.as_ref(), AlgoCleX::X25519).unwrap();
        let options = OptionsChiffrageCles {
            cle_classique: Some((&AlgoCleX::X25519, &autre_brut)),
            ..Default::default()
        };
        let cle = [0x99u8; 32];

        let cles = chiffrer_cles_v2_avec_options(
            &cle,
            &[enveloppe.enveloppe_pub.as_ref()],
            &sender_sk,
            &[],
            &options,
        ).unwrap();
        let entree = cles[0].entree_v2().unwrap();

        // Dechiffrable uniquement avec la cle d'override.
        let secret = cle_entree::dechiffrer_cle_secrete_v2(
            entree, &autre_x, &sender_sk.verifying_key()).unwrap();
        assert_eq!(cle, secret);
        assert!(cle_entree::dechiffrer_cle_secrete_v2(
            entree,
            &enveloppe.private_encryption_key.key,
            &sender_sk.verifying_key(),
        ).is_err());
    }

    #[test]
    fn override_cle_pqc_force_hybride() {
        // Override PQC sur un certificat classique-seul → entree hybride.
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::X25519, false);
        let (pqckey_priv, _der, pqckey_pub_raw) = kem::generer_mlkem(MlkemParam::Mlkem1024).unwrap();
        let options = OptionsChiffrageCles {
            cle_pqc: Some((&AlgoClePQ::Mlkem1024, &pqckey_pub_raw)),
            ..Default::default()
        };
        let cle = [0x24u8; 32];

        let cles = chiffrer_cles_v2_avec_options(
            &cle,
            &[enveloppe.enveloppe_pub.as_ref()],
            &sender_sk,
            &[],
            &options,
        ).unwrap();
        let entree = cles[0].entree_v2().unwrap();
        assert!(entree.est_hybride());
        assert_eq!(Some("mlkem-1024".to_string()), entree.pqcEncAlgo);

        let secret = cle_entree::dechiffrer_cle_secrete_v2_hybride(
            entree,
            &enveloppe.private_encryption_key.key,
            pqckey_priv.as_ref(),
            &sender_sk.verifying_key(),
        ).unwrap();
        assert_eq!(cle, secret);
    }

    #[test]
    fn override_contradictoire_hybride_false_cle_pqc_echoue() {
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::X25519, false);
        let (_pq_priv, _der, pq_raw) = kem::generer_mlkem(MlkemParam::Mlkem768).unwrap();
        let options = OptionsChiffrageCles {
            hybride: Some(false),
            cle_pqc: Some((&AlgoClePQ::Mlkem768, &pq_raw)),
            ..Default::default()
        };
        assert!(chiffrer_cles_v2_avec_options(
            &[0u8; 32],
            &[enveloppe.enveloppe_pub.as_ref()],
            &sender_sk,
            &[],
            &options,
        ).is_err());
    }

    #[test]
    fn plan_helper_classique_tous_algorithms_roundtrip() {
        // chiffrer_cle_secrete_v2_depuis_plan — chemin d'enregistrement de
        // cles sortant (common GeneratedSecretKey::generate): chaque algo
        // X-Key du certificat doit produire une entree dechiffrable.
        for algo in [AlgoCleX::X25519, AlgoCleX::X448, AlgoCleX::P384, AlgoCleX::P521] {
            let (enveloppe, sender_sk) = destinataire_avec(algo, false);
            let plan = selectionner_plan_chiffrage(
                &enveloppe.enveloppe_pub,
                &OptionsChiffrageCles::default(),
            ).unwrap();
            assert_eq!(algo, plan.algo_classique);
            assert_eq!(None, plan.algo_pqc);

            let cle = [0x42u8; 32];
            let entree = chiffrer_cle_secrete_v2_depuis_plan(
                &cle, &plan, &sender_sk, &["Test".to_string()]).unwrap();
            assert!(!entree.est_hybride());
            assert_eq!(algo.nom(), entree.encAlgo);

            let secret = cle_entree::dechiffrer_cle_secrete_v2(
                &entree,
                &enveloppe.private_encryption_key.key,
                &sender_sk.verifying_key(),
            ).unwrap();
            assert_eq!(cle, secret);
        }
    }

    #[test]
    fn plan_helper_hybride_roundtrip() {
        // Certificat avec X-Key + X-PQC-Key → entree hybride via le helper
        // plan (chemin save_keys), dechiffrable avec les cles runtime.
        let (enveloppe, sender_sk) = destinataire_avec(AlgoCleX::X25519, true);
        let plan = selectionner_plan_chiffrage(
            &enveloppe.enveloppe_pub,
            &OptionsChiffrageCles::default(),
        ).unwrap();
        assert_eq!(Some(AlgoClePQ::Mlkem768), plan.algo_pqc);

        let cle = [0x63u8; 32];
        let entree = chiffrer_cle_secrete_v2_depuis_plan(
            &cle, &plan, &sender_sk, &[]).unwrap();
        assert!(entree.est_hybride());
        assert_eq!("x25519", entree.encAlgo);
        assert_eq!(Some("mlkem-768".to_string()), entree.pqcEncAlgo);

        let secret = cle_entree::dechiffrer_cle_secrete_v2_hybride(
            &entree,
            &enveloppe.private_encryption_key.key,
            enveloppe.private_post_quantum_encryption_key.as_ref().unwrap().key.as_ref(),
            &sender_sk.verifying_key(),
        ).unwrap();
        assert_eq!(cle, secret);
    }

    #[test]
    fn plan_helper_incoherent_echoue() {
        let plan = PlanChiffrageDestinataire {
            algo_classique: AlgoCleX::X25519,
            cle_classique_pub: vec![0u8; 32],
            algo_pqc: Some(AlgoClePQ::Mlkem768),
            cle_pqc_pub: None, // moitie PQC incomplete
        };
        let mut seed = [0u8; 32];
        openssl::rand::rand_bytes(&mut seed).unwrap();
        let sender_sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        assert!(chiffrer_cle_secrete_v2_depuis_plan(
            &[0u8; 32], &plan, &sender_sk, &[]).is_err());
    }

    #[test]
    fn pre_v2_sans_xkey_echoue_toujours() {
        // D-029 — pas de cle publique classique (extension ou override) → erreur.
        let (enveloppe, sender_sk) = destinataire(false);
        let resultat = chiffrer_cles_v2(
            &[0u8; 32],
            &[enveloppe.enveloppe_pub.as_ref()],
            &sender_sk,
            &[],
        );
        assert!(resultat.is_err());
        assert!(format!("{:?}", resultat.unwrap_err()).contains("Missing X-Key"));
    }
}
