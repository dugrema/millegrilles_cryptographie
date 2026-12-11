use std::collections::HashMap;
use std::fmt::{Debug, Formatter};
use std::fs::{read, read_to_string};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::error::Error;
use blake2::{Blake2s256, Digest};
use chrono::{DateTime, prelude::*};
use ed25519_dalek::{SecretKey, SigningKey};
use tracing::debug;
use multibase::{Base, encode};
use multihash::Multihash;
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1TimeRef};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private, Public};
use openssl::stack::Stack;
use openssl::x509::{X509, X509Extension, X509Ref, X509Req, X509ReqRef};
use x509_parser::parse_x509_certificate;

use crate::hachages::HachageCode;
use crate::securite::Securite;

// OID des extensions x509v3 de MilleGrille
const OID_EXCHANGES: &str = "1.2.3.4.0";
const OID_ROLES: &str = "1.2.3.4.1";
const OID_DOMAINES: &str = "1.2.3.4.2";
const OID_USERID: &str = "1.2.3.4.3";
const OID_DELEGATION_GLOBALE: &str = "1.2.3.4.4";
const OID_DELEGATION_DOMAINES: &str = "1.2.3.4.5";
const OID_DELEGATION_SOUS_DOMAINES: &str = "1.2.3.4.6";
/// X-Key (classical KEM), docs/pqc_design.md §7.1/§7.2. Payload: [algo: 1 octet][public key].
const OID_X_KEY: &str = "1.2.3.4.7";
/// X-PQC-Key (quantum KEM), docs/pqc_design.md §7.1/§7.2. Payload: [algo: 1 octet][public key].
/// NOTE: 1.2.3.4.7 est X-Key (classement classique, X25519/X448). 1.2.3.4.6 est
/// DELEGATIONS_SOUSDOMAINES_OID (Python). L'ancien prototype utilisait 1.2.3.4.6
/// avec version || X25519[32] mais n'a jamais ete emis en production (D-011).
const OID_X_PQC_KEY: &str = "1.2.3.4.8";

// ---------------------------------------------------------------------------
// Cle KEM portees par les extensions X-Key / X-PQC-Key (§7.2)
// ---------------------------------------------------------------------------

// AlgoCleX (algorithme KEM classique, code au 1er octet de l'extension X-Key)
// est defini dans le module cle_x — re-exporte ici pour preserver le chemin
// public `x509::AlgoCleX`.
pub use crate::cle_x::AlgoCleX;

impl AlgoCleX {
    /// Valide et emballe des octets bruts dans un `ClePubliqueX`.
    pub fn let_key(&self, bytes: Vec<u8>) -> Result<ClePubliqueX, Error> {
        ClePubliqueX::new(*self, bytes)
    }
}

/// Cle publique classique portee par l'extension X-Key (OID 1.2.3.4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClePubliqueX {
    pub algo: AlgoCleX,
    /// Raw public key bytes (32 octets X25519, 56 octets X448).
    pub bytes: Vec<u8>,
}

impl ClePubliqueX {
    pub fn new(algo: AlgoCleX, bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() != algo.pub_len() {
            return Err(Error::String(format!(
                "ClePubliqueX: cle {} de {} octets au lieu de {}",
                algo.nom(), bytes.len(), algo.pub_len()
            )));
        }
        Ok(Self { algo, bytes })
    }

    /// Valeur brute de l'extension : [algo: 1 octet][public key].
    pub fn valeur_extension(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + self.bytes.len());
        v.push(self.algo.code());
        v.extend_from_slice(&self.bytes);
        v
    }

    /// Extension X509 prete a empiler (non critique).
    pub fn extension_x509(&self) -> Result<X509Extension, ErrorStack> {
        extension_x509_donnees(OID_X_KEY, &self.valeur_extension())
    }
}

/// Algorithme KEM post-quantique, code au 1er octet de l'extension X-PQC-Key (§7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgoClePQ {
    Mlkem512,
    Mlkem768,
    Mlkem1024,
}

impl AlgoClePQ {
    pub fn code(&self) -> u8 {
        match self {
            AlgoClePQ::Mlkem512 => 0x01,
            AlgoClePQ::Mlkem768 => 0x02,
            AlgoClePQ::Mlkem1024 => 0x03,
        }
    }

    pub fn depuis_code(code: u8) -> Option<Self> {
        match code {
            0x01 => Some(AlgoClePQ::Mlkem512),
            0x02 => Some(AlgoClePQ::Mlkem768),
            0x03 => Some(AlgoClePQ::Mlkem1024),
            _ => None,
        }
    }

    pub fn nom(&self) -> &'static str {
        match self {
            AlgoClePQ::Mlkem512 => "mlkem-512",
            AlgoClePQ::Mlkem768 => "mlkem-768",
            AlgoClePQ::Mlkem1024 => "mlkem-1024",
        }
    }

    /// Taille de la cle publique brute (octets) — FIPS 203.
    pub fn pub_len(&self) -> usize {
        match self {
            AlgoClePQ::Mlkem512 => 800,
            AlgoClePQ::Mlkem768 => 1184,
            AlgoClePQ::Mlkem1024 => 1568,
        }
    }

    /// Valide et emballe des octets bruts dans un `ClePubliquePQ`.
    pub fn let_key(&self, bytes: Vec<u8>) -> Result<ClePubliquePQ, Error> {
        ClePubliquePQ::new(*self, bytes)
    }

    #[cfg(all(feature = "openssl", feature = "kem"))]
    pub fn vers_param_kem(&self) -> crate::kem::MlkemParam {
        match self {
            AlgoClePQ::Mlkem512 => crate::kem::MlkemParam::Mlkem512,
            AlgoClePQ::Mlkem768 => crate::kem::MlkemParam::Mlkem768,
            AlgoClePQ::Mlkem1024 => crate::kem::MlkemParam::Mlkem1024,
        }
    }

    #[cfg(all(feature = "openssl", feature = "kem"))]
    pub fn depuis_param_kem(param: crate::kem::MlkemParam) -> Self {
        match param {
            crate::kem::MlkemParam::Mlkem512 => AlgoClePQ::Mlkem512,
            crate::kem::MlkemParam::Mlkem768 => AlgoClePQ::Mlkem768,
            crate::kem::MlkemParam::Mlkem1024 => AlgoClePQ::Mlkem1024,
        }
    }
}

/// Enveloppe d'une cle privee de chiffrement classique (X25519, X448,
/// P-384 ou P-521).
///
/// Detecte automatiquement l'algorithme a partir du PEM charge.
/// Cette enumeration permet de traiter uniformement les algorithmes classiques
/// sans coder en dur le type de la cle dans `EnveloppePrivee`.
#[derive(Clone, Debug)]
pub struct PrivateKeyEncryptionKey {
    pub algo: AlgoCleX,
    pub key: PKey<Private>,
}

impl PrivateKeyEncryptionKey {
    /// Parse un PEM et detecte automatiquement l'algorithme (X25519, X448,
    /// P-384/secp384r1, P-521/secp521r1). Lance une erreur si la cle n'est
    /// pas une cle ECDH valide.
    pub fn depuis_pem(pem: &str) -> Result<Self, Error> {
        let pkey = PKey::private_key_from_pem(pem.as_bytes())
            .map_err(|e| Error::String(format!("PrivateKeyEncryptionKey: echec du chargement PEM : {:?}", e)))?;

        // Detection du type de cle (id OpenSSL + courbe EC via le groupe).
        let algo = crate::cle_x::algo_depuis_cle(pkey.as_ref()).map_err(|e| Error::String(format!(
            "PrivateKeyEncryptionKey: cle PEM inattendue (id={:?}) : {:?}",
            pkey.id(), e
        )))?;

        Ok(Self { algo, key: pkey })
    }

    /// Verifie que la cle correspond a un algorithme attendu.
    pub fn verifie_algo(&self, attendu: AlgoCleX) -> bool {
        self.algo == attendu
    }
}

/// Enveloppe d'une cle privee post-quantique (ML-KEM 512/768/1024).
///
/// Detecte automatiquement la taille du parametre a partir du PEM charge.
#[derive(Clone, Debug)]
pub struct PrivateKeyPostQuantumEncryptionKey {
    pub algo: AlgoClePQ,
    pub key: PKey<Private>,
}

impl PrivateKeyPostQuantumEncryptionKey {
    /// Parse un PEM et detecte automatiquement ML-KEM-512/768/1024.
    pub fn depuis_pem(pem: &str) -> Result<Self, Error> {
        let pkey = PKey::private_key_from_pem(pem.as_bytes())
            .map_err(|e| Error::String(format!("PrivateKeyPostQuantumEncryptionKey: echec du chargement PEM : {:?}", e)))?;

        let algo = if pkey.is_a(openssl::pkey::KeyType::ML_KEM_512) {
            AlgoClePQ::Mlkem512
        } else if pkey.is_a(openssl::pkey::KeyType::ML_KEM_768) {
            AlgoClePQ::Mlkem768
        } else if pkey.is_a(openssl::pkey::KeyType::ML_KEM_1024) {
            AlgoClePQ::Mlkem1024
        } else {
            return Err(Error::String(format!(
                "PrivateKeyPostQuantumEncryptionKey: cle PEM inattendue (id={:?})",
                pkey.id()
            )));
        };

        Ok(Self { algo, key: pkey })
    }

    /// Convertit vers le parametre KEM de la module kem.
    #[cfg(feature = "kem")]
    pub fn vers_param_kem(&self) -> crate::kem::MlkemParam {
        self.algo.vers_param_kem()
    }
}

/// Cle publique post-quantique portee par l'extension X-PQC-Key (OID 1.2.3.4.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClePubliquePQ {
    pub algo: AlgoClePQ,
    /// Raw ML-KEM public key bytes (800 / 1184 / 1568).
    pub bytes: Vec<u8>,
}

impl ClePubliquePQ {
    pub fn new(algo: AlgoClePQ, bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() != algo.pub_len() {
            return Err(Error::String(format!(
                "ClePubliquePQ: cle {} de {} octets au lieu de {}",
                algo.nom(), bytes.len(), algo.pub_len()
            )));
        }
        Ok(Self { algo, bytes })
    }

    /// Valeur brute de l'extension : [algo: 1 octet][public key].
    pub fn valeur_extension(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + self.bytes.len());
        v.push(self.algo.code());
        v.extend_from_slice(&self.bytes);
        v
    }

    /// Extension X509 prete a empiler (non critique).
    pub fn extension_x509(&self) -> Result<X509Extension, ErrorStack> {
        extension_x509_donnees(OID_X_PQC_KEY, &self.valeur_extension())
    }
}

/// Construit une extension x509v3 custom dont la valeur interne est exactement
/// `donnees` (octet string DER de [algo octet || cle]).
pub fn extension_x509_donnees(oid: &str, donnees: &[u8]) -> Result<X509Extension, ErrorStack> {
    let obj = Asn1Object::from_str(oid)?;
    let contents = Asn1OctetString::new_from_bytes(donnees)?;
    X509Extension::new_from_der(&obj, false, &contents)
}

#[inline]
pub fn charger_csr(pem: &str) -> Result<X509Req, ErrorStack> {
    X509Req::from_pem(pem.as_bytes())
}

pub fn csr_calculer_fingerprintpk(pem: &str) -> Result<String, Error> {
    let csr_parsed = X509Req::from_pem(pem.as_bytes())?;
    let cle_publique = csr_parsed.public_key()?.raw_public_key()?;
    Ok(hex::encode(cle_publique))
}

pub fn charger_chaine(pem: &str) -> Result<Vec<X509>, ErrorStack> {
    let stack = X509::stack_from_pem(pem.as_bytes());
    stack
}

pub fn calculer_fingerprint(cert: &X509) -> Result<String, Error> {
    // refact 2023.5.0 - le fingerprint (pubkey) correspond a la cle publique
    // note : risque de poisoning si cle privee est reutilisee dans plusieurs certificats
    let pk = cert.public_key()?;
    calculer_fingerprint_pk(&pk)
}

pub fn calculer_fingerprint_pk(pk: &PKey<Public>) -> Result<String, Error> {
    let cle_publique = match pk.raw_public_key() {
        Ok(inner) => inner,
        Err(e) => Err(e)?
    };
    let cle_hex = hex::encode(cle_publique);
    Ok(cle_hex)
}

pub fn calculer_idmg(cert: &X509) -> Result<String, Error> {
    calculer_idmg_ref(cert.deref())
}

pub fn calculer_idmg_ref(cert: &X509Ref) -> Result<String, Error> {
    let fingerprint = {
        let der = cert.to_der()?;
        let mut hasher = Blake2s256::new();
        hasher.update(der);
        hasher.finalize()
    };

    // Multihash
    let mh: Multihash<32> = Multihash::wrap(HachageCode::Blake2s256 as u64, fingerprint.as_ref()).unwrap();
    let mh_bytes: Vec<u8> = mh.to_bytes();

    // Preparation slice du IDMG, 41 bytes
    let mut idmg_slice: [u8; 41] = [0; 41];

    // Version
    idmg_slice[0] = 0x2;

    // SHA-256
    idmg_slice[5..41].clone_from_slice(mh_bytes.as_slice());

    // Date expiration ( ceil(epoch sec/1000) )
    let not_after: &Asn1TimeRef = cert.not_after();
    let date_parsed = match EnveloppeCertificat::formatter_date_epoch(not_after) {
        Ok(inner) => inner,
        Err(e) => Err(Error::String(format!("Erreur parsing date expiration pour calculer_idmg : {:?}", e)))?
    };

    // Calculer expiration avec ceil(epoch / 1000), permet de reduire la date a u32.
    let epoch_ts: f64 = date_parsed.timestamp() as f64;
    let epoch_ts: u32 = (epoch_ts / 1000.0).ceil() as u32;

    idmg_slice[1..5].clone_from_slice(&epoch_ts.to_le_bytes());

    let val: String = encode(Base::Base58Btc, idmg_slice);

    Ok(val)
}

#[derive(Clone)]
pub struct EnveloppeCertificat {
    pub certificat: X509,
    pub chaine: Vec<X509>,
    pub millegrille: Option<X509>,
}

impl EnveloppeCertificat {

    pub fn fingerprint(&self) -> Result<String, Error> {
        self.fingerprint_pk()
    }

    pub fn pubkey(&self) -> Result<Vec<u8>, Error> {
        let pk: PKey<Public> = self.certificat.public_key().unwrap();
        Ok(pk.raw_public_key()?)
    }

    pub fn not_valid_before(&self) -> Result<DateTime<Utc>, Error> {
        let not_before: &Asn1TimeRef = self.certificat.not_before();
        match EnveloppeCertificat::formatter_date_epoch(not_before) {
            Ok(date) => Ok(date),
            Err(e) => Err(Error::String(format!("Parsing erreur certificat not_valid_before : {:?}", e)))
        }
    }

    pub fn not_valid_after(&self) -> Result<DateTime<Utc>, Error> {
        let not_after: &Asn1TimeRef = self.certificat.not_after();
        match EnveloppeCertificat::formatter_date_epoch(not_after) {
            Ok(date) => Ok(date),
            Err(e) => Err(Error::String(format!("Parsing erreur certificat not_valid_after : {:?}", e)))
        }
    }

    pub fn idmg(&self) -> Result<String, Error> {
        let certificat = &self.certificat;
        let subject_name = certificat.subject_name();
        for entry in subject_name.entries_by_nid(Nid::ORGANIZATIONNAME) {
            let data = entry.data().as_slice().to_vec();
            return match String::from_utf8(data) {
                Ok(inner) => Ok(inner),
                Err(e) => Err(Error::String(format!("Erreur chargement IDMG : {:?}", e)))
            }
        }
        Err(Error::Str("IDMG non present sur certificat (OrganizationName)"))
    }

    /// Calcule le idmg pour ce certificat
    pub fn calculer_idmg(&self) -> Result<String, Error> {
        if self.est_ca()? {
            calculer_idmg(&self.certificat)
        } else {
            self.idmg()
        }
    }

    pub fn subject(&self) -> Result<HashMap<String, String>, Error> {
        let certificat = &self.certificat;
        let subject_name = certificat.subject_name();

        let mut resultat = HashMap::new();
        for entry in subject_name.entries() {
            let cle: &str = entry.object().nid().long_name()?;
            let data = entry.data().as_slice().to_vec();
            let valeur = String::from_utf8(data).expect("Erreur chargement IDMG");
            resultat.insert(cle.to_string(), valeur);
        }

        Ok(resultat)
    }

    pub fn get_common_name(&self) -> Result<String, Error> {
        let subject = self.subject()?;
        match subject.get("commonName") {
            Some(cn) => Ok(cn.to_owned()),
            None => Err(Error::Str("certificats.EnveloppeCertificat.get_common_name : commonName absent du subject"))
        }
    }

    pub fn issuer(&self) -> Result<HashMap<String, String>, Error> {
        let certificat = &self.certificat;
        let subject_name = certificat.issuer_name();

        let mut resultat = HashMap::new();
        for entry in subject_name.entries() {
            // debug!("Entry : {:?}", entry);
            let cle: &str = entry.object().nid().long_name()?;
            let data = entry.data().as_slice().to_vec();
            let valeur = String::from_utf8(data).expect("Erreur chargement IDMG");
            resultat.insert(cle.to_string(), valeur);
        }

        Ok(resultat)
    }

    /// Returns true for the (self-signed) ROOT CA
    pub fn est_ca(&self) -> Result<bool, Error> {
        // Check that the certificate has the CA attribute
        let extensions = self.extensions()?;
        if ! extensions.is_ca {
            return Ok(false);
        }
        // Ensure this is a self-signed certificate
        let subject = self.subject()?;
        let issuer = self.issuer()?;
        Ok(subject == issuer)
    }

    pub fn formatter_date_epoch(date: &Asn1TimeRef) -> Result<DateTime<Utc>, Error> {
        let date_string = date.to_string();
        // debug!("formatter_date_epoch Date string : {}", date_string);
        if date_string.contains("GMT") {
            let date_parsed = NaiveDateTime::parse_from_str(
                date_string.as_str(), "%b %d %T %Y GMT")
                .map_err(|e| Error::String(format!("ParseError {:?}", e)))?
                .and_local_timezone(Utc).unwrap();
            Ok(date_parsed)
        } else {
            Err(Error::Str("Format de date non supporte - doit etre GMT"))?
        }
    }

    pub fn fingerprint_pk(&self) -> Result<String, Error> {
        let pk = self.certificat.public_key()?;
        calculer_fingerprint_pk(&pk)
    }

    pub fn publickey_bytes(&self) -> Result<String, Error> {
        let pk = self.certificat.public_key()?;
        let b = pk.raw_public_key()?;
        Ok(multibase::encode(Base::Base64, b))
    }

    pub fn extensions(&self) -> Result<ExtensionsMilleGrille, Error> {
        match self.certificat.to_der() {
            Ok(inner) => parse_x509(inner.as_slice()),
            Err(e) => Err(Error::String(format!("EnveloppeCertificat::extensions Erreur {:?}", e)))
        }
    }

    /// Get the classical KEM public key (X-Key, OID 1.2.3.4.7) from the certificate.
    /// Returns None for certificates issued before V2 (without the extension).
    pub fn get_x_key(&self) -> Result<Option<ClePubliqueX>, Error> {
        let ext = self.extensions()?;
        Ok(ext.x_key)
    }

    /// Get the post-quantum KEM public key (X-PQC-Key, OID 1.2.3.4.8) from the certificate.
    /// Returns None for classical-only entities.
    pub fn get_x_pqc_key(&self) -> Result<Option<ClePubliquePQ>, Error> {
        let ext = self.extensions()?;
        Ok(ext.x_pqc_key)
    }

    pub fn ca_pem(&self) -> Result<Option<String>, Error> {
        match &self.millegrille {
            Some(inner) => {
                let resultat = String::from_utf8(inner.to_pem()?)?;
                Ok(Some(resultat))
            },
            None => Ok(None)
        }
    }

    pub fn chaine_pem(&self) -> Result<Vec<String>, Error> {
        let mut vec = Vec::with_capacity(4);
        for c in &self.chaine {
            vec.push(String::from_utf8(c.to_pem()?)?);
        }
        Ok(vec)
    }

    pub fn intermediaire_stack(&self) -> Result<Stack<X509>, Error> {
        let mut intermediaire: Stack<X509> = match Stack::new() {
            Ok(inner) => inner,
            Err(e) => Err(Error::Openssl(e))?
        };

        // Generer chaine intermediaire - skip cert[0] (leaf)
        for cert in &self.chaine[1..] {
            if let Err(e) = intermediaire.push(cert.to_owned()) {
                Err(Error::Openssl(e))?
            }
        }

        Ok(intermediaire)
    }

    pub fn chaine_fingerprint_pem(&self) -> Result<Vec<FingerprintPem>, Error> {
        let mut vec = Vec::with_capacity(4);
        for c in &self.chaine {
            let fingerprint = calculer_fingerprint(c)?;
            let pem = String::from_utf8(c.to_pem()?)?;
            vec.push(FingerprintPem { fingerprint, pem, cert_millegrille: false } )
        }
        Ok(vec)
    }

    pub fn from_file(cert: &Path) -> Result<Self, Error> {
        let chaine_pem_string = match read_to_string(cert) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_files Erreur read_to_string cert : {:?}", e)))?
        };
        Ok(EnveloppeCertificat::try_from(chaine_pem_string.as_str())?)
    }
}

impl TryFrom<&str> for EnveloppeCertificat {
    type Error = String;

    fn try_from<'a>(value: &str) -> Result<Self, Self::Error> {
        let pem = value.into();
        let chaine = match charger_chaine(pem) {
            Ok(inner) => inner,
            Err(e) => Err(format!("EnveloppeCertificat::try_from PEM invalide : {:?}", e))?
        };
        let certificat = match chaine.get(0) {
            Some(inner) => inner.to_owned(),
            None => Err(String::from("EnveloppeCertificat::try_from Erreur aucuns certificats"))?
        };

        Ok(Self {certificat, chaine, millegrille: None})
    }
}

impl Debug for EnveloppeCertificat {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.fingerprint_pk() {
            Ok(inner) => write!(f, "Certificat pk:{}", inner),
            Err(_) => write!(f, "Enveloppe certificat (no fingerprint)")
        }
    }
}

/// Enveloppe avec cle pour cle et certificat combine.
///
/// `cle_privee` holds the Ed25519 signing key.
/// `private_encryption_key` holds the classical KEM private key (X25519 or X448),
/// auto-detected from the PEM — **mandatory** (D-014).
/// `private_post_quantum_encryption_key` holds the PQC KEM private key
/// (ML-KEM-512/768/1024), auto-detected from PEM; optional until hybrid V2
/// decryption is wired up.
#[derive(Clone)]
pub struct EnveloppePrivee {
    pub enveloppe_pub: Arc<EnveloppeCertificat>,
    pub enveloppe_ca: Arc<EnveloppeCertificat>,
    pub cle_privee: PKey<Private>,
    pub private_encryption_key: PrivateKeyEncryptionKey,
    pub chaine_pem: Vec<String>,
    pub ca_pem: String,
    pub cle_privee_pem: String,
    pub private_post_quantum_encryption_key: Option<PrivateKeyPostQuantumEncryptionKey>,
}

impl EnveloppePrivee {

    pub fn new(
        enveloppe_pub: EnveloppeCertificat,
        enveloppe_ca: EnveloppeCertificat,
        cle_privee: PKey<Private>,
        private_encryption_key: PrivateKeyEncryptionKey,
        chaine_pem: Vec<String>,
        ca_pem: String,
        cle_privee_pem: String,
        private_post_quantum_encryption_key: Option<PrivateKeyPostQuantumEncryptionKey>,
    ) -> Self {
        Self {
            enveloppe_pub: Arc::new(enveloppe_pub),
            enveloppe_ca: Arc::new(enveloppe_ca),
            cle_privee, private_encryption_key, chaine_pem, ca_pem, cle_privee_pem, private_post_quantum_encryption_key
        }
    }

    pub fn from_str<C,K,A>(cert: C, key: K, ca: A, x25519_key: &str, mlkem_key: Option<&str>) -> Result<Self, Error>
        where C: AsRef<str>, K: ToString, A: ToString
    {
        let cert = cert.as_ref();
        let key = key.to_string();
        let ca = ca.to_string();
        let x25519_pem = x25519_key.to_string();

        debug!("EnveloppePrivee.from_str cert\n{}\nca\n{}", cert, ca);

        let enveloppe_pub = match EnveloppeCertificat::try_from(cert) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_str Erreur try_from cert : {:?}", e)))?
        };
        let cle_privee: PKey<Private> = match PKey::private_key_from_pem(key.as_bytes()) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_str Erreur try_from key : {:?}", e)))?
        };
        let enveloppe_ca = match EnveloppeCertificat::try_from(ca.as_str()) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_str Erreur try_from ca : {:?}", e)))?
        };

        // Classical encryption key: auto-detect X25519 or X448 from PEM (mandatory)
        let private_encryption_key = PrivateKeyEncryptionKey::depuis_pem(&x25519_pem)?;

        // PQC encryption key: optional, auto-detect ML-KEM variant
        let private_post_quantum_encryption_key = mlkem_key
            .map(|pem| PrivateKeyPostQuantumEncryptionKey::depuis_pem(pem))
            .transpose()?;

        let chaine_pem = enveloppe_pub.chaine_pem()?;
        let enveloppe = EnveloppePrivee {
            enveloppe_pub: Arc::new(enveloppe_pub),
            enveloppe_ca: Arc::new(enveloppe_ca),
            cle_privee, private_encryption_key, chaine_pem, ca_pem: ca, cle_privee_pem: key,
            private_post_quantum_encryption_key,
        };

        // Verifier que le CA, cert et cle privee correspondent. Lance une Err au besoin.
        enveloppe.verifier_correspondance()?;

        Ok(enveloppe)
    }

    pub fn from_files(cert: &PathBuf, key: &PathBuf, ca: &PathBuf, x25519_key: &PathBuf, mlkem_key: Option<&Path>) -> Result<Self, Error> {
        let chaine_pem_string = match read_to_string(cert) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_files Erreur read_to_string cert : {:?}", e)))?
        };
        let cle_privee_pem = match read_to_string(key) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_files Erreur read_to_string key : {:?}", e)))?
        };
        let ca_pem = match read_to_string(ca) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_files Erreur read_to_string ca : {:?}", e)))?
        };
        let x25519_pem = match read_to_string(x25519_key) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_files Erreur read_to_string x25519 key : {:?}", e)))?
        };
        let mlkem_pem = mlkem_key.and_then(|p| read_to_string(p).ok());

        EnveloppePrivee::from_str(chaine_pem_string, cle_privee_pem, ca_pem, &x25519_pem, mlkem_pem.as_deref())
    }

    pub fn from_str_combined<K, A>(key_cert: K, ca: A, x25519_key: &str, mlkem_key: Option<&str>) -> Result<Self, Error>
    where
        K: AsRef<str>,
        A: ToString,
    {
        let key_cert_str = key_cert.as_ref();
        let ca_str = ca.to_string();
        let x25519_pem = x25519_key.to_string();

        debug!("EnveloppePrivee.from_str_combined key_cert\nca\n{}", ca_str);

        let enveloppe_pub = match EnveloppeCertificat::try_from(key_cert_str) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_str_combined Erreur try_from cert : {:?}", e)))?
        };
        let cle_privee: PKey<Private> = match PKey::private_key_from_pem(key_cert_str.as_bytes()) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_str_combined Erreur try_from key : {:?}", e)))?
        };
        let enveloppe_ca = match EnveloppeCertificat::try_from(ca_str.as_str()) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_str_combined Erreur try_from ca : {:?}", e)))?
        };

        // Classical encryption key: auto-detect X25519 or X448 from PEM (mandatory)
        let private_encryption_key = PrivateKeyEncryptionKey::depuis_pem(&x25519_pem)?;

        // PQC encryption key: optional, auto-detect
        let private_post_quantum_encryption_key = mlkem_key
            .map(|pem| PrivateKeyPostQuantumEncryptionKey::depuis_pem(pem))
            .transpose()?;

        let chaine_pem = enveloppe_pub.chaine_pem()?;
        let enveloppe = EnveloppePrivee {
            enveloppe_pub: Arc::new(enveloppe_pub),
            enveloppe_ca: Arc::new(enveloppe_ca),
            cle_privee, private_encryption_key,
            chaine_pem,
            ca_pem: ca_str,
            cle_privee_pem: key_cert_str.to_string(),
            private_post_quantum_encryption_key,
        };

        // Verifier que le CA, cert et cle privee correspondent.
        enveloppe.verifier_correspondance()?;

        Ok(enveloppe)
    }

    pub fn from_files_combined(key_cert: &PathBuf, ca: &PathBuf, x25519_key: &PathBuf, mlkem_key: Option<&Path>) -> Result<Self, Error> {
        let key_cert_str = match read_to_string(key_cert) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_files_combined Erreur read_to_string key_cert : {:?}", e)))?
        };
        let ca_pem = match read_to_string(ca) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_files_combined Erreur read_to_string ca : {:?}", e)))?
        };
        let x25519_pem = match read_to_string(x25519_key) {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppePrivee from_files_combined Erreur read_to_string x25519 key : {:?}", e)))?
        };
        let mlkem_pem = mlkem_key.and_then(|p| read_to_string(p).ok());

        EnveloppePrivee::from_str_combined(key_cert_str, ca_pem, &x25519_pem, mlkem_pem.as_deref())
    }

    fn verifier_correspondance(&self) -> Result<(), Error> {
        // Verifier que la cle privee correspond au certificat (pubkey)
        let pubkey_vec = self.enveloppe_pub.pubkey()?;
        let private_pubkey_vec = match self.cle_privee.raw_public_key() {
            Ok(inner) => inner,
            Err(e) => Err(Error::String(format!("EnveloppeCertificat::verifier_correspondance Erreur cle privee -> public_key() {:?}", e)))?
        };

        debug!("Cle publiques cert et privkey vec\n{:?}\n{:?}", pubkey_vec, private_pubkey_vec);

        if pubkey_vec.as_slice() != private_pubkey_vec.as_slice() {
            Err(Error::Str("EnveloppeCertificat::verifier_correspondance Mismatch cle publique/privee"))?
        }

        if ! self.enveloppe_ca.est_ca()? {
            Err(Error::Str("Certificat CA n'est pas self-signed"))?
        }

        // Verifier que le CA correspond au certificat
        let idmg_cert = self.enveloppe_pub.idmg()?;
        let idmg_ca = self.enveloppe_ca.calculer_idmg()?;
        if idmg_cert != idmg_ca {
            Err(Error::String(format!("Mismatch IDMG CA ({}) et cert ({})", idmg_ca, idmg_cert)))?
        }

        // Verifier que les cles de chiffrement runtime correspondent aux
        // extensions declarees par le certificat (X-Key / X-PQC-Key) —
        // fail-closed (durcissement ksym, gap G1).
        self.verifier_correspondance_cles_chiffrement()?;

        Ok(())
    }

    /// Correspondance entre les extensions de cle du certificat
    /// (X-Key OID 1.2.3.4.7, X-PQC-Key OID 1.2.3.4.8) et les cles privees
    /// runtime de l'enveloppe — voir
    /// [`verifier_correspondance_cles_chiffrement`]. Appelee au chargement
    /// par [`EnveloppePrivee::verifier_correspondance`].
    fn verifier_correspondance_cles_chiffrement(&self) -> Result<(), Error> {
        let x_key_cert = self.enveloppe_pub.get_x_key()?;
        let x_pqc_cert = self.enveloppe_pub.get_x_pqc_key()?;
        verifier_correspondance_cles_chiffrement(
            x_key_cert.as_ref(),
            x_pqc_cert.as_ref(),
            Some(&self.private_encryption_key),
            self.private_post_quantum_encryption_key.as_ref(),
        )
    }

    pub fn fingerprint(&self) -> Result<String, Error> {
        let pk = self.enveloppe_pub.certificat.public_key()?;
        Ok(calculer_fingerprint_pk(&pk)?)
    }
}

/// Correspondance entre les cles de chiffrement declarees par le certificat
/// (X-Key OID 1.2.3.4.7, X-PQC-Key OID 1.2.3.4.8 — docs/pqc_design.md
/// §7.1/§7.2) et les cles privees runtime. **Fail-closed**: un desaccord
/// entre ce que le certificat declare et ce que l'instance detient scinderait
/// silencieusement « la cle vers laquelle le trafic entrant chiffre » de « la
/// cle sous laquelle les donnees locales sont wrappées ».
///
/// Enforcement optionnel — chaque moitie n'est verifiee que si le certificat
/// declare l'extension correspondante:
///
/// - **X-Key**: `runtime_x` (toujours present dans `EnveloppePrivee`, D-014)
///   doit porter le meme algorithme et la meme cle publique brute.
/// - **X-PQC-Key**: `runtime_pq` doit etre present (sinon fatal — le
///   certificat annoncerait une capacite PQC que l'instance ne peut pas
///   utiliser: `MLKEMKEYFILE` doit etre deploie avec l'emission du
///   certificat), avec le meme algorithme et la meme cle publique brute
///   (extraite via SPKI DER — requiert la feature `kem`; sans elle seul
///   l'algorithme est verifie).
pub fn verifier_correspondance_cles_chiffrement(
    x_key_cert: Option<&ClePubliqueX>,
    x_pqc_cert: Option<&ClePubliquePQ>,
    runtime_x: Option<&PrivateKeyEncryptionKey>,
    runtime_pq: Option<&PrivateKeyPostQuantumEncryptionKey>,
) -> Result<(), Error> {
    // ── Moitie classique: extension X-Key ↔ private_encryption_key ──
    if let Some(cert_x) = x_key_cert {
        let runtime_x = runtime_x.ok_or_else(|| Error::Str(
            "verifier_correspondance_cles_chiffrement: certificat declare l'extension X-Key mais aucune cle de chiffrement classique n'est configuree"))?;

        if runtime_x.algo != cert_x.algo {
            return Err(Error::String(format!(
                "verifier_correspondance_cles_chiffrement: X-Key divergent — certificat declare {:?}, cle runtime {:?}",
                cert_x.algo, runtime_x.algo)));
        }

        // Extraction de la cle publique brute adaptee a l'algorithme — les cles
        // EC (P-384/P-521) ne supportent pas EVP raw public keys (point SEC1
        // X||Y a la place), voir cle_x::cle_publique_brute.
        let pub_raw = crate::cle_x::cle_publique_brute(runtime_x.key.as_ref(), cert_x.algo)
            .map_err(|e| Error::String(format!(
                "verifier_correspondance_cles_chiffrement: extraction cle publique brute X runtime impossible: {:?}", e)))?;
        if pub_raw != cert_x.bytes {
            return Err(Error::Str(
                "verifier_correspondance_cles_chiffrement: X-Key divergent — la cle publique du certificat et la cle privee runtime ne correspondent pas"));
        }
    }

    // ── Moitie post-quantique: extension X-PQC-Key ↔ private_post_quantum_encryption_key ──
    if let Some(cert_pq) = x_pqc_cert {
        let runtime_pq = runtime_pq.ok_or_else(|| Error::Str(
            "verifier_correspondance_cles_chiffrement: certificat declare l'extension X-PQC-Key mais aucune cle privee ML-KEM n'est configuree (MLKEMKEYFILE)"))?;

        if runtime_pq.algo != cert_pq.algo {
            return Err(Error::String(format!(
                "verifier_correspondance_cles_chiffrement: X-PQC-Key divergent — certificat declare {}, cle runtime {}",
                cert_pq.algo.nom(), runtime_pq.algo.nom())));
        }

        #[cfg(all(feature = "openssl", feature = "kem"))]
        {
            // Les cles ML-KEM ne supportent pas EVP raw public keys — extraction
            // via SPKI DER (mmeme motif que kem::generer_mlkem).
            let pub_der = runtime_pq.key.public_key_to_der().map_err(|e| Error::String(format!(
                "verifier_correspondance_cles_chiffrement: public_key_to_der ML-KEM: {:?}", e)))?;
            let pub_raw = cert_pq.algo.vers_param_kem().raw_depuis_spki_der(&pub_der).map_err(|e| Error::String(format!(
                "verifier_correspondance_cles_chiffrement: SPKI -> cle publique ML-KEM brute: {:?}", e)))?;
            if pub_raw != cert_pq.bytes {
                return Err(Error::Str(
                    "verifier_correspondance_cles_chiffrement: X-PQC-Key divergent — la cle publique du certificat et la cle privee runtime ne correspondent pas"));
            }
        }
    }

    Ok(())
}

impl Debug for EnveloppePrivee {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let fingerprint = self.fingerprint().unwrap_or_else(|_| String::from("N/A"));
        f.write_str(format!("Enveloppe privee {}", fingerprint).as_str())
    }
}

impl TryInto<SigningKey> for &EnveloppePrivee {

    type Error = Error;

    fn try_into<'a>(self) -> Result<SigningKey, Self::Error> {
        let mut cle_privee_u8 = SecretKey::default();
        match self.cle_privee.raw_private_key() {
            Ok(inner) => cle_privee_u8.copy_from_slice(inner.as_slice()),
            Err(e) => Err(Error::String(format!("TryInto<SigningKey> for &EnveloppePrivee Erreur raw_private_key {:?}", e)))?
        };
        Ok(SigningKey::from_bytes(&cle_privee_u8))
    }

}

/// Parse et retourne une map avec le subject du CSR
pub fn get_csr_subject(csr: &X509ReqRef) -> Result<HashMap<String, String>, String> {
    let subject_name = csr.subject_name();

    let mut resultat = HashMap::new();
    for entry in subject_name.entries() {
        let cle: String = entry.object().nid().long_name().expect("Erreur chargement Nid de subject").into();
        let data = entry.data().as_slice().to_vec();
        let valeur = String::from_utf8(data).expect("Erreur chargement IDMG");
        resultat.insert(cle, valeur);
    }

    Ok(resultat)
}

fn parse_x509(cert: &[u8]) -> Result<ExtensionsMilleGrille, Error> {
    let (_, cert_parsed) = match parse_x509_certificate(&cert) {
        Ok(inner) => inner,
        Err(e) => Err(format!("Erreur parsing X509 : {:?}", e))?
    };
    debug!("Certificat X509 parsed : {:?}", cert_parsed);

    let extensions = cert_parsed.extensions();

    let mut exchanges = None;
    let mut roles = None;
    let mut domaines = None;
    let mut user_id = None;
    let mut delegation_globale = None;
    let mut delegation_domaines = None;
    let mut x_key: Option<ClePubliqueX> = None;
    let mut x_pqc_key: Option<ClePubliquePQ> = None;
    let mut is_ca = false;

    for ext in extensions {
        debug!("Extension ext = {:?}", ext);
        match ext.oid.to_id_string().as_str() {
            OID_EXCHANGES => { exchanges = Some(extraire_vec_strings(ext.value).expect("Erreur extraction exchanges")) },
            OID_ROLES => { roles = Some(extraire_vec_strings(ext.value).expect("Erreur extraction roles")) },
            OID_DOMAINES => { domaines = Some(extraire_vec_strings(ext.value).expect("Erreur extraction domaines")) },
            OID_USERID => { user_id = Some(String::from_utf8(ext.value.to_vec()).expect("Erreur extraction user_id")) },
            OID_DELEGATION_GLOBALE => { delegation_globale = Some(String::from_utf8(ext.value.to_vec()).expect("Erreur extraction delegation_globale")) },
            OID_DELEGATION_DOMAINES => { delegation_domaines = Some(extraire_vec_strings(ext.value).expect("Erreur extraction delegation_domaines")) },
            OID_X_KEY => {
                // X-Key : [algo: 1 octet][cle publique brute] — §7.2.
                match ext.value.split_first() {
                    Some((code, key)) if AlgoCleX::depuis_code(*code).is_some() => {
                        match AlgoCleX::depuis_code(*code)
                            .unwrap()
                            .let_key(key.to_vec())
                        {
                            Ok(cle) => x_key = Some(cle),
                            Err(e) => debug!("Extension X-Key ignoree : {:?}", e),
                        }
                    },
                    _ => debug!("Extension X-Key inconnue (code {:02x})", ext.value.first().copied().unwrap_or(0)),
                }
            },
            OID_X_PQC_KEY => {
                // X-PQC-Key : [algo: 1 octet][cle publique brute] — §7.2.
                match ext.value.split_first() {
                    Some((code, key)) if AlgoClePQ::depuis_code(*code).is_some() => {
                        match AlgoClePQ::depuis_code(*code)
                            .unwrap()
                            .let_key(key.to_vec())
                        {
                            Ok(cle) => x_pqc_key = Some(cle),
                            Err(e) => debug!("Extension X-PQC-Key ignoree : {:?}", e),
                        }
                    },
                    _ => debug!("Extension X-PQC-Key inconnue (code {:02x})", ext.value.first().copied().unwrap_or(0)),
                }
            },
            _ => (), // Inconnu
        }
    }

    // Verifier l'extension basicConstraints (OID 2.5.29.19)
    if let Ok(Some(basic_constraints)) = cert_parsed.basic_constraints() {
        is_ca = basic_constraints.value.ca;
    }
    debug!("basicConstraints is_ca = {}", is_ca);

    Ok(ExtensionsMilleGrille {
        exchanges, roles, domaines, user_id, delegation_globale,
        delegation_domaines, x_key, x_pqc_key, is_ca
    })
}

#[derive(Clone, Debug)]
pub struct ExtensionsMilleGrille {
    pub exchanges: Option<Vec<String>>,
    pub roles: Option<Vec<String>>,
    pub domaines: Option<Vec<String>>,
    pub user_id: Option<String>,
    pub delegation_globale: Option<String>,
    pub delegation_domaines: Option<Vec<String>>,
    /// Cle KEM classique (extension X-Key, OID 1.2.3.4.7). None = certificat pre-V2.
    pub x_key: Option<ClePubliqueX>,
    /// Cle KEM post-quantique (extension X-PQC-Key, OID 1.2.3.4.8). None = entite classique.
    pub x_pqc_key: Option<ClePubliquePQ>,
    /// basicConstraints CA flag extracted from the X.509 extension.
    pub is_ca: bool,
}

impl ExtensionsMilleGrille {
    /// Retourne le plus haut niveau de securite (echange) supporte par ce certificat
    pub fn exchange_top(&self) -> Result<Option<Securite>, &'static str> {
        match self.exchanges.as_ref() {
            Some(e) => {
                let mut sec = Securite::L1Public;
                for s in e {
                    if let Ok(inner_sec) = Securite::try_from(s.as_str()) {
                        let rk_courant = sec.clone() as isize;
                        let rk_inner = inner_sec.clone() as isize;
                        if rk_courant < rk_inner {
                            sec = inner_sec;
                        }
                    }
                }

                Ok(Some(sec))
            },
            None => Ok(None),
        }
    }
}

impl TryFrom<X509Ref> for ExtensionsMilleGrille {
    type Error = Error;

    fn try_from(value: X509Ref) -> Result<Self, Self::Error> {
        let cert_der = match value.to_der() {
            Ok(inner) => inner,
            Err(e) => Err(format!("TryFrom<X509Ref> Erreur {:?}", e))?
        };
        parse_x509(&cert_der)
    }
}

fn extraire_vec_strings(data: &[u8]) -> Result<Vec<String>, String> {
    let value= String::from_utf8(data.to_vec()).expect("Erreur lecture exchanges");
    let split = value.split(",");
    let mut vec = Vec::new();
    for v in split {
        vec.push(String::from(v));
    }

    Ok(vec)
}

#[derive(Clone, Debug)]
pub struct FingerprintPem {
    pub fingerprint: String,

    /// Chaine PEM du certificat
    pub pem: String,

    /// True si le pem represente le certificat de MilleGrille
    pub cert_millegrille: bool,
}

pub struct InfoIdmg {
    pub version: u8,
    pub expiration: DateTime<Utc>,
    pub hachage_mh: Vec<u8>,
}

pub fn lire_idmg(idmg: &str) -> Result<InfoIdmg, Error> {
    let val = multibase::decode(idmg)?.1;

    let version = val[0];

    match version {
        0x2 => {
            let mut val_bytes = [0u8; 4];
            val_bytes.copy_from_slice(&val[1..5]);
            let epoch_val = u32::from_le_bytes(val_bytes);
            // Convertir en secondes, la valeur epoch est en secondes/1000
            let epoch_val = epoch_val * 1_000;
            let epoch_ts = match DateTime::from_timestamp(epoch_val as i64, 0) {
                Some(inner) => inner,
                None => Err(Error::Str("lire_idmg erreur DateTime::from_timestamp"))?
            };
            let hachage_mh = val[5..].to_vec();
            Ok(InfoIdmg {version: 0x2, expiration: epoch_ts, hachage_mh})
        },
        _ => Err(Error::Str("Version idmg non supportee"))?
    }
}

pub fn parse_encrypted_private_key(pem_path: &Path, password: &str) -> Result<PKey<Private>, Error> {
    let pem_data = read(pem_path)?;
    let pkey: PKey<Private> = PKey::private_key_from_pem_passphrase(
        pem_data.as_slice(),
        password.as_bytes()
    )?;
    Ok(pkey)
}

#[cfg(test)]
pub mod messages_structs_tests {
    use super::*;
    use tracing::{info, error};

    pub const CERT_1: &str = r#"-----BEGIN CERTIFICATE-----
MIIClDCCAkagAwIBAgIUQuFP9EOrsQuFkWnXEH8UQNZ1EN4wBQYDK2VwMHIxLTAr
BgNVBAMTJGY4NjFhYWZkLTUyOTctNDA2Zi04NjE3LWY3Yjg4MDlkZDQ0ODFBMD8G
A1UEChM4emVZbmNScUVxWjZlVEVtVVo4d2hKRnVIRzc5NmVTdkNUV0U0TTQzMml6
WHJwMjJiQXR3R203SmYwHhcNMjQwMjIwMTE0NjUzWhcNMjQwMzIyMTE0NzEzWjCB
gTEtMCsGA1UEAwwkZjg2MWFhZmQtNTI5Ny00MDZmLTg2MTctZjdiODgwOWRkNDQ4
MQ0wCwYDVQQLDARjb3JlMUEwPwYDVQQKDDh6ZVluY1JxRXFaNmVURW1VWjh3aEpG
dUhHNzk2ZVN2Q1RXRTRNNDMyaXpYcnAyMmJBdHdHbTdKZjAqMAUGAytlcAMhANHZ
whRt4OWZcSSUidlxR4BQ1VvJE93uugvzxg3Vss0xo4HdMIHaMCsGBCoDBAAEIzQu
c2VjdXJlLDMucHJvdGVnZSwyLnByaXZlLDEucHVibGljMAwGBCoDBAEEBGNvcmUw
TAYEKgMEAgREQ29yZUJhY2t1cCxDb3JlQ2F0YWxvZ3VlcyxDb3JlTWFpdHJlRGVz
Q29tcHRlcyxDb3JlUGtpLENvcmVUb3BvbG9naWUwDwYDVR0RBAgwBoIEY29yZTAf
BgNVHSMEGDAWgBRQUbOqbsQcXmnk3+moqmk1PXOGKjAdBgNVHQ4EFgQU4+j+8rBR
K+WeiFzo6EIR+t0C7o8wBQYDK2VwA0EAab2vFykbUk1cWugRd10rGiTKp/PKZdG5
X+Y+lrHe8AHcrpGGtUV8mwwcDsRbw2wtRq2ENceNlQAcwblEkxLvCA==
-----END CERTIFICATE-----
"#;

    pub const CERT_INTER: &str = r#"-----BEGIN CERTIFICATE-----
MIIBozCCAVWgAwIBAgIKAnY5ZhNJUlVzaTAFBgMrZXAwFjEUMBIGA1UEAxMLTWls
bGVHcmlsbGUwHhcNMjQwMTMwMTM1NDU3WhcNMjUwODEwMTM1NDU3WjByMS0wKwYD
VQQDEyRmODYxYWFmZC01Mjk3LTQwNmYtODYxNy1mN2I4ODA5ZGQ0NDgxQTA/BgNV
BAoTOHplWW5jUnFFcVo2ZVRFbVVaOHdoSkZ1SEc3OTZlU3ZDVFdFNE00MzJpelhy
cDIyYkF0d0dtN0pmMCowBQYDK2VwAyEAPUMU7tlz3HCEB+VzG8NVFQ/nFKjIOZmV
egt+ub3/7SajYzBhMBIGA1UdEwEB/wQIMAYBAf8CAQAwCwYDVR0PBAQDAgEGMB0G
A1UdDgQWBBRQUbOqbsQcXmnk3+moqmk1PXOGKjAfBgNVHSMEGDAWgBTTiP/MFw4D
DwXqQ/J2LLYPRUkkETAFBgMrZXADQQB6S4tids+r9e5d+mwpdkrAE2k3+8H0x65z
WD5eP7A2XeEr0LbxRPNyaO+Q8fvnjjCKasn97MTPSCXnU/4JbWYK
-----END CERTIFICATE-----
"#;

    pub const CERT_CA: &str = r#"-----BEGIN CERTIFICATE-----
MIIBQzCB9qADAgECAgoHBykXJoaCCWAAMAUGAytlcDAWMRQwEgYDVQQDEwtNaWxs
ZUdyaWxsZTAeFw0yMjAxMTMyMjQ3NDBaFw00MjAxMTMyMjQ3NDBaMBYxFDASBgNV
BAMTC01pbGxlR3JpbGxlMCowBQYDK2VwAyEAnnixameVCZAzfx4dO+L63DOk/34I
/TC4fIA1Rxn19+KjYDBeMA8GA1UdEwEB/wQFMAMBAf8wCwYDVR0PBAQDAgLkMB0G
A1UdDgQWBBTTiP/MFw4DDwXqQ/J2LLYPRUkkETAfBgNVHSMEGDAWgBTTiP/MFw4D
DwXqQ/J2LLYPRUkkETAFBgMrZXADQQBSb0vXhw3pw25qrWoMjqROjawe7/kMlu7p
MJyb/Ppa2C6PraSVPgJGWKl+/5S5tBr58KFNg+0H94CH4d1VCPwI
-----END CERTIFICATE-----
"#;

    // #[test]
    // fn test_load_encrypted_key() {
    //     let path = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/certissuer/ca.pem");
    //     let enveloppe = EnveloppeCertificat::from_file(path.as_path()).unwrap();
    //     let password = "DUMMY";
    //     let result = parse_encrypted_private_key(path.as_path(), password).unwrap();
    //     let public_key = enveloppe.certificat.public_key().unwrap();
    //     // Ensure the decrypted key corresponds to the certificate
    //     assert!(result.public_eq(&public_key))
    // }

    fn test_try_from_str_1cert() {
        let cert = EnveloppeCertificat::try_from(CERT_1).unwrap();
        info!("Certificat charge OK : {}", cert.fingerprint().unwrap());
        assert_eq!("d1d9c2146de0e59971249489d971478050d55bc913ddeeba0bf3c60dd5b2cd31", cert.fingerprint().unwrap());
        assert_eq!(1, cert.chaine.len());
        assert_eq!("f861aafd-5297-406f-8617-f7b8809dd448", cert.get_common_name().unwrap());
        let subject = cert.subject().unwrap();
        info!("Subject : {:?}", subject);
        assert_eq!("core", subject.get("organizationalUnitName").unwrap());
        let idmg = cert.idmg().unwrap();
        assert_eq!("zeYncRqEqZ6eTEmUZ8whJFuHG796eSvCTWE4M432izXrp22bAtwGm7Jf", idmg.as_str());
    }


    fn test_try_from_str_chaine() {
        let chaine = vec![CERT_1, CERT_INTER].join("\n");
        let cert = EnveloppeCertificat::try_from(chaine.as_str()).unwrap();
        info!("Certificat charge OK : {}", cert.fingerprint().unwrap());
        assert_eq!("d1d9c2146de0e59971249489d971478050d55bc913ddeeba0bf3c60dd5b2cd31", cert.fingerprint().unwrap());
        assert_eq!(2, cert.chaine.len());
    }


    fn test_extensions() {
        let cert = EnveloppeCertificat::try_from(CERT_1).unwrap();
        let extensions = cert.extensions().unwrap();
        info!("Extensions : {:?}", extensions);
        let roles = extensions.roles.unwrap();
        assert_eq!("core", roles.get(0).unwrap());
        let securite = extensions.exchanges.unwrap();
        assert_eq!(4, securite.len());
        assert_eq!("4.secure", securite.get(0).unwrap());
    }

    #[test]
    fn extension_x_key_roundtrip() {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest;
        use openssl::x509::{X509Builder, X509NameBuilder};

        // Construire les deux extensions avec des cles factices de bonne taille.
        let cle_x = ClePubliqueX::new(AlgoCleX::X25519, vec![0x7Au8; 32]).unwrap();
        let cle_pq = ClePubliquePQ::new(AlgoClePQ::Mlkem768, vec![0x42u8; 1184]).unwrap();

        // Certificat auto-signe Ed25519 portant les extensions.
        let cle = PKey::generate_ed25519().unwrap();
        let mut nom = X509NameBuilder::new().unwrap();
        nom.append_entry_by_text("CN", "mg-xkey-test").unwrap();
        let nom = nom.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(3).unwrap();
        builder.set_subject_name(&nom).unwrap();
        builder.set_issuer_name(&nom).unwrap();
        builder.set_pubkey(&cle).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        builder.append_extension(cle_x.extension_x509().unwrap()).unwrap();
        builder.append_extension(cle_pq.extension_x509().unwrap()).unwrap();
        builder.sign(&cle, MessageDigest::null()).unwrap();
        let cert = builder.build();

        // Re-parsre avec le parseur x509-parser du crate.
        let ext = parse_x509(&cert.to_der().unwrap()).unwrap();
        assert_eq!(Some(cle_x), ext.x_key);
        assert_eq!(Some(cle_pq), ext.x_pqc_key);
    }

    #[test]
    fn extension_x_key_tailles_validees() {
        // Taille de cle incorrecte rejetee.
        assert!(ClePubliqueX::new(AlgoCleX::X448, vec![0u8; 32]).is_err());
        assert!(ClePubliquePQ::new(AlgoClePQ::Mlkem512, vec![0u8; 1184]).is_err());
        // 800 est la taille brute ML-KEM-512 (FIPS 203), pas 768 (celle du ct).
        assert!(ClePubliquePQ::new(AlgoClePQ::Mlkem512, vec![0u8; 800]).is_ok());
        // Extension sur un certificat sans extension X-Key = None.
        let cert = EnveloppeCertificat::try_from(CERT_1).unwrap();
        let ext = cert.extensions().unwrap();
        assert!(ext.x_key.is_none() && ext.x_pqc_key.is_none());
    }


    fn test_idmg() {
        let cert = EnveloppeCertificat::try_from(CERT_CA).unwrap();
        let idmg = cert.calculer_idmg().unwrap();
        assert_eq!("zeYncRqEqZ6eTEmUZ8whJFuHG796eSvCTWE4M432izXrp22bAtwGm7Jf", idmg.as_str());
        assert!(cert.est_ca().unwrap());
    }


    fn test_enveloppe_privee() {
        let path_cert = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.cert.pem");
        let path_key = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.key.pem");
        let path_ca = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/etc/millegrille.pem");
        let path_xkey = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.xkey.pem");

        // Charger enveloppe. Verifie automatiquement la correspondance.
        let result = EnveloppePrivee::from_files(&path_cert, &path_key, &path_ca, &path_xkey, None);
        if let Err(e) = &result {
            error!("{:?}", e);
        }
        assert!(result.is_ok())
    }


    fn test_enveloppe_privee_combined() {
        let path_keycert = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/manager.pem");
        let path_ca = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/etc/millegrille.pem");
        let path_xkey = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.xkey.pem");

        // Charger enveloppe. Verifie automatiquement la correspondance.
        let result = EnveloppePrivee::from_files_combined(&path_keycert, &path_ca, &path_xkey, None);
        if let Err(e) = &result {
            error!("{:?}", e);
        }
        assert!(result.is_ok())
    }


    fn test_enveloppe_privee_mismatch_cert() {
        let path_cert_mauvais = PathBuf::from("/var/opt/millegrilles/secrets/pki.instance.cert");
        let path_key = PathBuf::from("/var/opt/millegrilles/secrets/pki.core.key");
        let path_ca = PathBuf::from("/var/opt/millegrilles/configuration/pki.millegrille.cert");
        let path_xkey = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.xkey.pem");

        // Charger enveloppe. Verifie automatiquement la correspondance.
        assert!(EnveloppePrivee::from_files(&path_cert_mauvais, &path_key, &path_ca, &path_xkey, None).is_err());
    }


    fn test_lire_idmg() {
        let val = lire_idmg("zeYncRqEqZ6eTEmUZ8whJFuHG796eSvCTWE4M432izXrp22bAtwGm7Jf").unwrap();
        debug!("test_lire_idmg zeYncRqEqZ6eTEmUZ8whJFuHG796eSvCTWE4M432izXrp22bAtwGm7Jf version : {}", val.version);
        assert_eq!(0x2, val.version);
        assert_eq!(2273267000, val.expiration.timestamp());
    }

    // Certs with basicConstraints CA:TRUE (real CA)
    pub const CERT_CA_WITH_BC: &str = r#"-----BEGIN CERTIFICATE-----
MIIBqzCCAVCgAwIBAgIUO+kPwljgxGzePAOWIUCt5o1azq8wCgYIKoZIzj0EAwIw
JDEQMA4GA1UECgwHVGVzdCBDQTEQMA4GA1UEAwwHVGVzdCBDQTAeFw0yNjExMTUx
NzA5NTVaFw0yNzExMTUxNzA5NTVaMCQxEDAOBgNVBAoMB1Rlc3QgQ0ExEDAOBgNV
BAMMB1Rlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATrCwmLrOo8lTYn
+ZNVtCO37o7SstirEgOu2DSJklfua6a5RfVF6pteGO+4pk59Ds9dLPym5YqSyHAS
O4oizuN/o2AwXjAdBgNVHQ4EFgQUZWv5z8JRDc0h/n0zYu3k97uekZcwHwYDVR0j
BBgwFoAUZWv5z8JRDc0h/n0zYu3k97uekZcwDwYDVR0TAQH/BAUwAwEB/zALBgNV
HQ8EBAMCAQYwCgYIKoZIzj0EAwIDSQAwRgIhAOXyaZzNNizOPhsddzLnUtq2mrRf
7hcOuX1FUkgdnc17AiEA+sHeJjdbAsNkDR7vNrVWYPzN8bf30wNXhekMZ9t9NHg=
-----END CERTIFICATE-----
"#;

    // Leaf cert signed by CA with basicConstraints CA:FALSE
    pub const CERT_LEAF_WITH_BC: &str = r#"-----BEGIN CERTIFICATE-----
MIIBpzCCAU2gAwIBAgIUEUO7vLXdI8V2owaF5Rr0TX/ZeBEwCgYIKoZIzj0EAwIw
JDEQMA4GA1UECgwHVGVzdCBDQTEQMA4GA1UEAwwHVGVzdCBDQTAeFw0yNjExMTUx
NzEwMDRaFw0yNzExMTUxNzEwMDRaMCcxETAPBgNVBAoMCFRlc3QgT3JnMRIwEAYD
VQQDDAlUZXN0IExlYWYwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATmXt0soDth
GVYIWreygSmmSy9Z9ACgJ6vJi91QdY0VRjrbiO2oWCmfi1wbt+aC+w03nVyQRMRP
P8RN7/2HjCqUo1owWDAJBgNVHRMEAjAAMAsGA1UdDwQEAwIFoDAdBgNVHQ4EFgQU
IWY9gVrMOEPVSdgUsZgjRzq1ftEwHwYDVR0jBBgwFoAUZWv5z8JRDc0h/n0zYu3k
97uekZcwCgYIKoZIzj0EAwIDSAAwRQIhAIQVag/Lv7hA3vU1muvw3JZH3dCjadIF
8bfz028B11RFAiAztjvwIfzmv6iBAhKdHlnGgb1fXD3vdaLNbKHWgGoIZQ==
-----END CERTIFICATE-----
"#;

    // Self-signed cert with basicConstraints CA:FALSE (same subject == issuer but NOT a CA)
    pub const CERT_SELF_SIGNED_CA_FALSE: &str = r#"-----BEGIN CERTIFICATE-----
MIIBljCCATugAwIBAgICEjQwCgYIKoZIzj0EAwIwLDEUMBIGA1UECgwLU2VsZiBT
aWduZWQxFDASBgNVBAMMC1NlbGYgU2lnbmVkMB4XDTI2MTExNTE3MTIzOVoXDTI3
MTExNTE3MTIzOVowLDEUMBIGA1UECgwLU2VsZiBTaWduZWQxFDASBgNVBAMMC1Nl
bGYgU2lnbmVkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEiiF5cziTgq1AEmSI
ZEcfgBQ44V0e4e9IQZ6j6xRjXcxk2LizBRuJZSQwfTjl5u/KrC97Ka7GnNw/R5Mu
XkkcSqNNMEswHQYDVR0OBBYEFKcuLuHgK+xoKA9bgMWOVQNMf5l0MB8GA1UdIwQY
MBaAFKcuLuHgK+xoKA9bgMWOVQNMf5l0MAkGA1UdEwQCMAAwCgYIKoZIzj0EAwID
SQAwRgIhAJh26Ug4NKYwzM2yqw4cjhUxcZrXvoVpO7cwREohb13BAiEA977181VE
8n8Ftg8HihwymtbguzzgbsVpTLCOyakJqZ4=
-----END CERTIFICATE-----
"#;

    // Self-signed cert with NO basicConstraints extension at all
    pub const CERT_SELF_SIGNED_NO_BC: &str = r#"-----BEGIN CERTIFICATE-----
MIIBdDCCARugAwIBAgIUS0sRCebmTjjDCrWrVIdf0KA7GM0wCgYIKoZIzj0EAwIw
KTESMBAGA1UECgwJTm8gQkMgT3JnMRMwEQYDVQQDDApObyBCQyBDZXJ0MB4XDTI2
MTExNTE3MTAzM1oXDTI3MTExNTE3MTAzM1owKTESMBAGA1UECgwJTm8gQkMgT3Jn
MRMwEQYDVQQDDApObyBCQyBDZXJ0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
YtPsNLeXKQtR9W7NkTiigZqmoPNE7sKrBa4qqNromCo/C7m/qbeVWTInnQqvxEPw
Q+EEScR1Q6gOcy92jhtEPqMhMB8wHQYDVR0OBBYEFEpDD8MMXvXUkdLuS3ynL/27
X7M6MAoGCCqGSM49BAMCA0cAMEQCICx9WNlYOj5G9I6RKvpm2U7j19YK7T7m5/bv
CxR9J0e6AiB3ywVZfsWla4cqZuc+lSJgrXgzYf/DIafo1fFdE/3AlQ==
-----END CERTIFICATE-----
"#;

    #[test]
    fn test_est_ca_true() {
        let cert = EnveloppeCertificat::try_from(CERT_CA_WITH_BC).unwrap();
        assert!(cert.est_ca().unwrap());
        let extensions = cert.extensions().unwrap();
        assert!(extensions.is_ca);
    }

    #[test]
    fn test_est_ca_leaf_false() {
        let cert = EnveloppeCertificat::try_from(CERT_LEAF_WITH_BC).unwrap();
        assert!(!cert.est_ca().unwrap());
        let extensions = cert.extensions().unwrap();
        assert!(!extensions.is_ca);
    }

    #[test]
    fn test_est_ca_self_signed_ca_false() {
        // This cert is self-signed (subject == issuer) but has CA:FALSE.
        // The old implementation would incorrectly return true.
        let cert = EnveloppeCertificat::try_from(CERT_SELF_SIGNED_CA_FALSE).unwrap();
        let subject = cert.subject().unwrap();
        let issuer = cert.issuer().unwrap();
        assert_eq!(subject, issuer, "cert is self-signed");
        assert!(!cert.est_ca().unwrap(), "self-signed with CA:FALSE must not be a CA");
        let extensions = cert.extensions().unwrap();
        assert!(!extensions.is_ca);
    }

    #[test]
    fn test_est_ca_self_signed_no_bc() {
        // This cert is self-signed (subject == issuer) with NO basicConstraints extension.
        // The old implementation would incorrectly return true.
        // New implementation defaults to false when extension is missing.
        let cert = EnveloppeCertificat::try_from(CERT_SELF_SIGNED_NO_BC).unwrap();
        let subject = cert.subject().unwrap();
        let issuer = cert.issuer().unwrap();
        assert_eq!(subject, issuer, "cert is self-signed");
        assert!(!cert.est_ca().unwrap(), "cert without basicConstraints must not be treated as a CA");
        let extensions = cert.extensions().unwrap();
        assert!(!extensions.is_ca);
    }

    // ── Correspondance X-Key / X-PQC-Key ↔ cles runtime (fail-closed, G1) ──

    fn cle_runtime_x(algo: AlgoCleX) -> PrivateKeyEncryptionKey {
        let pair = crate::cle_x::generer_pair_ephemere(algo).expect("generer_pair_ephemere");
        let pem = pair.private_key_to_pem_pkcs8().expect("pem pkcs8");
        PrivateKeyEncryptionKey::depuis_pem(&String::from_utf8_lossy(&pem)).expect("depuis_pem")
    }

    /// Cle publique brute de la cle runtime (adaptee a l'algorithme — les cles
    /// EC n'ont pas d'encodage raw OpenSSL).
    fn pub_raw_runtime(runtime: &PrivateKeyEncryptionKey) -> Vec<u8> {
        crate::cle_x::cle_publique_brute(runtime.key.as_ref(), runtime.algo).expect("cle_publique_brute")
    }

    #[test]
    fn correspondance_x_key_ok() {
        let runtime = cle_runtime_x(AlgoCleX::X25519);
        let cert_x = ClePubliqueX::new(AlgoCleX::X25519, pub_raw_runtime(&runtime)).unwrap();
        verifier_correspondance_cles_chiffrement(Some(&cert_x), None, Some(&runtime), None).expect("correspondance OK");
    }

    #[test]
    fn correspondance_x_key_ok_x448() {
        let runtime = cle_runtime_x(AlgoCleX::X448);
        let cert_x = ClePubliqueX::new(AlgoCleX::X448, pub_raw_runtime(&runtime)).unwrap();
        verifier_correspondance_cles_chiffrement(Some(&cert_x), None, Some(&runtime), None).expect("correspondance OK");
    }

    #[test]
    fn correspondance_x_key_ok_p384() {
        let runtime = cle_runtime_x(AlgoCleX::P384);
        assert_eq!(AlgoCleX::P384, runtime.algo);
        let cert_x = ClePubliqueX::new(AlgoCleX::P384, pub_raw_runtime(&runtime)).unwrap();
        verifier_correspondance_cles_chiffrement(Some(&cert_x), None, Some(&runtime), None).expect("correspondance OK");
    }

    #[test]
    fn correspondance_x_key_ok_p521() {
        let runtime = cle_runtime_x(AlgoCleX::P521);
        assert_eq!(AlgoCleX::P521, runtime.algo);
        let cert_x = ClePubliqueX::new(AlgoCleX::P521, pub_raw_runtime(&runtime)).unwrap();
        verifier_correspondance_cles_chiffrement(Some(&cert_x), None, Some(&runtime), None).expect("correspondance OK");
    }

    #[test]
    fn correspondance_x_key_mismatch_octets_echoue() {
        let runtime = cle_runtime_x(AlgoCleX::X25519);
        let autre = cle_runtime_x(AlgoCleX::X25519);
        let cert_x = ClePubliqueX::new(AlgoCleX::X25519, autre.key.raw_public_key().unwrap()).unwrap();
        assert!(verifier_correspondance_cles_chiffrement(Some(&cert_x), None, Some(&runtime), None).is_err());
    }

    #[test]
    fn correspondance_x_key_mismatch_algo_echoue() {
        let runtime = cle_runtime_x(AlgoCleX::X448);
        let cert_x = ClePubliqueX::new(AlgoCleX::X25519, vec![0u8; 32]).unwrap();
        assert!(verifier_correspondance_cles_chiffrement(Some(&cert_x), None, Some(&runtime), None).is_err());
    }

    #[test]
    fn correspondance_x_key_cert_sans_extension_tolere() {
        // Certificat pre-V2 sans extension X-Key: aucune verification, OK.
        let runtime = cle_runtime_x(AlgoCleX::X25519);
        verifier_correspondance_cles_chiffrement(None, None, Some(&runtime), None).expect("pas d'extension X-Key = pas de verification");
    }

    #[cfg(all(feature = "openssl", feature = "kem"))]
    fn cle_runtime_pq(param: crate::kem::MlkemParam) -> PrivateKeyPostQuantumEncryptionKey {
        let (priv_key, _pub_der, _pub_raw) = crate::kem::generer_mlkem(param).expect("generer mlkem");
        let pem = priv_key.private_key_to_pem_pkcs8().expect("pem pkcs8 mlkem");
        PrivateKeyPostQuantumEncryptionKey::depuis_pem(&String::from_utf8_lossy(&pem)).expect("depuis_pem mlkem")
    }

    #[cfg(all(feature = "openssl", feature = "kem"))]
    #[test]
    fn correspondance_x_pqc_ok() {
        use crate::kem::generer_mlkem;
        let (priv_key, _pub_der, pub_raw) = generer_mlkem(crate::kem::MlkemParam::Mlkem1024).expect("generer mlkem");
        let runtime_pq = PrivateKeyPostQuantumEncryptionKey { algo: AlgoClePQ::Mlkem1024, key: priv_key };
        let cert_pq = ClePubliquePQ::new(AlgoClePQ::Mlkem1024, pub_raw).unwrap();
        verifier_correspondance_cles_chiffrement(None, Some(&cert_pq), None, Some(&runtime_pq)).expect("correspondance OK");
    }

    #[cfg(all(feature = "openssl", feature = "kem"))]
    #[test]
    fn correspondance_x_pqc_cle_runtime_absente_echoue() {
        // Le certificat declare X-PQC-Key mais MLKEMKEYFILE n'est pas deploie:
        // fatal — la capacite annoncee serait inutilisable.
        let cert_pq = ClePubliquePQ::new(AlgoClePQ::Mlkem1024, vec![0u8; 1568]).unwrap();
        assert!(verifier_correspondance_cles_chiffrement(None, Some(&cert_pq), None, None).is_err());
    }

    #[cfg(all(feature = "openssl", feature = "kem"))]
    #[test]
    fn correspondance_x_pqc_mismatch_echoue() {
        use crate::kem::generer_mlkem;
        let (priv_key, _der, _pub_raw) = generer_mlkem(crate::kem::MlkemParam::Mlkem1024).expect("generer mlkem");
        let (_autre, _der2, pub_raw_autre) = generer_mlkem(crate::kem::MlkemParam::Mlkem1024).expect("generer mlkem 2");
        let runtime_pq = PrivateKeyPostQuantumEncryptionKey { algo: AlgoClePQ::Mlkem1024, key: priv_key };
        let cert_pq = ClePubliquePQ::new(AlgoClePQ::Mlkem1024, pub_raw_autre).unwrap();
        assert!(verifier_correspondance_cles_chiffrement(None, Some(&cert_pq), None, Some(&runtime_pq)).is_err());
    }

    #[cfg(all(feature = "openssl", feature = "kem"))]
    #[test]
    fn correspondance_x_pqc_mismatch_algo_echoue() {
        let runtime_pq = cle_runtime_pq(crate::kem::MlkemParam::Mlkem512);
        let cert_pq = ClePubliquePQ::new(AlgoClePQ::Mlkem1024, vec![0u8; 1568]).unwrap();
        assert!(verifier_correspondance_cles_chiffrement(None, Some(&cert_pq), None, Some(&runtime_pq)).is_err());
    }

    #[cfg(all(feature = "openssl", feature = "kem"))]
    #[test]
    fn correspondance_x_pqc_cert_sans_extension_tolere() {
        // Cle ML-KEM runtime sans extension X-PQC au certificat: capacite
        // non utilisee — pas de verification (le certificat fait foi).
        let runtime_pq = cle_runtime_pq(crate::kem::MlkemParam::Mlkem1024);
        verifier_correspondance_cles_chiffrement(None, None, None, Some(&runtime_pq)).expect("pas d'extension X-PQC = pas de verification");
    }
}
