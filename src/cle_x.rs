//! Algorithmes KEM classiques (X-Key, extension OID 1.2.3.4.7) — vocabulaire
//! d'algorithmes partage et codecs OpenSSL.
//!
//! [`AlgoCleX`] est le vocabulaire commun entre :
//! - le 1er octet de l'extension X-Key du certificat (docs/pqc_design.md §7.2),
//! - le champ `encAlgo` des entrees de cle V2 ([`crate::cle_entree`]),
//! - les cles privees runtime de [`crate::x509::EnveloppePrivee`].
//!
//! Les noms sur le fil (`nom()`) suivent les convenances OpenSSL/NID —
//! `"x25519"`, `"x448"`, `"secp384r1"`, `"secp521r1"` — qui correspondent
//! aussi aux noms utilises par la bibliotheque Python `cryptography`, ce qui
//! garde les vecteurs d'interop Rust/Python alignes.
//!
//! Encodage des cles publiques brutes sur le fil (octets `bytes` de l'extension
//! X-Key / champ `encPub` des entrees V2) :
//! - X25519 : 32 octets bruts ; X448 : 56 octets bruts (encodage raw OpenSSL).
//! - P-384/P-521 : point SEC1 non compresse **sans** l'octet de format —
//!   coordonnees affines `X||Y` (96 / 132 octets). L'API raw public key
//!   d'OpenSSL ne couvre pas les cles EC ; ces courbes passent par les codecs
//!   de point ci-dessous.

use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private, Public};

use crate::error::Error;

/// Algorithme KEM classique, code au 1er octet de l'extension X-Key (§7.2).
/// Les codes `0x03+` sont reserves aux algorithmes classiques futurs (§7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgoCleX {
    X25519,
    /// A l'origine reserve aux cles de secours (backup, D-012) ; l'encapsulation
    /// V2 le supporte desormais aussi pour les cles d'entite (rotation de
    /// certificat).
    X448,
    /// NIST P-384 (secp384r1) — cle publique brute : 96 octets (X||Y).
    P384,
    /// NIST P-521 (secp521r1) — cle publique brute : 132 octets (X||Y).
    P521,
}

impl AlgoCleX {
    pub fn code(&self) -> u8 {
        match self {
            AlgoCleX::X25519 => 0x01,
            AlgoCleX::X448 => 0x02,
            AlgoCleX::P384 => 0x03,
            AlgoCleX::P521 => 0x04,
        }
    }

    pub fn depuis_code(code: u8) -> Option<Self> {
        match code {
            0x01 => Some(AlgoCleX::X25519),
            0x02 => Some(AlgoCleX::X448),
            0x03 => Some(AlgoCleX::P384),
            0x04 => Some(AlgoCleX::P521),
            _ => None,
        }
    }

    /// Nom sur le fil — egalement la valeur `encAlgo` des entrees de cle V2.
    pub fn nom(&self) -> &'static str {
        match self {
            AlgoCleX::X25519 => "x25519",
            AlgoCleX::X448 => "x448",
            AlgoCleX::P384 => "secp384r1",
            AlgoCleX::P521 => "secp521r1",
        }
    }

    pub fn depuis_nom(nom: &str) -> Option<Self> {
        match nom {
            "x25519" => Some(AlgoCleX::X25519),
            "x448" => Some(AlgoCleX::X448),
            "secp384r1" => Some(AlgoCleX::P384),
            "secp521r1" => Some(AlgoCleX::P521),
            _ => None,
        }
    }

    /// Taille de la cle publique brute portee par l'extension X-Key (octets).
    pub fn pub_len(&self) -> usize {
        match self {
            AlgoCleX::X25519 => 32,
            AlgoCleX::X448 => 56,
            AlgoCleX::P384 => 96,
            AlgoCleX::P521 => 132,
        }
    }

    /// Vrai pour les courbes NIST (P-384/P-521).
    pub fn est_ec(&self) -> bool {
        matches!(self, AlgoCleX::P384 | AlgoCleX::P521)
    }

    /// NID de la courbe EC ; None pour X25519/X448.
    pub fn curve_nid(&self) -> Option<Nid> {
        match self {
            AlgoCleX::P384 => Some(Nid::SECP384R1),
            AlgoCleX::P521 => Some(Nid::SECP521R1),
            _ => None,
        }
    }

    /// Longueur du secret ECDH brut (octets) — taille de l'element du corps,
    /// **pas** `EVP_PKEY_size` (qui n'est pas la longueur de sortie ECDH pour
    /// les cles EC).
    pub fn ecdh_secret_len(&self) -> usize {
        match self {
            AlgoCleX::X25519 => 32,
            AlgoCleX::X448 => 56,
            AlgoCleX::P384 => 48,
            AlgoCleX::P521 => 66,
        }
    }

    /// Identifiant de cle OpenSSL (X25519/X448 uniquement — les courbes EC
    /// partagent `Id::EC`, la courbe est dans le groupe).
    fn id_openssl(&self) -> Option<Id> {
        match self {
            AlgoCleX::X25519 => Some(Id::X25519),
            AlgoCleX::X448 => Some(Id::X448),
            _ => None,
        }
    }
}

/// Detecte l'algorithme KEM classique d'une cle (publique ou privee —
/// `Private: HasPublic`, la meme fonction couvre les deux).
/// Les cles EC sont discrminees par nom de courbe — seules P-384/P-521 sont
/// supportees.
pub fn algo_depuis_cle<T: HasPublic>(cle: &PKeyRef<T>) -> Result<AlgoCleX, Error> {
    match cle.id() {
        Id::X25519 => Ok(AlgoCleX::X25519),
        Id::X448 => Ok(AlgoCleX::X448),
        Id::EC => algo_depuis_cle_ec(cle),
        autre => Err(Error::String(format!(
            "cle_x: type de cle inattendu ({:?})", autre))),
    }
}

fn algo_depuis_cle_ec<T: HasPublic>(cle: &PKeyRef<T>) -> Result<AlgoCleX, Error> {
    let ec = cle.ec_key().map_err(Error::Openssl)?;
    let nid = ec
        .group()
        .curve_name()
        .ok_or(Error::Str("cle_x: courbe EC sans nom"))?;
    match nid {
        Nid::SECP384R1 => Ok(AlgoCleX::P384),
        Nid::SECP521R1 => Ok(AlgoCleX::P521),
        autre => Err(Error::String(format!(
            "cle_x: courbe EC non supportee ({:?})", autre))),
    }
}

/// Genere une pair ephemere sur la courbe de l'algorithme (X25519, X448,
/// P-384 ou P-521).
pub fn generer_pair_ephemere(algo: AlgoCleX) -> Result<PKey<Private>, Error> {
    match algo {
        AlgoCleX::X25519 => PKey::generate_x25519().map_err(Error::Openssl),
        AlgoCleX::X448 => PKey::generate_x448().map_err(Error::Openssl),
        AlgoCleX::P384 | AlgoCleX::P521 => {
            let nid = algo.curve_nid().expect("algo EC a une courbe");
            let groupe = EcGroup::from_curve_name(nid).map_err(Error::Openssl)?;
            let ec = EcKey::generate(&groupe).map_err(Error::Openssl)?;
            ec.try_into().map_err(Error::Openssl)
        }
    }
}

/// Cle publique brute d'une cle classique :
/// - X25519/X448 : encodage raw OpenSSL (32/56 octets).
/// - P-384/P-521 : point SEC1 non compresse sans l'octet `0x04` de format —
///   coordonnees affines `X||Y` (96/132 octets).
///
/// `algo` doit correspondre au type reel de la cle (verifie pour les courbes
/// EC) — fail-closed en cas de desaccord.
pub fn cle_publique_brute<T: HasPublic>(cle: &PKeyRef<T>, algo: AlgoCleX) -> Result<Vec<u8>, Error> {
    match algo {
        AlgoCleX::X25519 | AlgoCleX::X448 => cle.raw_public_key().map_err(Error::Openssl),
        AlgoCleX::P384 | AlgoCleX::P521 => {
            let ec = cle.ec_key().map_err(Error::Openssl)?;
            let groupe = ec.group();
            let nid_attendu = algo.curve_nid().expect("algo EC a une courbe");
            if groupe.curve_name() != Some(nid_attendu) {
                return Err(Error::String(format!(
                    "cle_x: cle EC sur courbe inattendue pour {}",
                    algo.nom()
                )));
            }
            let mut ctx = BigNumContext::new().map_err(Error::Openssl)?;
            let point = ec
                .public_key()
                .to_bytes(groupe, PointConversionForm::UNCOMPRESSED, &mut ctx)
                .map_err(Error::Openssl)?;
            if point.is_empty() || point[0] != 0x04 {
                return Err(Error::Str(
                    "cle_x: point EC inattendu (format non uncompressed)",
                ));
            }
            Ok(point[1..].to_vec())
        }
    }
}

/// Reconstruit une cle classique **publique** a partir de son encodage brut
/// (voir [`cle_publique_brute`]). `PKey::public_key_from_raw_bytes` ne
/// supporte pas EC — les courbes P-384/P-521 passent par le codec de point
/// SEC1.
pub fn pkey_publique_depuis_brut(algo: AlgoCleX, brut: &[u8]) -> Result<PKey<Public>, Error> {
    if brut.len() != algo.pub_len() {
        return Err(Error::String(format!(
            "cle_x: cle {} de {} octets au lieu de {}",
            algo.nom(),
            brut.len(),
            algo.pub_len()
        )));
    }
    match algo {
        AlgoCleX::X25519 | AlgoCleX::X448 => {
            let id = algo.id_openssl().expect("X25519/X448 ont un id OpenSSL");
            PKey::public_key_from_raw_bytes(brut, id).map_err(Error::Openssl)
        }
        AlgoCleX::P384 | AlgoCleX::P521 => {
            let nid = algo.curve_nid().expect("algo EC a une courbe");
            let groupe = EcGroup::from_curve_name(nid).map_err(Error::Openssl)?;
            // Point SEC1 non compresse : 0x04 || X || Y.
            let mut point_octets = Vec::with_capacity(1 + brut.len());
            point_octets.push(0x04);
            point_octets.extend_from_slice(brut);
            let mut ctx = BigNumContext::new().map_err(Error::Openssl)?;
            let point =
                EcPoint::from_bytes(&groupe, &point_octets, &mut ctx).map_err(Error::Openssl)?;
            let ec = EcKey::from_public_key(&groupe, &point).map_err(Error::Openssl)?;
            ec.try_into().map_err(Error::Openssl)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_et_noms_roundtrip() {
        for algo in [AlgoCleX::X25519, AlgoCleX::X448, AlgoCleX::P384, AlgoCleX::P521] {
            assert_eq!(Some(algo), AlgoCleX::depuis_code(algo.code()));
            assert_eq!(Some(algo), AlgoCleX::depuis_nom(algo.nom()));
        }
        assert_eq!(None, AlgoCleX::depuis_code(0x00));
        assert_eq!(None, AlgoCleX::depuis_code(0x05));
        assert_eq!(None, AlgoCleX::depuis_nom("p256"));
    }

    #[test]
    fn detection_algo_cles() {
        let x25519 = PKey::generate_x25519().unwrap();
        assert_eq!(AlgoCleX::X25519, algo_depuis_cle(x25519.as_ref()).unwrap());

        let x448 = PKey::generate_x448().unwrap();
        assert_eq!(AlgoCleX::X448, algo_depuis_cle(x448.as_ref()).unwrap());

        for (algo, nid) in [
            (AlgoCleX::P384, Nid::SECP384R1),
            (AlgoCleX::P521, Nid::SECP521R1),
        ] {
            let groupe = EcGroup::from_curve_name(nid).unwrap();
            let ec_priv = EcKey::generate(&groupe).unwrap();

            // La cle publique correspondante se detecte egalement.
            let ec_pub = EcKey::from_public_key(&groupe, ec_priv.public_key()).unwrap();
            let pkey_pub: PKey<Public> = ec_pub.try_into().unwrap();
            assert_eq!(algo, algo_depuis_cle(pkey_pub.as_ref()).unwrap());

            let pkey_priv: PKey<Private> = ec_priv.try_into().unwrap();
            assert_eq!(algo, algo_depuis_cle(pkey_priv.as_ref()).unwrap());
        }

        // Courbe non supportee (P-256) — refusee.
        let groupe = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&groupe).unwrap();
        let pkey: PKey<Private> = ec.try_into().unwrap();
        assert!(algo_depuis_cle(pkey.as_ref()).is_err());
    }

    #[test]
    fn cle_publique_brute_roundtrip_ec() {
        for algo in [AlgoCleX::P384, AlgoCleX::P521] {
            let eph = generer_pair_ephemere(algo).unwrap();
            let brut = cle_publique_brute(eph.as_ref(), algo).unwrap();
            assert_eq!(algo.pub_len(), brut.len());

            // La cle reconstruite produit le meme point brut.
            let reconstruite = pkey_publique_depuis_brut(algo, &brut).unwrap();
            assert_eq!(algo, algo_depuis_cle(reconstruite.as_ref()).unwrap());
            let brut2 = cle_publique_brute(reconstruite.as_ref(), algo).unwrap();
            assert_eq!(brut, brut2);

            // ECDH symetrique entre la cle ephemere et sa version publique reconstruite.
            let eph2 = generer_pair_ephemere(algo).unwrap();
            let brut_eph2 = cle_publique_brute(eph2.as_ref(), algo).unwrap();
            let pub_eph2 = pkey_publique_depuis_brut(algo, &brut_eph2).unwrap();
            let s1 = ecdh_test(eph.as_ref(), &pub_eph2, algo).unwrap();
            let s2 = ecdh_test(eph2.as_ref(), &reconstruite, algo).unwrap();
            assert_eq!(s1, s2);
        }
    }

    /// ECDH de test via Deriver, avec la longueur de secret explicite de
    /// l'algorithme.
    fn ecdh_test(privee: &PKeyRef<Private>, publique: &PKey<Public>, algo: AlgoCleX) -> Result<Vec<u8>, Error> {
        use openssl::derive::Deriver;
        let mut deriver = Deriver::new(privee).map_err(Error::Openssl)?;
        deriver.set_peer(publique).map_err(Error::Openssl)?;
        let mut secret = vec![0u8; algo.ecdh_secret_len()];
        deriver.derive(&mut secret).map_err(Error::Openssl)?;
        Ok(secret)
    }

    #[test]
    fn pkey_publique_depuis_brut_longueur_invalide() {
        assert!(pkey_publique_depuis_brut(AlgoCleX::P384, &[0u8; 32]).is_err());
        assert!(pkey_publique_depuis_brut(AlgoCleX::X25519, &[0u8; 96]).is_err());
    }

    #[test]
    fn courbe_inattendue_refusee() {
        // Cle P-384 presentee comme P-521 — refusee (fail-closed).
        let pkey = generer_pair_ephemere(AlgoCleX::P384).unwrap();
        assert!(cle_publique_brute(pkey.as_ref(), AlgoCleX::P521).is_err());
    }
}