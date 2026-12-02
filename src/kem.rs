//! ML-KEM (FIPS 203) encapsulate/decapsulate via OpenSSL 3.5+ FFI.
//!
//! The safe `openssl` crate (0.10.x) has KeyType constants for ML-KEM but does
//! not yet expose a KEM API. The vendored OpenSSL does support it through
//! `EVP_PKEY_encapsulate` / `EVP_PKEY_decapsulate`, which we call here.
//!
//! Public keys on the wire are either raw ML-KEM key bytes (cert extension
//! 1.2.3.4.7, see docs/pqc_design.md §7.2) or SubjectPublicKeyInfo (SPKI) DER
//! (what OpenSSL's PEM/DER encoding produces). `openssl` can only rebuild a
//! `PKey` from DER, so the raw<->SPKI helpers here bridge the two. See
//! docs/decisions.md D-007.
//!
//! Requires the `kem` feature (implies `openssl`, `openssl-sys`,
//! `foreign-types`) and OpenSSL 3.5+ at runtime.

use foreign_types::ForeignTypeRef;
use openssl::error::ErrorStack;
use openssl::pkey::{KeyType, PKey, PKeyRef, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rand::rand_bytes;
use std::os::raw::c_int;
use std::ptr;

use crate::error::Error;

/// ML-KEM parameter set (FIPS 203).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlkemParam {
    Mlkem512,
    Mlkem768,
    Mlkem1024,
}

impl MlkemParam {
    /// Parse from the design-doc algorithm name (`"mlkem-512"`, ...).
    pub fn from_algo(s: &str) -> Result<Self, Error> {
        match s {
            "mlkem-512" => Ok(Self::Mlkem512),
            "mlkem-768" => Ok(Self::Mlkem768),
            "mlkem-1024" => Ok(Self::Mlkem1024),
            _ => Err(Error::Str("kem: algorithme PQC inconnu")),
        }
    }

    pub fn algo(&self) -> &'static str {
        match self {
            Self::Mlkem512 => "mlkem-512",
            Self::Mlkem768 => "mlkem-768",
            Self::Mlkem1024 => "mlkem-1024",
        }
    }

    fn key_type(&self) -> KeyType {
        match self {
            Self::Mlkem512 => KeyType::ML_KEM_512,
            Self::Mlkem768 => KeyType::ML_KEM_768,
            Self::Mlkem1024 => KeyType::ML_KEM_1024,
        }
    }

    /// Raw public key length in bytes.
    pub fn raw_pub_len(&self) -> usize {
        match self {
            Self::Mlkem512 => 800,
            Self::Mlkem768 => 1184,
            Self::Mlkem1024 => 1568,
        }
    }

    /// Encapsulation ciphertext length in bytes.
    pub fn ct_len(&self) -> usize {
        match self {
            Self::Mlkem512 => 768,
            Self::Mlkem768 => 1088,
            Self::Mlkem1024 => 1568,
        }
    }

    /// Shared secret length in bytes (always 32 for ML-KEM).
    pub fn ss_len(&self) -> usize {
        32
    }

    /// Fixed SPKI DER prefix (22 bytes) for this parameter set:
    /// `SEQUENCE { SEQUENCE { OID ML-KEM-X }, BIT STRING len }`.
    /// The remainder of the SPKI is the raw public key. Verified against
    /// OpenSSL 3.5.5 keygen output.
    fn spki_prefix(&self) -> &'static [u8] {
        match self {
            Self::Mlkem512 => &[
                0x30, 0x82, 0x03, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                0x65, 0x03, 0x04, 0x04, 0x01, 0x03, 0x82, 0x03, 0x21, 0x00,
            ],
            Self::Mlkem768 => &[
                0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                0x65, 0x03, 0x04, 0x04, 0x02, 0x03, 0x82, 0x04, 0xa1, 0x00,
            ],
            Self::Mlkem1024 => &[
                0x30, 0x82, 0x06, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                0x65, 0x03, 0x04, 0x04, 0x03, 0x03, 0x82, 0x06, 0x21, 0x00,
            ],
        }
    }

    /// Identify the parameter set from an SPKI DER blob. The ML-KEM OID is
    /// `2.16.840.1.101.3.4.4.{1,2,3}`; the trailing parameter byte sits at
    /// index 16 of the SPKI prefix (verified against OpenSSL keygen DER).
    pub fn depuis_spki_der(der: &[u8]) -> Result<Self, Error> {
        if der.len() < 22 {
            return Err(Error::Str("kem: SPKI ML-KEM trop court"));
        }
        match der[16] {
            0x01 => Ok(Self::Mlkem512),
            0x02 => Ok(Self::Mlkem768),
            0x03 => Ok(Self::Mlkem1024),
            _ => Err(Error::Str("kem: OID ML-KEM inconnu dans SPKI")),
        }
    }

    /// Wrap raw ML-KEM public key bytes into SPKI DER.
    pub fn spki_depuis_raw(&self, raw: &[u8]) -> Result<Vec<u8>, Error> {
        if raw.len() != self.raw_pub_len() {
            return Err(Error::Str("kem: taille cle publique ML-KEM incorrecte"));
        }
        let mut out = Vec::with_capacity(self.spki_prefix().len() + raw.len());
        out.extend_from_slice(self.spki_prefix());
        out.extend_from_slice(raw);
        Ok(out)
    }

    /// Strip the SPKI DER wrapper, returning raw ML-KEM public key bytes.
    pub fn raw_depuis_spki_der(&self, der: &[u8]) -> Result<Vec<u8>, Error> {
        let prefix = self.spki_prefix();
        if der.len() != prefix.len() + self.raw_pub_len() {
            return Err(Error::Str("kem: taille SPKI ML-KEM incorrecte"));
        }
        if der[..prefix.len()] != *prefix {
            return Err(Error::Str("kem: SPKI ML-KEM ne correspond pas au parametre"));
        }
        Ok(der[prefix.len()..].to_vec())
    }
}

fn cvt(ret: c_int) -> Result<(), ErrorStack> {
    if ret == 1 {
        Ok(())
    } else {
        Err(ErrorStack::get())
    }
}

/// Generate a fresh ML-KEM keypair from a random 64-byte seed.
/// Returns (private key, SPKI DER public key, raw public key bytes).
///
/// The seed path (`EVP_PKEY_fromdata` with a `seed` param) requires OpenSSL
/// 3.5+; with the vendored build used by this crate that is guaranteed.
pub fn generer_mlkem(c_param: MlkemParam) -> Result<(PKey<Private>, Vec<u8>, Vec<u8>), Error> {
    let mut seed = [0u8; 64];
    rand_bytes(&mut seed)?;
    let cle_privee = PKey::private_key_from_seed(None, c_param.key_type(), None, &seed)
        .map_err(Error::Openssl)?;
    let pub_der = cle_privee.public_key_to_der()?;
    let raw = c_param.raw_depuis_spki_der(&pub_der)?;
    Ok((cle_privee, pub_der, raw))
}

/// ML-KEM encapsulation against a recipient public key given as SPKI DER.
/// Returns (ciphertext, 32-byte shared secret).
pub fn encapsuler_spki(pub_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let param = MlkemParam::depuis_spki_der(pub_der)?;
    let cle_publique = PKey::public_key_from_der(pub_der)?;
    encapsuler_pkey(param, &cle_publique)
}

/// ML-KEM encapsulation against a recipient public key given as raw key bytes.
/// Returns (ciphertext, 32-byte shared secret).
pub fn encapsuler_raw(param: MlkemParam, raw_pub: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let pub_der = param.spki_depuis_raw(raw_pub)?;
    let cle_publique = PKey::public_key_from_der(&pub_der)?;
    encapsuler_pkey(param, &cle_publique)
}

fn encapsuler_pkey(param: MlkemParam, cle_publique: &PKey<Public>) -> Result<(Vec<u8>, Vec<u8>), Error> {
    if !cle_publique.is_a(param.key_type()) {
        return Err(Error::Str("kem: cle publique ne correspond pas au parametre ML-KEM"));
    }
    let ctx = PkeyCtx::new(cle_publique)?;
    cvt(unsafe { openssl_sys::EVP_PKEY_encapsulate_init(ctx.as_ptr(), ptr::null()) })?;

    // Phase 1: query sizes.
    let mut ct_len = 0usize;
    let mut ss_len = 0usize;
    cvt(unsafe {
        openssl_sys::EVP_PKEY_encapsulate(
            ctx.as_ptr(),
            ptr::null_mut(),
            &mut ct_len,
            ptr::null_mut(),
            &mut ss_len,
        )
    })?;
    if ct_len != param.ct_len() || ss_len != param.ss_len() {
        return Err(Error::Str("kem: tailles encapsulate inattendues"));
    }

    // Phase 2: encapsulate.
    let mut ct = vec![0u8; ct_len];
    let mut ss = vec![0u8; ss_len];
    cvt(unsafe {
        openssl_sys::EVP_PKEY_encapsulate(
            ctx.as_ptr(),
            ct.as_mut_ptr(),
            &mut ct_len,
            ss.as_mut_ptr(),
            &mut ss_len,
        )
    })?;
    ct.truncate(ct_len);
    ss.truncate(ss_len);
    Ok((ct, ss))
}

/// ML-KEM decapsulation with a private key given as PKCS#8 DER.
/// Returns the 32-byte shared secret.
pub fn decapsuler_der(cle_privee_der: &[u8], ct: &[u8]) -> Result<Vec<u8>, Error> {
    let cle_privee = PKey::private_key_from_der(cle_privee_der)?;
    decapsuler_pkey(&cle_privee, ct)
}

/// ML-KEM decapsulation with an already-loaded private key.
pub fn decapsuler_pkey(cle_privee: &PKeyRef<Private>, ct: &[u8]) -> Result<Vec<u8>, Error> {
    let param = if cle_privee.is_a(KeyType::ML_KEM_512) {
        MlkemParam::Mlkem512
    } else if cle_privee.is_a(KeyType::ML_KEM_768) {
        MlkemParam::Mlkem768
    } else if cle_privee.is_a(KeyType::ML_KEM_1024) {
        MlkemParam::Mlkem1024
    } else {
        return Err(Error::Str("kem: cle privee non ML-KEM"));
    };
    if ct.len() != param.ct_len() {
        return Err(Error::Str("kem: taille ciphertext ML-KEM incorrecte"));
    }

    let ctx = PkeyCtx::new(cle_privee)?;
    cvt(unsafe { openssl_sys::EVP_PKEY_decapsulate_init(ctx.as_ptr(), ptr::null()) })?;

    // Phase 1: query size.
    let mut ss_len = 0usize;
    cvt(unsafe {
        openssl_sys::EVP_PKEY_decapsulate(
            ctx.as_ptr(),
            ptr::null_mut(),
            &mut ss_len,
            ct.as_ptr(),
            ct.len(),
        )
    })?;
    if ss_len != param.ss_len() {
        return Err(Error::Str("kem: taille secret decapsule inattendue"));
    }

    // Phase 2: decapsulate.
    let mut ss = vec![0u8; ss_len];
    cvt(unsafe {
        openssl_sys::EVP_PKEY_decapsulate(
            ctx.as_ptr(),
            ss.as_mut_ptr(),
            &mut ss_len,
            ct.as_ptr(),
            ct.len(),
        )
    })?;
    ss.truncate(ss_len);
    Ok(ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_generer_encapsuler_decapsuler() {
        for param in [MlkemParam::Mlkem512, MlkemParam::Mlkem768, MlkemParam::Mlkem1024] {
            let (privkey, pub_der, raw_pub) = generer_mlkem(param).expect("keygen");

            // Raw <-> SPKI roundtrip matches OpenSSL's own DER.
            let rebuilt = param.spki_depuis_raw(&raw_pub).expect("wrap");
            assert_eq!(rebuilt, pub_der, "{param:?} spki prefix mismatch");

            // Encapsulate against raw key, decapsulate with private key.
            let (ct, ss) = encapsuler_raw(param, &raw_pub).expect("encapsulate");
            assert_eq!(ct.len(), param.ct_len());
            let ss2 = decapsuler_pkey(privkey.as_ref(), &ct).expect("decapsulate");
            assert_eq!(ss, ss2, "{param:?} shared secret mismatch");
        }
    }

    #[test]
    fn encapsuler_spki_et_decapsuler_der_roundtrip() {
        let (privkey, pub_der, _raw) = generer_mlkem(MlkemParam::Mlkem768).expect("keygen");
        let (ct, ss) = encapsuler_spki(&pub_der).expect("encapsulate spki");
        let priv_der = privkey.private_key_to_der().expect("priv der");
        let ss2 = decapsuler_der(&priv_der, &ct).expect("decapsulate der");
        assert_eq!(ss, ss2);
    }

    #[test]
    fn deux_encapsulations_donnent_secrets_distincts() {
        let (_, pub_der, _) = generer_mlkem(MlkemParam::Mlkem768).expect("keygen");
        let (_, ss1) = encapsuler_spki(&pub_der).expect("encap 1");
        let (_, ss2) = encapsuler_spki(&pub_der).expect("encap 2");
        assert_ne!(ss1, ss2);
    }
}
