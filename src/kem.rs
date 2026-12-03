//! ML-KEM (FIPS 203) encapsulate/decapsulate via OpenSSL 3.5+ FFI.
//!
//! The safe `openssl` crate (0.10.x) has KeyType constants for ML-KEM but does
//! not yet expose a KEM API. The vendored OpenSSL does support it through
//! `EVP_PKEY_encapsulate` / `EVP_PKEY_decapsulate`, which we call here.
//!
//! Public keys on the wire are either raw ML-KEM key bytes (cert extension
//! 1.2.3.4.8, see docs/pqc_design.md §7.2) or SubjectPublicKeyInfo (SPKI) DER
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

    /// Parse the ML-KEM OID value byte (the trailing parameter set identifier)
    /// from an SPKI DER blob. The OID is inside the AlgorithmIdentifier SEQUENCE.
    /// We find the OBJECT tag `0x06` and read the last byte of its value.
    fn oid_param_byte(der: &[u8]) -> Result<u8, Error> {
        // Helper: skip a DER tag+length header, return position after header.
        // The length encoding is in data[pos+1], not data[pos].
        fn skip_header(data: &[u8], pos: usize) -> Result<usize, Error> {
            if pos >= data.len() { return Err(Error::Str("kem: SPKI tronqué")); }
            if pos + 1 >= data.len() { return Err(Error::Str("kem: SPKI tronqué")); }
            if data[pos + 1] & 0x80 == 0 {
                // Short form: tag(1) + length(1)
                Ok(pos + 2)
            } else {
                // Long form: tag(1) + length-indicator(1) + length-bytes(N)
                let lb = (data[pos + 1] & 0x7f) as usize;
                if pos + 2 + lb > data.len() { return Err(Error::Str("kem: SPKI tronqué")); }
                Ok(pos + 2 + lb)
            }
        }

        // 1. Skip outer SEQUENCE → points to inner SEQUENCE tag
        let algo_tag_pos = skip_header(der, 0)?;

        // 2. Find first OBJECT tag (0x06) starting from algo_tag_pos
        let mut i = algo_tag_pos;
        while i < der.len() {
            if der[i] == 0x06 { break; }
            i += 1;
        }
        if i >= der.len() {
            return Err(Error::Str("kem: OID ML-KEM introuvable dans SPKI"));
        }

        // 3. Parse OID: tag at i, length at i+1, value starts after length
        let len_pos = i + 1;
        if len_pos >= der.len() {
            return Err(Error::Str("kem: OID ML-KEM tronqué"));
        }

        let (val_start, val_len): (usize, usize) =
            if der[len_pos] & 0x80 == 0 {
                // Short form: length byte = value length
                (len_pos + 1, der[len_pos] as usize)
            } else {
                // Long form: parse length bytes, then read value length
                let lb = (der[len_pos] & 0x7f) as usize;
                let vl_pos = len_pos + 1 + lb;
                if vl_pos + lb > der.len() {
                    return Err(Error::Str("kem: OID ML-KEM tronqué"));
                }
                let mut vl: usize = 0;
                for j in 0..lb {
                    vl = (vl << 8) | der[vl_pos + j] as usize;
                }
                (vl_pos, vl)
            };

        let val_end = val_start + val_len;
        if val_end > der.len() || val_len < 1 {
            return Err(Error::Str("kem: OID ML-KEM tronqué"));
        }
        Ok(der[val_end - 1])
    }

    /// Locate the BIT STRING content within an SPKI DER blob.
    /// Returns a slice pointing to the raw key bytes (skipping the
    /// BIT STRING tag, length, and unused-bits byte).
    fn bit_string_content(der: &[u8]) -> Result<&[u8], Error> {
        // Helper: skip tag+length header, return position of content.
        fn skip_header(data: &[u8], pos: usize) -> Result<usize, Error> {
            if pos >= data.len() { return Err(Error::Str("kem: SPKI tronqué")); }
            if pos + 1 >= data.len() { return Err(Error::Str("kem: SPKI tronqué")); }
            if data[pos + 1] & 0x80 == 0 {
                Ok(pos + 2) // tag(1) + short-length(1)
            } else {
                let lb = (data[pos + 1] & 0x7f) as usize;
                if pos + 2 + lb > data.len() { return Err(Error::Str("kem: SPKI tronqué")); }
                Ok(pos + 2 + lb) // tag(1) + long-indicator(1) + length-bytes(lb)
            }
        }

        // Helper: skip tag+length+value (full TLV), return position after.
        fn skip_tlv(data: &[u8], pos: usize) -> Result<usize, Error> {
            let content_start = skip_header(data, pos)?;
            // Read content length (same as header's length)
            let content_len = if data[pos + 1] & 0x80 == 0 {
                data[pos + 1] as usize
            } else {
                let lb = (data[pos + 1] & 0x7f) as usize;
                let mut val: usize = 0;
                for j in 0..lb {
                    val = (val << 8) | data[pos + 2 + j] as usize;
                }
                val
            };
            Ok(content_start + content_len)
        }

        // 1. Outer SEQUENCE: content starts at position after outer header
        let algo_pos = skip_header(der, 0)?; // position of inner SEQUENCE

        // 2. AlgorithmIdentifier SEQUENCE: skip entire TLV
        let bs_tag_pos = skip_tlv(der, algo_pos)?; // position of BIT STRING tag

        // 4. Parse BIT STRING
        if bs_tag_pos >= der.len() {
            return Err(Error::Str("kem: SPKI tronqué"));
        }
        let bs_len = if der[bs_tag_pos + 1] & 0x80 == 0 {
            der[bs_tag_pos + 1] as usize
        } else {
            let lb = (der[bs_tag_pos + 1] & 0x7f) as usize;
            let mut val: usize = 0;
            for j in 0..lb {
                val = (val << 8) | der[bs_tag_pos + 2 + j] as usize;
            }
            val
        };

        // BIT STRING header: tag(1) + length(1 or more)
        let bs_hdr_len = 1 + if der[bs_tag_pos + 1] & 0x80 == 0 {
            1
        } else {
            let lb = (der[bs_tag_pos + 1] & 0x7f) as usize;
            1 + lb
        };
        let bs_content_start = bs_tag_pos + bs_hdr_len;

        // First byte of BIT STRING content is unused-bits count (should be 0)
        if bs_len < 1 || bs_content_start >= der.len() || der[bs_content_start] != 0 {
            return Err(Error::Str("kem: SPKI ML-KEM BIT STRING invalide"));
        }

        Ok(&der[bs_content_start + 1..bs_content_start + bs_len])
    }

    /// Identify the parameter set from an SPKI DER blob by parsing the ML-KEM OID.
    /// The OID is `2.16.840.1.101.3.4.4.{1,2,3}`; the last OID value byte
    /// determines the parameter set.
    pub fn depuis_spki_der(der: &[u8]) -> Result<Self, Error> {
        match Self::oid_param_byte(der)? {
            0x01 => Ok(Self::Mlkem512),
            0x02 => Ok(Self::Mlkem768),
            0x03 => Ok(Self::Mlkem1024),
            other => Err(Error::String(format!(
                "kem: OID ML-KEM inconnu dans SPKI (0x{:02x})", other
            ))),
        }
    }

    /// Wrap raw ML-KEM public key bytes into SPKI DER by encoding the
    /// AlgorithmIdentifier and BIT STRING dynamically.
    pub fn spki_depuis_raw(&self, raw: &[u8]) -> Result<Vec<u8>, Error> {
        if raw.len() != self.raw_pub_len() {
            return Err(Error::Str("kem: taille cle publique ML-KEM incorrecte"));
        }

        // ── Inner SEQUENCE { OID, NULL } ────────────────────────────────
        // OID: 2.16.840.1.101.3.4.4.{1,2,3} = 9 bytes
        // NULL: 2 bytes (0x05 0x00)
        // Total content: 11 bytes
        let oid_param = match self {
            Self::Mlkem512 => 0x01,
            Self::Mlkem768 => 0x02,
            Self::Mlkem1024 => 0x03,
        };
        let oid_value: [u8; 9] = [
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, oid_param,
        ];

        let mut content = Vec::new();
        // AlgorithmIdentifier for ML-KEM: just the OID, no parameters
        // SEQUENCE { OID } = tag(1) + length(1) + value(9) = 11 bytes
        content.push(0x30); // SEQUENCE
        content.push(0x0b); // length 11
        content.push(0x06); // OBJECT tag
        content.push(0x09); // length 9
        content.extend_from_slice(&oid_value);

        // ── BIT STRING { 0x00 || raw } ─────────────────────────────────
        let bs_content_len = 1 + raw.len(); // unused bits byte + raw key
        content.push(0x03); // BIT STRING tag
        if bs_content_len < 128 {
            content.push(bs_content_len as u8);
        } else {
            // Long form: 2-byte length for values >= 128
            let hi = (bs_content_len >> 8) as u8;
            let lo = bs_content_len as u8;
            content.push(0x82); // 2 length bytes follow
            content.push(hi);
            content.push(lo);
        }
        content.push(0x00); // unused bits count
        content.extend_from_slice(raw);

        // ── Outer SEQUENCE ─────────────────────────────────────────────
        if content.len() < 128 {
            let mut result = vec![0x30, content.len() as u8];
            result.extend_from_slice(&content);
            Ok(result)
        } else {
            let hi = (content.len() >> 8) as u8;
            let lo = content.len() as u8;
            let mut result = vec![0x30, 0x82, hi, lo];
            result.extend_from_slice(&content);
            Ok(result)
        }
    }

    /// Strip the SPKI DER wrapper, returning raw ML-KEM public key bytes
    /// by parsing the BIT STRING content.
    pub fn raw_depuis_spki_der(&self, der: &[u8]) -> Result<Vec<u8>, Error> {
        // Verify the parameter set matches
        if Self::depuis_spki_der(der)? != *self {
            return Err(Error::Str("kem: SPKI ML-KEM ne correspond pas au parametre"));
        }

        // Extract BIT STRING content
        let bs_content = Self::bit_string_content(der)?;
        if bs_content.len() != self.raw_pub_len() {
            return Err(Error::Str(
                "kem: taille SPKI ML-KEM incorrecte",
            ));
        }

        Ok(bs_content.to_vec())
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
