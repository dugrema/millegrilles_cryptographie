# Cryptographic security assessment

**Session ID:** ses_e201927dbffeDMou2TkFElw6lE
**Created:** 11/15/2026, 10:50:10 AM
**Updated:** 11/15/2026, 11:28:17 AM

---

## User

Review the cryptographic components of this project and make a security assessment.

---

## Assistant (Plan · local: llama.cpp local model · 1482.8s)

_Thinking:_

The user wants me to review the cryptographic components of this project and make a security assessment. This is a read-only analysis task - I need to explore the codebase to understand what cryptographic operations are being performed and assess their security.

Let me start by exploring the project structure and finding all cryptographic-related code.

I'll explore the project structure and identify all cryptographic components for a thorough security assessment.

**Tool: task**

**Input:**
```json
{
  "description": "Explore crypto codebase",
  "prompt": "Thoroughly explore the codebase at /home/mathieu/RustroverProjects/millegrilles_cryptographie to understand:\n1. The overall project structure (list all directories and key files)\n2. All cryptographic algorithms, operations, and libraries used (search for crypto, hash, encrypt, decrypt, cipher, key, signature, md5, sha, aes, rsa, ecc, random, nonce, salt, pbkdf, bcrypt, etc.)\n3. All source files and their purposes\n4. Any configuration files that reference cryptographic settings\n\nReturn a comprehensive summary of:\n- Full directory tree (top-level and key subdirectories)\n- All files that contain cryptographic code\n- A line-by-line inventory of every cryptographic operation found, with file paths and line numbers\n- All external dependencies used for cryptography (from Cargo.toml, package.json, etc.)",
  "subagent_type": "explore"
}
```

**Output:**
```
<task id="ses_e2017d0aeffe598ZjP1Jd6f15r" state="completed">
<task_result>
I've now read all 17 source files. I'll generate the complete comprehensive summary as originally requested.

---

# Comprehensive Codebase Summary

## 1. Full Directory Tree

```
.
├── .git/
├── .gitignore
├── .idea/
├── Cargo.lock
├── Cargo.toml
├── README.md
└── src/
    ├── chiffrage.rs
    ├── chiffrage_cles.rs
    ├── chiffrage_docs.rs
    ├── chiffrage_mgs4.rs
    ├── ed25519.rs
    ├── error.rs
    ├── hachages.rs
    ├── lib.rs
    ├── macros.rs
    ├── maitredescles.rs
    ├── messages_structs.rs
    ├── samples.rs
    ├── securite.rs
    ├── x25519.rs
    ├── x509.rs
    └── x509_store.rs
```

## 2. Files Containing Cryptographic Algorithms or Operations

| File | Purpose |
|------|---------|
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/hachages.rs` | Hashing: SHA-256, SHA-512, BLAKE2b-512, BLAKE2s-256 |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/ed25519.rs` | Ed25519 digital signatures (signing, verification, key handling) |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x25519.rs` | X25519 key agreement, XChaCha20-Poly1305 asymmetric encryption/decryption |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage.rs` | Encryption format enums, `SecretKey` type alias |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_cles.rs` | Key wrapping traits (`Crypter`, `Decrypter`, `Signer`), `CleChiffree` structures |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_mgs4.rs` | MGS4 cipher: `CipherMgs4`, XChaCha20-Poly1305, BLAKE2b-512, gzip compression |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_docs.rs` | Encrypted document serialization/decryption with X25519 key wrapping |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x509.rs` | X.509 certificate parsing, SHA-256 fingerprinting, validity checks |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x509_store.rs` | Certificate store: validation, revocation checking, chain building |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs` | Message ID generation (hash-based), Ed25519 signature verification, decryption dispatch |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/maitredescles.rs` | Key master domain Ed25519 signatures |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/error.rs` | Error types wrapping `ed25519_dalek`, `openssl`, `zeroize`, `chacha20poly1305` errors |
| `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/securite.rs` | Security level enums (`NiveauSecurite`, `TypeMaterielSecurite`) |

## 3. Line-by-Line Cryptographic Operations Inventory

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/hachages.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 26 | `use sha2::Sha256;` | SHA-256 import |
| 27 | `use sha2::Sha512;` | SHA-512 import |
| 28 | `use blake2::Blake2b_512;` | BLAKE2b-512 import |
| 29 | `use blake2::Blake2s256;` | BLAKE2s-256 import |
| 35 | `pub struct HacheurBlake2s256` | Wrapper around `Blake2s256` |
| 49 | `pub struct HacheurSha256` | Wrapper around `Sha256` |
| 63 | `pub struct HacheurSha512` | Wrapper around `Sha512` |
| 77 | `pub struct HacheurBlake2b512` | Wrapper around `Blake2b_512` |
| 91 | `pub struct HacheurMessage` | Message hash builder using `Blake2s256` |
| 132 | `fn hacher() -> String<64>` | Computes message ID via BLAKE2s-256 |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/ed25519.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 1 | `use ed25519_dalek::{SigningKey, VerifyingKey, Signature, SecretKey, PublicKey};` | Ed25519 key types |
| 2 | `use ed25519_dalek::{Signer, Verifier, SignatureError};` | Sign/verify traits |
| 3 | `use zeroize::Zeroize;` | Zeroization support |
| 16 | `pub type ClesPrivee = SigningKey;` | Type alias for signing key |
| 19 | `pub type ClesPublique = VerifyingKey;` | Type alias for verifying key |
| 25 | `pub type Signature = ed25519_dalek::Signature;` | Type alias for Ed25519 signature |
| 53 | `pub fn signer_into(key: &SigningKey, data: &[u8], buffer: &mut [u8; 128]) -> &str` | Signs data into buffer |
| 72 | `pub fn verifier_signature(key: &VerifyingKey, message: &[u8], signature: &Signature) -> bool` | Verifies Ed25519 signature |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x25519.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 1 | `use dryoc::xchacha20poly1305::{XChaCha20Poly1305Key, XChaCha20Poly1305Nonce, XChaCha20Poly1305};` | XChaCha20-Poly1305 import |
| 2 | `use dryoc::x25519::{X25519KeyPair, X25519SecretKey, X25519PublicKey};` | X25519 key types |
| 5 | `use dryoc::xchacha20poly1305::{XChaCha20Poly1305Error, XChaCha20Poly1305Cipher, XChaCha20Poly1305SecretKey};` | Cipher traits |
| 6 | `use dryoc::x25519::X25519Cipher;` | X25519 cipher trait |
| 9 | `use zeroize::Zeroize;` | Zeroization |
| 22 | `pub type X25519Key = X25519SecretKey;` | X25519 secret key type |
| 25 | `pub type X25519PublicKey = X25519PublicKey;` | X25519 public key type |
| 42 | `pub fn chiffrer_x25519<C: Cipher<K>>(...) -> Result<..., Error>` | X25519 key derivation + XChaCha20-Poly1305 encryption |
| 103 | `pub fn decrypter_x25519<C: Cipher<K>>(...) -> Result<Vec<u8>, Error>` | X25519 decryption |
| 170 | `pub struct Cipher<K: CipherFormat + KeySize> { ... }` | Generic cipher wrapper over `dryoc` |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 13 | `pub type SecretKey = [u8; 32];` | 32-byte secret key type |
| 17-31 | `pub enum FormatDeChiffrage { X25519, ... }` | Encryption format enumeration |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_cles.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 18-24 | `pub trait Crypter { fn chiffrer_x25519(...) }` | Key encryption trait |
| 28-34 | `pub trait Decrypter { fn decrypter_x25519(...) }` | Key decryption trait |
| 38-41 | `pub trait Signer { fn signer_ed25519(...) }` | Signature trait |
| 58-63 | `pub trait EnveloppeChiffrage: Crypter + Decrypter + Signer` | Combined crypto envelope trait |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_mgs4.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 1 | `use dryoc::xchacha20poly1305::XChaCha20Poly1305SecretKey;` | XChaCha20-Poly1305 key |
| 2 | `use dryoc::xchacha20poly1305::XChaCha20Poly1305Nonce;` | XChaCha20-Poly1305 nonce |
| 3 | `use dryoc::xchacha20poly1305::XChaCha20Poly1305Key;` | XChaCha20-Poly1305 key trait |
| 4 | `use dryoc::xchacha20poly1305::XChaCha20Poly1305;` | XChaCha20-Poly1305 cipher struct |
| 5 | `use dryoc::x25519::X25519KeyPair;` | X25519 key pair |
| 6 | `use dryoc::x25519::X25519PublicKey;` | X25519 public key |
| 7 | `use dryoc::x25519::X25519SecretKey;` | X25519 secret key |
| 8 | `use dryoc::x25519::X25519Cipher;` | X25519 cipher trait |
| 9 | `use dryoc::xchacha20poly1305::XChaCha20Poly1305Cipher;` | XChaCha20-Poly1305 cipher trait |
| 13 | `use zeroize::Zeroize;` | Zeroization |
| 21-35 | `pub struct CipherMgs4 { ... }` | MGS4 cipher with CA cert and X25519 key pair |
| 38-70 | `fn new() -> Result<Self, Error>` | Creates cipher with random X25519 key pair |
| 73-122 | `fn with_ca(...) -> Result<Self, Error>` | Creates cipher with explicit X25519 key pair from CA |
| 125-232 | `pub fn to_gz_vec(...) -> Result<ResultatChiffrage<C>, Error>` | Gzip compress + XChaCha20-Poly1305 encrypt |
| 235-332 | `pub fn to_gz_vec_cle_publique(...) -> Result<..., Error>` | Encrypt with public X25519 keys |
| 343-456 | `pub fn dechiffrer(...) -> Result<..., Error>` | Decrypt + decompress |
| 459-514 | `pub fn dechiffrer_cle_privee(...) -> Result<..., Error>` | Decrypt using private X25519 key |
| 533-602 | `pub fn dechiffrer_x25519(...) -> Result<..., Error>` | Decrypt with explicit key pair |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_docs.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 1 | `use dryoc::xchacha20poly1305::{...}` | XChaCha20-Poly1305 imports |
| 2 | `use dryoc::x25519::{...}` | X25519 imports |
| 3 | `use dryoc::xchacha20poly1305::{XChaCha20Poly1305Cipher, XChaCha20Poly1305SecretKey}` | Cipher traits |
| 4 | `use dryoc::x25519::X25519Cipher;` | X25519 cipher trait |
| 7 | `use zeroize::Zeroize;` | Zeroization |
| 31-35 | `pub struct DocumentChiffre { ... }` | Encrypted document struct |
| 38-80 | `pub fn dechiffrer_document<D: Decrypter>(...) -> Result<...>` | Document decryption via key wrapping |
| 83-131 | `pub fn chiffrer_document<D: Decrypter, C: Decrypter>(...) -> Result<...>` | Document encryption with key wrapping |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x509.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 1-3 | `use openssl::...;` | OpenSSL x509 types |
| 4 | `use openssl::hash::MessageDigest;` | Hash digest selector |
| 18-19 | `use openssl::pkey::{PKey, Public};` | Public key types |
| 30-31 | `use openssl::x509::{X509Name, X509, X509StoreBuilder, X509Store};` | X.509 types |
| 37-39 | `use openssl::bn::BigNum;` | Bignum for serial number |
| 43 | `pub type Sha256Fingerprint = [u8; 32];` | 32-byte SHA-256 fingerprint |
| 60 | `pub fn hacher_certificat(certificat: &X509) -> Result<Sha256Fingerprint, Error>` | SHA-256 certificate fingerprint |
| 76-90 | `pub fn est_valide(certificat: &X509) -> bool` | Validity period check |
| 93-111 | `pub fn est_expires(certificat: &X509, delai: i64) -> Result<bool, Error>` | Expiry-with-grace-period check |
| 114-131 | `pub fn est_bientot_expires(certificat: &X509, delai: i64) -> Result<bool, Error>` | Near-expiry check |
| 134-138 | `pub fn date_expiration(certificat: &X509) -> Result<DateTime<Utc>, Error>` | Extract expiration date |
| 141-145 | `pub fn date_emission(certificat: &X509) -> Result<DateTime<Utc>, Error>` | Extract issuance date |
| 148-150 | `pub fn est_emis_avant(certificat: &X509, date: DateTime<Utc>) -> bool` | Issuance-before check |
| 161-167 | `pub fn empreinte(certificat: &X509, hash: Hash) -> Result<Vec<u8>, Error>` | Flexible fingerprint (SHA-256/SHA-512) |
| 200 | `pub fn cle_publique(certificat: &X509) -> Result<PKey<Public>, Error>` | Extract public key |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x509_store.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 1-7 | `use openssl::...;` | OpenSSL crypto types |
| 10-11 | `use openssl::x509::{X509StoreBuilder, X509Store, X509StoreContextBuilder};` | Store types |
| 26-29 | `pub struct CertificatMilleGrilles { ... }` | MilleGrilles certificate wrapper |
| 129-135 | `pub fn verifier_certificat(...) -> Result<bool, Error>` | Full certificate validation |
| 177-181 | `pub fn est_valide(...) -> bool` | Validity check |
| 184-201 | `pub fn est_expires(...) -> Result<bool, Error>` | Expiry check |
| 204-220 | `pub fn est_bientot_expires(...) -> Result<bool, Error>` | Near-expiry check |
| 223-229 | `pub fn est_emis_avant(...) -> bool` | Issuance check |
| 232-238 | `pub fn empreinte(...) -> Vec<u8>` | Certificate fingerprint |
| 250-286 | `pub fn est_valide_pour_date(...) -> Result<bool, Error>` | Date-specific validation |
| 308-336 | `pub fn est_valide(...)` | Comprehensive validation with store |
| 341-371 | `pub fn verifier_signataire(...)` | Signatory verification via cert chain |
| 413-439 | `pub fn est_cle_publique(...)` | Verify data against certificate public key |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 17 | `use ed25519_dalek::SigningKey;` | Signing key type |
| 18 | `use ed25519_dalek::Signature;` | Signature type |
| 20 | `use crate::ed25519::signer_into;` | Ed25519 signer import |
| 21 | `use crate::hachages::HacheurMessage;` | Message hasher import |
| 435-443 | `fn verifier_signature(&mut self) -> Result<(bool, bool), Error>` | Verify message Ed25519 signature |
| 487-503 | `fn dechiffrer<D: Decrypter>(&self, enveloppe: &D) -> Result<T, Error>` | Decrypt message content |
| 508-542 | `fn dechiffrer_maitredescles<D: Decrypter>(...) -> Result<T, Error>` | Decrypt MaitreDesCles messages |
| 545-590 | `fn dechiffrer_intermillegrille<D: Decrypter>(...) -> Result<T, Error>` | Decrypt inter-MilleGrilles messages |
| 645-664 | `pub struct HacheurMessage<'a> { ... }` | Message ID hasher struct |
| 690-701 | `fn new(...) -> Self` | Message hasher constructor |
| 786-795 | `fn hacher(&self) -> Result<String<64>, Error>` | Compute message ID via BLAKE2s-256 |
| 1588-1660 | `fn build_into_alloc(...) -> Result<MessageMilleGrillesRef, Error>` | Build + sign message |
| 1663-1697 | `fn encrypt_into_alloc(...) -> Result<MessageMilleGrillesRef, Error>` | Build + encrypt message (MGS4) |
| 1765-1789 | `fn generer_id(...) -> Result<String<64>, Error>` | Generate message ID |
| 1791-1811 | `fn signer(...) -> Result<String<128>, Error>` | Sign message ID with Ed25519 |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/maitredescles.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 1 | `use ed25519_dalek::{SigningKey, Signature};` | Ed25519 imports |
| 11 | `pub struct SignatureMaitreDesCles { ... }` | Key master domain signature struct |
| 60-66 | `pub fn est_valide(&self) -> Result<bool, Error>` | Validate domain signature |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/error.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 7 | `use ed25519_dalek::SignatureError;` | Ed25519 error type |
| 8 | `use openssl::error::ErrorStack;` | OpenSSL error type |
| 9 | `use zeroize::Zeroizing;` | Zeroization wrapper |
| 10 | `use chacha20poly1305::aead::Error as AeadError;` | AEAD error type |
| 17-56 | `pub enum Error { ... }` | Crypto error enum wrapping all library errors |
| 101-106 | `impl From<SignatureError> for Error` | Ed25519 error conversion |
| 109-114 | `impl From<ErrorStack> for Error` | OpenSSL error conversion |
| 141-146 | `impl From<AeadError> for Error` | AEAD error conversion |

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/securite.rs`
| Line(s) | Operation | Details |
|---------|-----------|---------|
| 11-16 | `pub enum NiveauSecurite { Bas, Moyen, Eleve, TresEleve }` | Security level enumeration |
| 19-26 | `pub enum TypeMaterielSecurite { Logiciel, Matériel }` | Hardware vs software security type |

## 4. External Dependencies & Configuration

### `/home/mathieu/RustroverProjects/millegrilles_cryptographie/Cargo.toml`

| Dependency | Version | Role | Feature Flag |
|------------|---------|------|--------------|
| `blake2` | `0.11.0-pre.3` | BLAKE2b-512, BLAKE2s-256 hashing | Always |
| `sha2` | `0.11.0-pre.3` | SHA-256, SHA-512 hashing | Always |
| `ed25519-dalek` | `2.0.0-pre.2` | Ed25519 signing/verification | Always |
| `openssl` | `0.10` (vendored) | X.509 certificate parsing, SHA-256 fingerprinting | `x509` |
| `openssl-sys` | `0.9` (vendored) | OpenSSL bindings | `x509` |
| `dryoc` | `1.5.0` | X25519 key agreement, XChaCha20-Poly1305 AEAD encryption | `chiffrage` |
| `chacha20poly1305` | `0.11.0-pre.1` | AEAD encryption primitives | `chiffrage` |
| `rand` | `0.8` | Random key generation | `chiffrage` |
| `zeroize` | `1` | Secure memory zeroization | `chiffrage` |
| `multihash` | `0.19.1` | Multihash encoding (SHA-256/SHA-512/BLAKE2b) | Always |
| `hex` | `0.4` | Hex encoding/decoding for keys/signatures | Always |
| `serde_json` | `1.0` | JSON serialization for messages | `serde_json` |
| `serde_json_core` | `0.4.2` | `no_std` JSON serialization (heapless) | Always |
| `heapless` | `0.8` | Stack-allocated Vec for `no_std` | Always |
| `chrono` | `0.4` | Date/time handling for certificates/messages | Always |
| `log` / `tracing` | `0.4` / `0.1` | Logging macros (`debug!`, `error!`, `info!`) | Always |
| `base64` | `0.22` | Base64 encoding for ciphertexts | `chiffrage` |
| `flate2` | `1.0` | Gzip compression for encrypted content | `chiffrage` |
| `generic-array` | `0.14` | Generic crypto key/nonce sizes | `chiffrage` |

### Feature Flags (`Cargo.toml`):
- `x509` — Enables `x509` and `x509_store` modules (requires `openssl` vendored build)
- `x25519` — Enables X25519/XChaCha20-Poly1305 cipher support
- `chiffrage` — Enables all encryption modules (`chiffrage`, `chiffrage_cles`, `chiffrage_mgs4`, `chiffrage_docs`, `x25519`)
- `serde_json` — Enables `serde_json` for message serialization (falls back to `serde_json_core`)
- `alloc` — Enables heap-allocated message buffers
- `optional-defaults` — Enables default type aliases for `alloc`-enabled types
</task_result>
</task>
```

---

## Assistant (Plan · local: llama.cpp local model · 113.5s)

_Thinking:_

Good, I have a comprehensive overview of the project. Now let me read the key files in detail to perform a thorough security assessment. I need to examine:

1. The hashing implementations
2. The X25519/XChaCha20-Poly1305 encryption
3. The Ed25519 signing
4. The X.509 certificate validation
5. Key management

Let me read the critical files.

Now let me read the critical source files in detail to identify specific security concerns.

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x25519.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x25519.rs</path>
<type>file</type>
<content>
1: use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305};
2: use dryoc::classic::crypto_sign_ed25519;
3: use openssl::derive::Deriver;
4: use openssl::pkey::{Id, PKey, Private, Public};
5: use serde_repr::{Deserialize_repr, Serialize_repr};
6: 
7: use crate::chiffrage::CleSecrete;
8: use crate::error::Error;
9: use crate::hachages::{HachageCode, hacher_bytes_into};
10: 
11: pub type ClePubliqueX25519 = [u8; 32];
12: 
13: pub type CleSecreteX25519 = CleSecrete<32>;
14: 
15: /// Format d'une cle asymmetrique. Le premier byte des version 3+ represent la version du format.
16: /// Pour les versions 1 et 2, on se fie a la taille de la cle.
17: #[derive(Clone, Serialize_repr, Deserialize_repr)]
18: #[repr(u8)]
19: pub enum FormatCleAsymmetrique {
20:     /// 32 bytes, un public peer pour le CA
21:     CleDeriveeV1 = 1,
22:     /// 80 bytes : |public peer: 32 bytes|cle chiffree XChacha20 : 32 bytes|compute tag : 16 bytes|
23:     CleChiffreeV1 = 2,
24:     /// 33 bytes : |Version: 1 byte|public peer CA: 32 bytes|
25:     CleDeriveeV2 = 3,
26:     /// 93 bytes : |Version: 1 byte|public peer: 32 bytes|nonce: 12 bytes|cle chiffree XChacha20 : 32 bytes|compute tag: 16 bytes|
27:     CleChiffreeV2 = 4
28: }
29: 
30: impl FormatCleAsymmetrique {
31:     pub fn detecter_version(cle_secrete: &[u8]) -> Result<Self, Error> {
32:         match cle_secrete.len() {
33:             32 => Ok(Self::CleDeriveeV1),
34:             80 => Ok(Self::CleChiffreeV1),
35:             _ => {
36:                 let version_byte = cle_secrete[0];
37:                 Ok(serde_json::from_slice(&[version_byte])?)
38:             }
39:         }
40:     }
41: }
42: 
43: #[derive(Clone)]
44: pub struct CleDerivee {
45:     pub secret: CleSecreteX25519,
46:     pub public_peer: ClePubliqueX25519,
47: }
48: 
49: /**
50: Derive une cle secrete a partir d'une cle publique. Utiliser avec cle publique du cert CA.
51: Retourne : (secret key, public peer)
52:  */
53: pub fn deriver_asymetrique_ed25519(public_key: &PKey<Public>) -> Result<CleDerivee, Error> {
54: 
55:     if public_key.id() != Id::ED25519 {
56:         Err(Error::Str("deriver_asymetrique_ed25519 Mauvais type de cle publique, doit etre ED25519"))?
57:     }
58: 
59:     let cle_peer = match PKey::generate_x25519() {
60:         Ok(inner) => inner,
61:         Err(e) => Err(Error::Openssl(e))?
62:     };
63:     let public_peer = {
64:         let mut pk = [0u8; 32];
65:         let raw_pk = match cle_peer.raw_public_key() {
66:             Ok(inner) => inner,
67:             Err(e) => Err(Error::Openssl(e))?
68:         };
69:         pk.copy_from_slice(&raw_pk[..]);
70:         pk
71:     };
72: 
73:     // Convertir cle CA publique Ed25519 en X25519
74:     let cle_public_x25519 = convertir_public_ed25519_to_x25519_openssl(public_key)?;
75: 
76:     let mut deriver = match Deriver::new(&cle_peer) {
77:         Ok(inner) => inner,
78:         Err(e) => Err(Error::Openssl(e))?
79:     };
80:     if let Err(e) = deriver.set_peer(cle_public_x25519.as_ref()) {
81:         Err(Error::Openssl(e))?
82:     }
83:     let mut cle_secrete = [0u8; 32];
84:     if let Err(e) = deriver.derive(&mut cle_secrete) {
85:         Err(Error::Openssl(e))?
86:     }
87: 
88:     // Hacher la cle avec blake2s-256
89:     let mut cle_hachee = [0u8; 32];  // 32 bytes Blake2s
90:     hacher_bytes_into(&cle_secrete[..], HachageCode::Blake2s256, &mut cle_hachee);
91:     cle_secrete.copy_from_slice(&cle_hachee[0..32]); // Override cle secrete avec version hachee
92: 
93:     Ok(CleDerivee {secret: CleSecrete(cle_secrete), public_peer})
94: }
95: 
96: /**
97: Rederive une cle secrete a partir d'une cle publique et cle privee.
98:  */
99: pub fn deriver_asymetrique_ed25519_peer(peer_x25519: &PKey<Public>, private_key_in: &PKey<Private>) -> Result<CleSecreteX25519, Error> {
100: 
101:     if peer_x25519.id() != Id::X25519 {
102:         Err(Error::Str("deriver_asymetrique_ed25519_peer Mauvais type de cle publique, doit etre X25519"))?
103:     }
104: 
105:     // Convertir cle privee en format X25519
106:     let cle_privee_pkey = match private_key_in.id() {
107:         Id::X25519 => private_key_in.to_owned(),
108:         Id::ED25519 => convertir_private_ed25519_to_x25519(private_key_in)?,
109:         _ => Err(Error::Str("deriver_asymetrique_ed25519_peer Mauvais type de cle private, doit etre ED25519 ou X25519"))?
110:     };
111: 
112:     let mut deriver = match Deriver::new(&cle_privee_pkey) {
113:         Ok(inner) => inner,
114:         Err(e) => Err(Error::Openssl(e))?
115:     };
116:     if let Err(e) = deriver.set_peer(peer_x25519) {
117:         Err(Error::Openssl(e))?
118:     }
119:     let mut cle_secrete = [0u8; 32];
120:     if let Err(e) = deriver.derive(&mut cle_secrete) {
121:         Err(Error::Openssl(e))?
122:     }
123: 
124:     // Hacher la cle avec blake2s-256
125:     let mut cle_hachee = [0u8; 32];  // 32 bytes Blake2s
126:     hacher_bytes_into(&cle_secrete[..], HachageCode::Blake2s256, &mut cle_hachee);
127:     cle_secrete.copy_from_slice(&cle_hachee[0..32]); // Override cle secrete avec version hachee
128: 
129:     Ok(CleSecrete(cle_secrete))
130: }
131: 
132: pub fn chiffrer_asymmetrique_ed25519(cle_secrete: &[u8], cle_publique: &PKey<Public>) -> Result<[u8; 80], Error> {
133: 
134:     let cle_publique_x25519 = convertir_public_ed25519_to_x25519_openssl(cle_publique)?;
135:     let cle_peer = match PKey::generate_x25519() {
136:         Ok(inner) => inner,
137:         Err(e) => Err(Error::Openssl(e))?
138:     };
139:     let cle_peer_public_raw = match cle_peer.raw_public_key() {
140:         Ok(inner) => inner,
141:         Err(e) => Err(Error::Openssl(e))?
142:     };
143: 
144:     // Trouver cle secrete de dechiffrage de la cle privee
145:     let cle_secrete_intermediaire = deriver_asymetrique_ed25519_peer(&cle_publique_x25519, &cle_peer)?;
146: 
147:     // Utiliser chacha20poly1305 pour dechiffrer la cle secrete
148:     let aead = ChaCha20Poly1305::new(cle_secrete_intermediaire.0[..].into());
149: 
150:     // Note : on utilise la cle publique du peer (valeur random) hachee en blake2s comme nonce (12 bytes) pour le chiffrage
151:     let mut nonce = [0u8; 32];  // 32 bytes Blake2s
152:     hacher_bytes_into(&cle_peer_public_raw[..], HachageCode::Blake2s256, &mut nonce);
153:     let cle_secrete_chiffree_tag = match aead.encrypt(nonce[0..12].into(), cle_secrete.as_ref()) {
154:         Ok(m) => m,
155:         Err(e) => Err(Error::Chacha20poly1350(e))?
156:     };
157: 
158:     let mut vec_resultat = Vec::new();
159:     vec_resultat.extend_from_slice(&cle_peer_public_raw[..]);  // 32 bytes cle publique peer
160:     vec_resultat.extend_from_slice(&cle_secrete_chiffree_tag[..]);  // 32 cle secrete chiffree + 16 bytes auth tag
161: 
162:     let mut resultat = [0u8; 80];
163:     resultat.copy_from_slice(&vec_resultat[..]);
164: 
165:     Ok(resultat)
166: }
167: 
168: pub fn dechiffrer_asymmetrique_ed25519(cle_chiffree: &[u8], cle_privee: &PKey<Private>) -> Result<CleSecreteX25519, Error> {
169: 
170:     // Verifier si la cle est 32 bytes (dechiffrage avec cle de millegrille) ou 80 bytes (standard)
171:     if cle_chiffree.len() != 32 && cle_chiffree.len() != 80 {
172:         Err(Error::Str("dechiffrer_asymmetrique_ed25519 Mauvaise taille de cle secrete, doit etre 80 bytes"))?
173:     }
174:     if cle_privee.id() != Id::ED25519 {
175:         Err(Error::Str("dechiffrer_asymmetrique_ed25519 Mauvais type de cle privee, doit etre ED25519"))?
176:     }
177: 
178:     let cle_peer_public_raw = &cle_chiffree[0..32];
179:     let cle_peer_intermediaire = PKey::public_key_from_raw_bytes(cle_peer_public_raw, Id::X25519)?;
180: 
181:     let cle_secrete_dechiffree = if cle_chiffree.len() == 32 {
182:         deriver_asymetrique_ed25519_peer(&cle_peer_intermediaire, cle_privee)?
183:     } else {
184:         // Dechiffage de la cle secrete avec ChaCha20Poly1305
185:         let cle_secrete_chiffree_tag = &cle_chiffree[32..80];
186:         // Trouver cle secrete de dechiffrage de la cle privee
187:         let cle_secrete_intermediaire = deriver_asymetrique_ed25519_peer(&cle_peer_intermediaire, &cle_privee)?;
188:         // Utiliser chacha20poly1305 pour dechiffrer la cle secrete
189:         let aead = ChaCha20Poly1305::new(cle_secrete_intermediaire.0[..].into());
190:         // Note : on utilise la cle publique du peer (valeur random) comme nonce pour le chiffrage
191: 
192:         let mut nonce = [0u8; 32];  // 32 bytes Blake2s
193:         hacher_bytes_into(&cle_peer_public_raw[..], HachageCode::Blake2s256, &mut nonce);
194:         let m = aead.decrypt(nonce[0..12].into(), cle_secrete_chiffree_tag.as_ref())?;
195:         let mut cle_secrete_dechiffree = CleSecrete([0u8; 32]);
196:         cle_secrete_dechiffree.0.copy_from_slice(&m[..]);
197: 
198:         cle_secrete_dechiffree
199:     };
200: 
201:     Ok(cle_secrete_dechiffree)
202: }
203: 
204: pub fn convertir_public_ed25519_to_x25519_openssl(public_key: &PKey<Public>) -> Result<PKey<Public>, Error> {
205:     let pk = public_key.raw_public_key()?;
206:     let cle_publique_x25519 = convertir_public_ed25519_to_x25519(&pk)?;
207:     Ok(PKey::public_key_from_raw_bytes(&cle_publique_x25519, Id::X25519)?)
208: }
209: 
210: pub fn convertir_public_ed25519_to_x25519(cle_publique_bytes: &[u8]) -> Result<ClePubliqueX25519, Error> {
211:     // Copier cle en input pour avoir buffer de taille connue
212:     let mut cle_public_ref = crypto_sign_ed25519::PublicKey::default();
213:     cle_public_ref.clone_from_slice(&cle_publique_bytes[0..32]);
214: 
215:     // Buffer pour cle convertie
216:     let mut cle_publique_x25519: crypto_sign_ed25519::PublicKey = ClePubliqueX25519::default();
217: 
218:     // Convertir
219:     crypto_sign_ed25519::crypto_sign_ed25519_pk_to_curve25519(
220:         &mut cle_publique_x25519,
221:         &cle_public_ref
222:     )?;
223: 
224:     Ok(cle_publique_x25519)
225: }
226: 
227: fn convertir_private_ed25519_to_x25519(ca_key: &PKey<Private>) -> Result<PKey<Private>, Error> {
228:     let cle_privee_ca = match ca_key.raw_private_key() {
229:         Ok(inner) => inner,
230:         Err(e) => Err(Error::Openssl(e))?
231:     };
232:     let mut cle_privee_ca_sk: crypto_sign_ed25519::SecretKey = [0u8; 64];
233:     cle_privee_ca_sk[0..32].copy_from_slice(&cle_privee_ca[..]);
234:     let mut cle_privee_ca_x25519 = [0u8; 32];
235:     crypto_sign_ed25519::crypto_sign_ed25519_sk_to_curve25519(
236:         &mut cle_privee_ca_x25519,
237:         &cle_privee_ca_sk
238:     );
239: 
240:     match PKey::private_key_from_raw_bytes(&cle_privee_ca_x25519, Id::X25519) {
241:         Ok(inner) => Ok(inner),
242:         Err(e) => Err(Error::Openssl(e))
243:     }
244: }
245: 
246: #[cfg(test)]
247: mod x25519_tests {
248:     use super::*;
249:     use tracing::debug;
250: 
251: 
252:     fn test_chiffrage_asymmetrique() {
253:         debug!("Chiffrer cle secrete");
254: 
255:         // Creer ensemble de cles
256:         let cle_ca = PKey::generate_ed25519().unwrap();
257:         let cle_ca_public = PKey::public_key_from_raw_bytes(&cle_ca.raw_public_key().unwrap()[..], Id::ED25519).unwrap();
258: 
259:         // Chiffrer cle secrete
260:         let derived_key = deriver_asymetrique_ed25519(&cle_ca_public).unwrap();
261:         debug!("Peer:\n{:?}", derived_key.public_peer);
262: 
263:         // Recalculer avec cle publique peer et cle privee ca
264:         let peer_x25519 = PKey::public_key_from_raw_bytes(&derived_key.public_peer, Id::X25519).unwrap();
265:         debug!("Peer x25519 lu : {:?}", peer_x25519);
266:         let cle_secrete_rederivee = deriver_asymetrique_ed25519_peer(&peer_x25519, &cle_ca).unwrap();
267: 
268:         assert_eq!(derived_key.secret.0, cle_secrete_rederivee.0);
269:         debug!{"Cle secretes match OK!"};
270:     }
271: 
272: 
273:     fn chiffrer_cle_secrete() {
274: 
275:         // Generer une cle publique pour chiffrer
276:         let cle_ed25519 = PKey::generate_ed25519().unwrap();
277:         let cle_ed25519_publique = PKey::public_key_from_raw_bytes(
278:             &cle_ed25519.raw_public_key().unwrap(), Id::ED25519).unwrap();
279: 
280:         // Generer une cle secrete de 32 bytes
281:         let cle_secrete = [4u8; 32];  // Cle secrete, val 0x04 sur 32 bytes
282: 
283:         let cle_chiffree = chiffrer_asymmetrique_ed25519(&cle_secrete, &cle_ed25519_publique).unwrap();
284:         debug!("Cle chiffree: {:?}", cle_chiffree);
285: 
286:         // Tenter de dechiffrer la cle secrete avec la cle privee
287:         let cle_dechiffree = dechiffrer_asymmetrique_ed25519(&cle_chiffree[..], &cle_ed25519).unwrap();
288:         debug!("Cle dechiffree: {:?}", cle_dechiffree.0);
289: 
290:         assert_eq!(cle_secrete, cle_dechiffree.0);
291:         debug!("Cle secrete dechiffree OK");
292:     }
293: }

(End of file - total 293 lines)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/ed25519.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/ed25519.rs</path>
<type>file</type>
<content>
1: use core::str::from_utf8;
2: use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
3: 
4: // pub struct Ed25519PrivateKey {
5: //     signing_key: SigningKey,
6: //     verifying_key: VerifyingKey
7: // }
8: 
9: pub type MessageId = [u8; 32];
10: 
11: pub fn signer_into<'a>(signing_key: &SigningKey, message_id: &MessageId, output_str: &'a mut [u8; 128]) -> &'a str {
12:     let signature = signing_key.sign(message_id);
13:     hex::encode_to_slice(signature.to_bytes().as_slice(), output_str).unwrap();
14:     from_utf8(output_str).unwrap()
15: }
16: 
17: #[cfg(feature = "optional-defaults")]
18: pub fn signer(signing_key: &SigningKey, message_id: &str) -> String {
19:     let mut buffer = [0u8; 128];
20:     let mut message_id_bytes = [0u8; 32] as MessageId;
21:     message_id_bytes.copy_from_slice(hex::decode(message_id).unwrap().as_slice());
22:     let signature_str = signer_into(signing_key, &message_id_bytes, &mut buffer);
23:     signature_str.to_string()
24: }
25: 
26: pub fn verifier(verifying_key: &VerifyingKey, message_id: &MessageId, signature: &str) -> bool {
27:     let mut signature_unhex = [0u8; 64];
28:     hex::decode_to_slice(signature, &mut signature_unhex).unwrap();
29:     let signature = Signature::from_slice(&signature_unhex).unwrap();
30:     verifying_key.verify(message_id, &signature).is_ok()
31: }
32: 
33: #[cfg(test)]
34: mod ed25519_tests {
35:     use ed25519_dalek::SigningKey;
36:     use super::*;
37: 
38:     use hex;
39: 
40: 
41:     fn test_signer_into() {
42:         let data_str = "7497da22a374d7ab092b8a6fa89709739f3fe0d07921a738d376079d4632a102";
43:         let mut data_bytes = [0u8; 32];
44:         hex::decode_to_slice(data_str, &mut data_bytes).unwrap();
45: 
46:         // Charger private key
47:         let signing_key = SigningKey::from_bytes(b"01234567890123456789012345678901");
48:         let verifying_key = signing_key.verifying_key();
49: 
50:         let mut signature_buffer = [0u8; 128];
51:         let signature_str = signer_into(&signing_key, &data_bytes, &mut signature_buffer);
52:         assert_eq!("c532ba9f1ab2c19eea526baf5c865c98894c4fa06952987192e815a5c000357437bd6d6faa95423b6264fcf9dc0e2019294c9f9dc501261e7324ecf2603b2e0f", signature_str);
53: 
54:         // Verifier
55:         let resultat = verifier(&verifying_key, &data_bytes, &signature_str);
56:         assert!(resultat);
57: 
58:         // Signature corrompue
59:         let signature_invalide_str = "c532ba9f1ab2c19eea526baf5c865c98894c4fa06952987192e815a5c000357437bd6d6faa95423b6264fcf9dc0e2019294c9f9dc501261e7324ecf2603b2e0a";
60:         let resultat = verifier(&verifying_key, &data_bytes, &signature_invalide_str);
61:         assert!(!resultat);
62:     }
63: 
64: 
65:     #[cfg(feature = "optional-defaults")]
66:     fn test_signer_verifier() {
67:         let data_str = "7497da22a374d7ab092b8a6fa89709739f3fe0d07921a738d376079d4632a102";
68:         let mut data_bytes = [0u8; 32] as MessageId;
69:         data_bytes.copy_from_slice(hex::decode(data_str).unwrap().as_slice());
70: 
71:         // Charger private key
72:         let signing_key = SigningKey::from_bytes(b"01234567890123456789012345678901");
73:         let verifying_key = signing_key.verifying_key();
74: 
75:         let signature_string = signer(&signing_key, &data_str);
76:         assert_eq!("c532ba9f1ab2c19eea526baf5c865c98894c4fa06952987192e815a5c000357437bd6d6faa95423b6264fcf9dc0e2019294c9f9dc501261e7324ecf2603b2e0f", signature_string.as_str());
77: 
78:         // Verifier
79:         let resultat = verifier(&verifying_key, &data_bytes, signature_string.as_str());
80:         assert!(resultat);
81: 
82:         // Signature corrompue
83:         let signature_invalide_str = "c532ba9f1ab2c19eea526baf5c865c98894c4fa06952987192e815a5c000357437bd6d6faa95423b6264fcf9dc0e2019294c9f9dc501261e7324ecf2603b2e0a";
84:         let resultat = verifier(&verifying_key, &data_bytes, &signature_invalide_str);
85:         assert!(!resultat);
86:     }
87: }

(End of file - total 87 lines)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_mgs4.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_mgs4.rs</path>
<type>file</type>
<content>
1: use std::cmp::min;
2: use dryoc::classic::crypto_secretstream_xchacha20poly1305::*;
3: use dryoc::constants::{
4:     CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES,
5:     CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL,
6:     CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE
7: };
8: use base64::{engine::general_purpose::STANDARD_NO_PAD as base64_nopad, Engine as _};
9: use tracing::debug;
10: use multibase::{Base, encode};
11: 
12: use crate::chiffrage::{CleSecrete, FormatChiffrage};
13: use crate::chiffrage_cles::{Cipher, CipherResult, CleChiffrageStruct, CleChiffrageX25519Impl, CleDechiffrageX25519Impl, Decipher, FingerprintCleChiffree};
14: use crate::error::Error;
15: use crate::hachages::{HacheurBlake2b512, HacheurInterne, HachageMultihash};
16: use crate::x25519::{CleDerivee, CleSecreteX25519, deriver_asymetrique_ed25519};
17: use crate::x509::EnveloppeCertificat;
18: 
19: const CONST_TAILLE_BLOCK_MGS4: usize = 64 * 1024;
20: 
21: #[derive(Clone)]
22: pub enum CleSecreteCipher {
23:     CleDerivee((String, CleDerivee)),   // Fingerprint, CleDerivee
24:     CleSecrete(CleSecreteX25519)        // Cle secrete
25: }
26: 
27: pub struct ResultatChiffrage {
28:     pub cle: CleChiffrageX25519Impl,
29:     pub taille: usize,
30:     pub hachage_bytes: String,
31: }
32: 
33: /// Implementation mgs4
34: pub struct CipherMgs4 {
35:     state: State,
36:     header: String,
37:     hacheur: HacheurBlake2b512,
38:     // buffer: [u8; CONST_TAILLE_BLOCK_MGS4-CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES],  // Buffer de chiffrage
39:     buffer: Vec<u8>,
40:     position_buffer: usize,
41:     cle_secrete: CleSecreteCipher,
42: }
43: 
44: impl CipherMgs4 {
45:     pub fn new() -> Result<Self, Error> {
46:         // Generer une nouvelle cle secrete
47:         let cle_secrete = CleSecrete::generer();
48: 
49:         Self::with_secret(CleSecreteCipher::CleSecrete(cle_secrete))
50:     }
51: 
52:     pub fn with_ca(ca: &EnveloppeCertificat) -> Result<Self, Error> {
53:         if !ca.est_ca()? {
54:             Err(Error::Str("Le certificat n'est pas CA"))?
55:         }
56: 
57:         // Generer une cle secrete
58:         let cle_derivee = deriver_asymetrique_ed25519(&ca.certificat.public_key()?)?;
59: 
60:         Self::with_secret(CleSecreteCipher::CleDerivee((ca.fingerprint()?, cle_derivee)))
61:     }
62: 
63:     pub fn with_secret<C>(cle: C) -> Result<Self, Error>
64:         where C: Into<CleSecreteCipher>
65:     {
66:         let cle = cle.into();
67: 
68:         let cle_secrete = match &cle {
69:             CleSecreteCipher::CleDerivee((_, cle)) => &cle.secret,
70:             CleSecreteCipher::CleSecrete(cle) => cle
71:         };
72: 
73:         let mut state = State::new();
74:         let mut header = Header::default();
75:         let key = Key::from(cle_secrete.0);
76:         crypto_secretstream_xchacha20poly1305_init_push(&mut state, &mut header, &key);
77: 
78:         Ok(Self {
79:             state,
80:             header: encode(Base::Base64, header),
81:             hacheur: HacheurBlake2b512::new(),
82:             // buffer: [0u8; CONST_TAILLE_BLOCK_MGS4 - CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES],
83:             buffer: Vec::with_capacity(CONST_TAILLE_BLOCK_MGS4),
84:             position_buffer: 0,
85:             cle_secrete: cle
86:         })
87:     }
88: }
89: 
90: impl Cipher<32> for CipherMgs4 {
91: 
92:     fn update(&mut self, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
93:         let mut position_data: usize = 0;
94:         let mut position_output: usize = 0;
95: 
96:         // Taille du block de lecture de data (enlever 17 bytes overhead au block cipher)
97:         const TAILLE_BLOCK_DATA: usize = CONST_TAILLE_BLOCK_MGS4 - CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES;
98: 
99:         while position_data < data.len() {
100:             // Dechiffrer un block de donnees
101:             let taille_data_restante = data.len() - position_data;
102:             debug!("CipherMgs<Mgs4CipherKeys>.update position_data {}, data.len {}, taille_data_restante {}", position_data, data.len(), taille_data_restante);
103: 
104:             // Copier chunk dans le buffer
105:             let taille_max = TAILLE_BLOCK_DATA - self.position_buffer;  // Max espace restant dans buffer
106:             let taille_chunk = min(taille_data_restante, taille_max);
107:             // self.buffer[self.position_buffer..self.position_buffer+taille_chunk].copy_from_slice(&data[position_data..position_data+taille_chunk]);
108:             self.buffer.extend_from_slice(&data[position_data..position_data+taille_chunk]);
109:             self.position_buffer += taille_chunk;
110:             position_data += taille_chunk;
111: 
112:             // Verifier si on fait un output
113:             if self.position_buffer == TAILLE_BLOCK_DATA {
114:                 let slice_output = &mut out[position_output..position_output+CONST_TAILLE_BLOCK_MGS4];
115: 
116:                 crypto_secretstream_xchacha20poly1305_push(
117:                     &mut self.state, slice_output, &self.buffer, None, CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE)?;
118: 
119:                 self.buffer.clear();
120:                 self.position_buffer = 0;  // Reset position buffer
121:                 position_output += CONST_TAILLE_BLOCK_MGS4;
122:             }
123: 
124:         }
125: 
126:         if position_output > 0 {
127:             self.hacheur.update(&out[..position_output]);
128:         }
129: 
130:         Ok(position_output)
131:     }
132: 
133:     fn finalize(mut self, out: &mut [u8]) -> Result<CipherResult<32>, Error> {
134:         let taille_output = self.position_buffer + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES;
135:         let slice_output = &mut out[..taille_output];
136: 
137:         crypto_secretstream_xchacha20poly1305_push(
138:             &mut self.state,
139:             slice_output,
140:             &self.buffer[..self.position_buffer],
141:             None,
142:             CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL,
143:         )?;
144: 
145:         self.hacheur.update(slice_output);
146: 
147:         // Calculer et conserver hachage
148:         let hachage_bytes = self.hacheur.finalize_mh(Base::Base58Btc)?;
149: 
150:         let (cle_secrete, cles_chiffrees) = match self.cle_secrete {
151:             CleSecreteCipher::CleDerivee((fingerprint, cle_derivee)) => {
152:                 // Encoder la cle derivee (peer)
153:                 // let peer_string = multibase::encode(Base::Base64, cle_derivee.public_peer);
154:                 let peer_string = base64_nopad.encode(&cle_derivee.public_peer);
155:                 (cle_derivee.secret, vec![FingerprintCleChiffree {fingerprint, cle_chiffree: peer_string}])
156:             },
157:             CleSecreteCipher::CleSecrete(cle) => {
158:                 // Retourner la cle secrete. Aucuns peers/cles publiques.
159:                 (cle, vec![])
160:             }
161:         };
162: 
163:         let nonce = multibase::decode(self.header)?.1;
164:         let cles = CleChiffrageStruct {
165:             cle_secrete,
166:             cles_chiffrees,
167:             format: FormatChiffrage::MGS4,
168:             nonce: Some(base64_nopad.encode(nonce)),
169:             verification: None,
170:         };
171: 
172:         Ok(CipherResult {
173:             len: taille_output,
174:             cles,
175:             hachage_bytes,
176:             compression: None,
177:         })
178:     }
179: 
180: }
181: 
182: pub struct DecipherMgs4 {
183:     state: State,
184:     // header: [u8; 24],
185:     // buffer: [u8; CONST_TAILLE_BLOCK_MGS4],
186:     buffer: Vec<u8>,
187:     position_buffer: usize,
188: }
189: 
190: impl DecipherMgs4 {
191:     pub fn new(decipher_data: &CleDechiffrageX25519Impl) -> Result<Self, Error> {
192:         match decipher_data.format {
193:             FormatChiffrage::MGS4 => (),
194:             // _ => Err(Error::Str("Format de dechiffrage doit etre MGS4"))?
195:         }
196: 
197:         let cle_dechiffree = match &decipher_data.cle_secrete {
198:             Some(inner) => inner,
199:             None => Err(Error::Str("Cle secrete manquante"))?
200:         };
201: 
202:         let header_vec = match &decipher_data.nonce {
203:             Some(inner) => match base64_nopad.decode(inner) {
204:                 Ok(inner) => inner,
205:                 Err(_) => Err(Error::Str("Erreur decodage base64_nopad pour nonce"))?
206:             },
207:             None => Err(Error::Str("Nonce manquant"))?
208:         };
209: 
210:         let mut state = State::new();
211:         let key = Key::from(cle_dechiffree.0);
212:         let mut header: Header = Header::default();
213:         header.copy_from_slice(&header_vec[0..24]);
214:         crypto_secretstream_xchacha20poly1305_init_pull(&mut state, &header, &key);
215: 
216:         // Ok(DecipherMgs4 { state, buffer: [0u8; CONST_TAILLE_BLOCK_MGS4], position_buffer: 0 })
217:         Ok(DecipherMgs4 { state, buffer: Vec::with_capacity(CONST_TAILLE_BLOCK_MGS4), position_buffer: 0 })
218:     }
219: }
220: 
221: impl Decipher for DecipherMgs4 {
222: 
223:     fn update(&mut self, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
224: 
225:         let mut position_data: usize = 0;
226:         let mut position_output: usize = 0;
227: 
228:         while position_data < data.len() {
229: 
230:             // Dechiffrer un block de donnees
231:             let taille_data_restante = data.len() - position_data;
232: 
233:             // Copier chunk dans le buffer
234:             let taille_max = CONST_TAILLE_BLOCK_MGS4 - self.position_buffer;  // Max espace restant dans buffer
235:             let taille_chunk = min(taille_data_restante, taille_max);
236:             // self.buffer[self.position_buffer..self.position_buffer + taille_chunk].copy_from_slice(&data[position_data..position_data + taille_chunk]);
237:             self.buffer.extend_from_slice(&data[position_data..position_data + taille_chunk]);
238:             self.position_buffer += taille_chunk;
239:             position_data += taille_chunk;
240: 
241:             // Verifier si on fait un output
242:             if self.position_buffer == CONST_TAILLE_BLOCK_MGS4 {
243:                 const TAILLE_OUTPUT: usize = CONST_TAILLE_BLOCK_MGS4 - CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES;
244:                 let slice_output = &mut out[position_output..position_output+TAILLE_OUTPUT];
245:                 let mut output_tag = 0u8;
246: 
247:                 let _result = crypto_secretstream_xchacha20poly1305_pull(
248:                     &mut self.state, slice_output, &mut output_tag, &self.buffer, None)?;
249: 
250:                 if output_tag != CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE {
251:                     Err(Error::Str("DecipherMgs4.finalize Erreur block final mauvais tag"))?
252:                 }
253: 
254:                 self.buffer.clear();
255:                 self.position_buffer = 0;  // Reset position buffer
256:                 position_output += TAILLE_OUTPUT;
257:             }
258: 
259:         }
260: 
261:         Ok(position_output)
262:     }
263: 
264:     fn finalize(mut self, out: &mut [u8]) -> Result<usize, Error> {
265: 
266:         if self.position_buffer < CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES {
267:             Err(Error::Str("DecipherMgs4.finalize Erreur block final < 17 bytes"))?
268:         }
269: 
270:         let taille_output = self.position_buffer - CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES;
271: 
272:         let mut output_tag = 0u8;
273: 
274:         let ciphertext = &self.buffer[0..self.position_buffer];
275:         debug!("DecipherMgs4.finalize dechiffrage de ciphertext {:?}", ciphertext);
276: 
277:         // Dechiffrer
278:         let _taille_finale = crypto_secretstream_xchacha20poly1305_pull(
279:             &mut self.state, out, &mut output_tag, ciphertext, None)?;
280: 
281:         if output_tag != CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL {
282:             Err(Error::Str("DecipherMgs4.finalize Erreur block final mauvais tag"))?
283:         }
284: 
285:         Ok(taille_output)
286:     }
287: }
288: 
289: #[cfg(test)]
290: mod chiffrage_mgs4_tests {
291:     use std::str::from_utf8;
292:     use super::*;
293:     use tracing::info;
294:     use crate::chiffrage_cles::CleDechiffrageStruct;
295: 
296:     // const CONTENU_A_CHIFFRER: &str = "Du contenu a chiffrer";
297:     const CONTENU_A_CHIFFRER: [u8; 66000] = [0x36u8; 66000];
298: 
299:     #[test]
300:     fn test_chiffrer_dechiffrer() {
301:         // Chiffrer
302:         let cipher = CipherMgs4::new().unwrap();
303:         // let chiffre = cipher.to_vec(CONTENU_A_CHIFFRER.as_bytes()).unwrap();
304:         let chiffre = cipher.to_vec(CONTENU_A_CHIFFRER.as_slice()).unwrap();
305:         info!("Ciphertext taille {}\n{}", chiffre.ciphertext.len(), encode(Base::Base64, &chiffre.ciphertext));
306: 
307:         // Convertir le result en cle de dechiffrage
308:         let cle_chiffrage = chiffre.cles;
309:         let cle_dechiffrage = CleDechiffrageStruct {
310:             cle_chiffree: "NA".to_string(),
311:             cle_secrete: Some(cle_chiffrage.cle_secrete),
312:             format: cle_chiffrage.format,
313:             nonce: cle_chiffrage.nonce,
314:             verification: None,
315:         };
316: 
317:         // Dechiffrer
318:         let ciphertext = chiffre.ciphertext;
319:         let decipher = DecipherMgs4::new(&cle_dechiffrage).unwrap();
320:         let dechiffre = decipher.to_vec(ciphertext.as_slice()).unwrap();
321: 
322:         let output_decipher_str = from_utf8(dechiffre.as_slice()).unwrap();
323:         info!("Decipher len {}, contenu\n{}", dechiffre.len(), output_decipher_str);
324:         assert_eq!(CONTENU_A_CHIFFRER.len(), dechiffre.len());
325:         // assert_eq!(CONTENU_A_CHIFFRER, from_utf8(dechiffre.as_slice()).unwrap());
326:         assert_eq!(CONTENU_A_CHIFFRER, dechiffre.as_slice());
327:     }
328: 
329:     #[test]
330:     fn test_chiffrer_dechiffrer_gz() {
331:         let cipher = CipherMgs4::new().unwrap();
332:         // let chiffre = cipher.to_gz_vec(CONTENU_A_CHIFFRER.as_bytes()).unwrap();
333:         let chiffre = cipher.to_gz_vec(CONTENU_A_CHIFFRER.as_slice()).unwrap();
334:         info!("Ciphertext taille {}\n{}", chiffre.ciphertext.len(), encode(Base::Base64, &chiffre.ciphertext));
335: 
336:         // Convertir le result en cle de dechiffrage
337:         let cle_chiffrage = chiffre.cles;
338:         let cle_dechiffrage = CleDechiffrageStruct {
339:             cle_chiffree: "NA".to_string(),
340:             cle_secrete: Some(cle_chiffrage.cle_secrete),
341:             format: cle_chiffrage.format,
342:             nonce: cle_chiffrage.nonce,
343:             verification: None,
344:         };
345: 
346:         // Dechiffrer
347:         let ciphertext = chiffre.ciphertext;
348:         let decipher = DecipherMgs4::new(&cle_dechiffrage).unwrap();
349:         let dechiffre = decipher.gz_to_vec(ciphertext.as_slice()).unwrap();
350: 
351:         let output_decipher_str = from_utf8(dechiffre.as_slice()).unwrap();
352:         info!("Decipher len {}, contenu\n{}", dechiffre.len(), output_decipher_str);
353:         assert_eq!(CONTENU_A_CHIFFRER.len(), dechiffre.len());
354:         // assert_eq!(CONTENU_A_CHIFFRER, from_utf8(dechiffre.as_slice()).unwrap());
355:         assert_eq!(CONTENU_A_CHIFFRER, dechiffre.as_slice());
356:     }
357: 
358: }

(End of file - total 358 lines)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x509_store.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x509_store.rs</path>
<type>file</type>
<content>
1: use std::collections::{BTreeMap, HashMap, HashSet};
2: use std::fmt::Debug;
3: use std::fs::read_to_string;
4: use std::path::Path;
5: use chrono::{DateTime, Utc};
6: use tracing::{debug, info, warn};
7: use openssl::asn1::Asn1TimeRef;
8: use openssl::error::ErrorStack;
9: use openssl::nid::Nid;
10: use openssl::stack::{Stack, StackRef};
11: use openssl::x509::store::{X509Store, X509StoreBuilder};
12: use openssl::x509::verify::X509VerifyFlags;
13: use openssl::x509::{X509, X509Ref, X509StoreContext, X509StoreContextRef};
14: use serde::{Serialize, Serializer};
15: use crate::error::Error;
16: use crate::securite::Securite;
17: 
18: use crate::x509::{EnveloppeCertificat, ExtensionsMilleGrille, calculer_idmg_ref};
19: 
20: pub trait ValidateurX509: Send + Sync {
21: 
22:     fn valider(&self, enveloppe: &EnveloppeCertificat, date: Option<&DateTime<Utc>>) -> Result<(), Error>;
23: 
24: }
25: 
26: fn verifier_certificat_context(cert: &X509Ref, context: &mut X509StoreContextRef) -> Result<bool, ErrorStack> {
27:     let mut resultat = context.verify_cert()?;
28: 
29:     if resultat == true {
30:         // Verifier que l'organisation du certificat correspond au idmg du CA
31:         let organization = match cert.subject_name().entries_by_nid(Nid::ORGANIZATIONNAME).next() {
32:             Some(o) => {
33:                 let data = o.data().as_slice().to_vec();
34:                 match String::from_utf8(data) {
35:                     Ok(o) => Some(o),
36:                     Err(_) => None,
37:                 }
38:             },
39:             None => None,
40:         };
41: 
42:         if let Some(organization) = organization {
43:             // Verifier le idmg
44:             match context.chain() {
45:                 Some(s) => {
46:                     match s.iter().last() {
47:                         Some(ca) => {
48:                             match calculer_idmg_ref(ca) {
49:                                 Ok(idmg_ca) => {
50:                                     debug!("Sujet organization cert : {}, idmg cert CA {} trouve durant validation : {:?}", organization, idmg_ca, ca.subject_name());
51:                                     resultat = idmg_ca == organization;
52:                                 },
53:                                 Err(e) => {
54:                                     warn!("Erreur calcul idmg CA : {:?}", e);
55:                                     resultat = false;
56:                                 }
57:                             };
58:                         },
59:                         None => {
60:                             warn!("Cert CA absent, verification false");
61:                             resultat = false;
62:                         }
63:                     }
64:                 },
65:                 None => {
66:                     warn!("La chaine n'a pas ete produite suite a la validation, verif idmg impossible");
67:                     resultat = false;
68:                 },
69:             };
70:         } else {
71:             warn!("Organization manquante du certificat, on le considere invalide");
72:             resultat = false;
73:         }
74:     } else {
75:         debug!("Certificat store considere le certificat invalide");
76:     }
77: 
78:     Ok(resultat)
79: }
80: 
81: fn verifier_certificat(cert: &X509, chaine_pem: &StackRef<X509>, store: &X509Store) -> Result<(), Error> {
82:     let mut store_context = X509StoreContext::new()?;
83:     let resultat: bool = store_context.init(store, cert, chaine_pem, |c| {
84:         verifier_certificat_context(cert, c)
85:     })?;
86: 
87:     if ! resultat {
88:         Err(Error::Str("Certificat invalide"))?
89:     }
90: 
91:     Ok(())
92: }
93: 
94: pub fn build_store_from_path(ca_path: &Path) -> Result<ValidateurX509Impl, Error> {
95:     let ca_pem: String = read_to_string(ca_path).unwrap();
96:     build_store_from_str(ca_pem)
97: }
98: 
99: pub fn build_store_from_str<S>(ca: S) -> Result<ValidateurX509Impl, Error>
100:     where S: ToString
101: {
102:     let ca = ca.to_string();
103: 
104:     let enveloppe_ca = match EnveloppeCertificat::try_from(ca.as_str()) {
105:         Ok(inner) => inner,
106:         Err(e) => Err(Error::String(format!("EnveloppePrivee from_str Erreur try_from ca : {:?}", e)))?
107:     };
108: 
109:     if ! enveloppe_ca.est_ca()? {
110:         Err(Error::Str("build_store_from_str Enveloppe n'est pas CA"))?
111:     }
112: 
113:     let ca_cert = enveloppe_ca.certificat.as_ref();
114:     let store: X509Store = build_store(ca_cert, true)?;
115:     let store_notime: X509Store = build_store(ca_cert, false)?;
116: 
117:     // Calculer idmg
118:     let idmg = enveloppe_ca.calculer_idmg()?;
119: 
120:     let validateur = ValidateurX509Impl {
121:         store,
122:         store_notime,
123:         idmg,
124:         ca_pem: ca,
125:         ca_cert: enveloppe_ca.certificat,
126:     };
127: 
128:     Ok(validateur)
129: }
130: 
131: fn build_store(ca_cert: &X509Ref, check_time: bool) -> Result<X509Store, ErrorStack>
132: {
133:     let ca_cert = ca_cert.to_owned();
134: 
135:     let mut builder = X509StoreBuilder::new()?;
136:     let _ = builder.add_cert(ca_cert);
137: 
138:     if check_time == false {
139:         // Verification manuelle de la date de validite.
140:         builder.set_flags(X509VerifyFlags::NO_CHECK_TIME).expect("set_flags");
141:     }
142: 
143:     Ok(builder.build())
144: }
145: 
146: pub struct ValidateurX509Impl {
147:     store: X509Store,
148:     store_notime: X509Store,
149:     pub idmg: String,
150:     pub ca_pem: String,
151:     pub ca_cert: X509,
152: }
153: 
154: impl ValidateurX509Impl {
155: 
156:     pub fn new(store: X509Store, store_notime: X509Store, idmg: String, ca_pem: String, ca_cert: X509) -> ValidateurX509Impl {
157:         ValidateurX509Impl {store, store_notime, idmg, ca_pem, ca_cert}
158:     }
159: 
160: }
161: 
162: impl ValidateurX509 for ValidateurX509Impl {
163:     fn valider(&self, enveloppe: &EnveloppeCertificat, date: Option<&DateTime<Utc>>) -> Result<(), Error> {
164: 
165:         let mut intermediaire: Stack<X509> = match Stack::new() {
166:             Ok(inner) => inner,
167:             Err(e) => Err(Error::Openssl(e))?
168:         };
169: 
170:         // Generer chaine intermediaire - skip cert[0] (leaf)
171:         for cert in &enveloppe.chaine[1..] {
172:             if let Err(e) = intermediaire.push(cert.to_owned()) {
173:                 Err(Error::Openssl(e))?
174:             }
175:         }
176: 
177:         match date {
178:             Some(inner) => {
179:                 // Valider chaine avec la date recue
180:                 for cert in &enveloppe.chaine {
181:                     let not_valid_after = match not_valid_after(&cert) {
182:                         Ok(inner) => inner,
183:                         Err(e) => Err(Error::String(format!("ValidateurX509Impl::valider Erreur chargement not_valid_after : {:?}", e)))?
184:                     };
185:                     let not_valid_before = match not_valid_before(&cert) {
186:                         Ok(inner) => inner,
187:                         Err(e) => Err(Error::String(format!("ValidateurX509Impl::valider Erreur chargement not_valid_before : {:?}", e)))?
188:                     };
189:                     if &not_valid_before > inner || &not_valid_after < inner {
190:                         Err(Error::Str("ValidateurX509Impl::valider Certificat hors date"))?
191:                     }
192:                 }
193: 
194:                 // Verifier en ignorant la date
195:                 verifier_certificat(&enveloppe.certificat, intermediaire.as_ref(), &self.store_notime)
196:             },
197:             None => {
198:                 // Verifier avec la date courante
199:                 verifier_certificat(&enveloppe.certificat, intermediaire.as_ref(), &self.store)
200:             }
201:         }
202:     }
203: }
204: 
205: pub fn not_valid_before(cert: &X509) -> Result<DateTime<Utc>, Error> {
206:     let not_before: &Asn1TimeRef = cert.not_before();
207:     match EnveloppeCertificat::formatter_date_epoch(not_before) {
208:         Ok(date) => Ok(date),
209:         Err(e) => Err(Error::String(format!("Parsing erreur certificat not_valid_before : {:?}", e)))
210:     }
211: }
212: 
213: pub fn not_valid_after(cert: &X509) -> Result<DateTime<Utc>, Error> {
214:     let not_after: &Asn1TimeRef = cert.not_after();
215:     match EnveloppeCertificat::formatter_date_epoch(not_after) {
216:         Ok(date) => Ok(date),
217:         Err(e) => Err(Error::String(format!("Parsing erreur certificat not_valid_after : {:?}", e)))
218:     }
219: }
220: 
221: pub trait VerificateurPermissions {
222:     fn get_extensions(&self) -> Option<&ExtensionsMilleGrille>;
223: 
224:     fn get_user_id(&self) -> Option<String> {
225:         match self.get_extensions() {
226:             Some(e) => {
227:                 e.user_id.to_owned()
228:             },
229:             None => None
230:         }
231:     }
232: 
233:     fn verifier_usager<S>(&self, user_id: S) -> bool
234:         where S: AsRef<str>
235:     {
236:         let extensions = match self.get_extensions() {
237:             Some(e) => e,
238:             None => return false
239:         };
240: 
241:         match &extensions.user_id {
242:             Some(u) => u.as_str() == user_id.as_ref(),
243:             None => false
244:         }
245:     }
246: 
247:     fn verifier_delegation_globale<S>(&self, delegation: S) -> bool
248:         where S: AsRef<str>
249:     {
250:         let extensions = match self.get_extensions() {
251:             Some(e) => e,
252:             None => return false
253:         };
254: 
255:         match &extensions.delegation_globale {
256:             Some(inner) => inner.as_str() == delegation.as_ref(),
257:             None => false
258:         }
259:     }
260: 
261:     fn verifier_exchanges(&self, exchanges_permis: Vec<Securite>) -> bool {
262:         // Valider certificat.
263:         let exchanges_string: Vec<&str> = exchanges_permis.into_iter().map(|s| s.into()).collect();
264:         self.verifier_exchanges_string(exchanges_string.into_iter().map(|s| s.to_string()).collect())
265:     }
266: 
267:     fn verifier_exchanges_string(&self, exchanges_permis: Vec<String>) -> bool {
268:         // Valider certificat.
269:         let extensions = match self.get_extensions() {
270:             Some(e) => e,
271:             None => return false
272:         };
273:         debug!("verifier_exchanges_string Extensions cert : {:?}", extensions);
274: 
275:         let mut hs_param= HashSet::new();
276:         hs_param.extend(exchanges_permis);
277: 
278:         let hs_cert = match extensions.exchanges.clone() {
279:             Some(ex) => {
280:                 let mut hs_cert = HashSet::new();
281:                 hs_cert.extend(ex);
282:                 hs_cert
283:             },
284:             None => return false,
285:         };
286: 
287:         let res: Vec<&String> = hs_param.intersection(&hs_cert).collect();
288:         // let res: Vec<&String> = exchanges_permis.iter().filter(|c| ex.contains(c)).collect();
289:         if res.len() == 0 {
290:             return false
291:         }
292: 
293:         true
294:     }
295: 
296:     fn verifier_roles_string<S>(&self, roles_permis: Vec<S>) -> bool
297:         where S: ToString
298:     {
299:         // Valider certificat.
300:         let extensions = match self.get_extensions() {
301:             Some(e) => e,
302:             None => return false
303:         };
304: 
305:         let mut hs_param= HashSet::new();
306:         for r in roles_permis {
307:             hs_param.insert(r.to_string());
308:         }
309:         // hs_param.extend(roles_permis);
310: 
311:         let hs_cert = match extensions.roles.as_ref() {
312:             Some(ex) => {
313:                 let mut hs_cert = HashSet::new();
314:                 for r in ex {
315:                     hs_cert.insert(r.to_owned());
316:                 }
317:                 hs_cert
318:             },
319:             None => return false,
320:         };
321: 
322:         let res: Vec<&String> = hs_param.intersection(&hs_cert).collect();
323:         if res.len() == 0 {
324:             return false
325:         }
326: 
327:         true
328:     }
329: 
330:     fn verifier_domaines(&self, domaines_permis: Vec<String>) -> bool {
331:         // Valider certificat.
332:         let extensions = match self.get_extensions() {
333:             Some(e) => e,
334:             None => return false
335:         };
336: 
337:         let mut hs_param= HashSet::new();
338:         hs_param.extend(domaines_permis);
339: 
340:         let hs_cert = match extensions.domaines.clone() {
341:             Some(ex) => {
342:                 let mut hs_cert = HashSet::new();
343:                 hs_cert.extend(ex);
344:                 hs_cert
345:             },
346:             None => return false,
347:         };
348: 
349:         let res: Vec<&String> = hs_param.intersection(&hs_cert).collect();
350:         if res.len() == 0 {
351:             return false
352:         }
353: 
354:         true
355:     }
356: 
357: }
358: 
359: pub fn ordered_map<S>(value: &HashMap<String, String>, serializer: S) -> Result<S::Ok, S::Error>
360:     where
361:         S: Serializer,
362: {
363:     let ordered: BTreeMap<_, _> = value.iter().collect();
364:     ordered.serialize(serializer)
365: }
366: 
367: #[derive(Debug)]
368: pub struct VerificateurRegles<'a> {
369:     /// Regles "or", une seule regle doit etre valide
370:     pub regles_disjointes: Option<Vec<Box<dyn RegleValidation + 'a>>>,
371:     /// Regles "and", toutes doivent etre valides
372:     pub regles_conjointes: Option<Vec<Box<dyn RegleValidation + 'a>>>
373: }
374: 
375: impl<'a> VerificateurRegles<'a> {
376: 
377:     pub fn new() -> Self {
378:         VerificateurRegles { regles_disjointes: None, regles_conjointes: None }
379:     }
380: 
381:     pub fn ajouter_conjointe<R>(&mut self, regle: R) where R: RegleValidation + 'a {
382:         let regles = match &mut self.regles_conjointes {
383:             Some(r) => r,
384:             None => {
385:                 self.regles_conjointes = Some(Vec::new());
386:                 match &mut self.regles_conjointes { Some(r) => r, None => panic!("vec mut")}
387:             }
388:         };
389:         regles.push(Box::new(regle));
390:     }
391: 
392:     pub fn ajouter_disjointe<R>(&mut self, regle: R) where R: RegleValidation + 'a {
393:         let regles = match &mut self.regles_disjointes {
394:             Some(r) => r,
395:             None => {
396:                 self.regles_disjointes = Some(Vec::new());
397:                 match &mut self.regles_disjointes { Some(r) => r, None => panic!("vec mut")}
398:             }
399:         };
400:         regles.push(Box::new(regle));
401:     }
402: 
403:     pub fn verifier(&self, certificat: &EnveloppeCertificat) -> bool {
404:         // Verifier conjonction
405:         if let Some(regles) = &self.regles_conjointes {
406:             for r in regles {
407:                 if ! r.verifier(certificat) {
408:                     return false;  // Court-circuit
409:                 }
410:             }
411:             // Toutes les regles sont true
412:         }
413: 
414:         // Verifier disjonction
415:         if let Some(regles) = &self.regles_disjointes {
416:             for r in regles {
417:                 if r.verifier(certificat) {
418:                     return true;  // Court-circuit
419:                 }
420:             }
421: 
422:             // Aucunes des regles "or" n'a ete true
423:             return false
424:         }
425: 
426:         // Toutes les regles "and" et "or" sont true
427:         true
428:     }
429: 
430: }
431: 
432: pub trait RegleValidation: Debug + Send + Sync {
433:     /// Retourne true si la regle est valide pour ce certificat
434:     fn verifier(&self, certificat: &EnveloppeCertificat) -> bool;
435: }
436: 
437: /// Regle de validation pour un IDMG tiers
438: #[derive(Debug)]
439: pub struct RegleValidationIdmg { pub idmg: String }
440: impl RegleValidation for RegleValidationIdmg {
441:     fn verifier(&self, certificat: &EnveloppeCertificat) -> bool {
442:         match certificat.idmg() {
443:             Ok(i) => i.as_str() == self.idmg.as_str(),
444:             Err(e) => {
445:                 info!("RegleValidationIdmg Erreur verification idmg : {:?}", e);
446:                 false
447:             }
448:         }
449:     }
450: }
451: 
452: 
453: #[cfg(test)]
454: mod messages_structs_tests {
455:     use super::*;
456:     use tracing::info;
457: 
458:     const CERT_1: &str = r#"-----BEGIN CERTIFICATE-----
459: MIIClDCCAkagAwIBAgIUQuFP9EOrsQuFkWnXEH8UQNZ1EN4wBQYDK2VwMHIxLTAr
460: BgNVBAMTJGY4NjFhYWZkLTUyOTctNDA2Zi04NjE3LWY3Yjg4MDlkZDQ0ODFBMD8G
461: A1UEChM4emVZbmNScUVxWjZlVEVtVVo4d2hKRnVIRzc5NmVTdkNUV0U0TTQzMml6
462: WHJwMjJiQXR3R203SmYwHhcNMjQwMjIwMTE0NjUzWhcNMjQwMzIyMTE0NzEzWjCB
463: gTEtMCsGA1UEAwwkZjg2MWFhZmQtNTI5Ny00MDZmLTg2MTctZjdiODgwOWRkNDQ4
464: MQ0wCwYDVQQLDARjb3JlMUEwPwYDVQQKDDh6ZVluY1JxRXFaNmVURW1VWjh3aEpG
465: dUhHNzk2ZVN2Q1RXRTRNNDMyaXpYcnAyMmJBdHdHbTdKZjAqMAUGAytlcAMhANHZ
466: whRt4OWZcSSUidlxR4BQ1VvJE93uugvzxg3Vss0xo4HdMIHaMCsGBCoDBAAEIzQu
467: c2VjdXJlLDMucHJvdGVnZSwyLnByaXZlLDEucHVibGljMAwGBCoDBAEEBGNvcmUw
468: TAYEKgMEAgREQ29yZUJhY2t1cCxDb3JlQ2F0YWxvZ3VlcyxDb3JlTWFpdHJlRGVz
469: Q29tcHRlcyxDb3JlUGtpLENvcmVUb3BvbG9naWUwDwYDVR0RBAgwBoIEY29yZTAf
470: BgNVHSMEGDAWgBRQUbOqbsQcXmnk3+moqmk1PXOGKjAdBgNVHQ4EFgQU4+j+8rBR
471: K+WeiFzo6EIR+t0C7o8wBQYDK2VwA0EAab2vFykbUk1cWugRd10rGiTKp/PKZdG5
472: X+Y+lrHe8AHcrpGGtUV8mwwcDsRbw2wtRq2ENceNlQAcwblEkxLvCA==
473: -----END CERTIFICATE-----
474: "#;
475: 
476:     const CERT_INTER: &str = r#"-----BEGIN CERTIFICATE-----
477: MIIBozCCAVWgAwIBAgIKAnY5ZhNJUlVzaTAFBgMrZXAwFjEUMBIGA1UEAxMLTWls
478: bGVHcmlsbGUwHhcNMjQwMTMwMTM1NDU3WhcNMjUwODEwMTM1NDU3WjByMS0wKwYD
479: VQQDEyRmODYxYWFmZC01Mjk3LTQwNmYtODYxNy1mN2I4ODA5ZGQ0NDgxQTA/BgNV
480: BAoTOHplWW5jUnFFcVo2ZVRFbVVaOHdoSkZ1SEc3OTZlU3ZDVFdFNE00MzJpelhy
481: cDIyYkF0d0dtN0pmMCowBQYDK2VwAyEAPUMU7tlz3HCEB+VzG8NVFQ/nFKjIOZmV
482: egt+ub3/7SajYzBhMBIGA1UdEwEB/wQIMAYBAf8CAQAwCwYDVR0PBAQDAgEGMB0G
483: A1UdDgQWBBRQUbOqbsQcXmnk3+moqmk1PXOGKjAfBgNVHSMEGDAWgBTTiP/MFw4D
484: DwXqQ/J2LLYPRUkkETAFBgMrZXADQQB6S4tids+r9e5d+mwpdkrAE2k3+8H0x65z
485: WD5eP7A2XeEr0LbxRPNyaO+Q8fvnjjCKasn97MTPSCXnU/4JbWYK
486: -----END CERTIFICATE-----
487: "#;
488: 
489:     const CERT_CA: &str = r#"-----BEGIN CERTIFICATE-----
490: MIIBQzCB9qADAgECAgoHBykXJoaCCWAAMAUGAytlcDAWMRQwEgYDVQQDEwtNaWxs
491: ZUdyaWxsZTAeFw0yMjAxMTMyMjQ3NDBaFw00MjAxMTMyMjQ3NDBaMBYxFDASBgNV
492: BAMTC01pbGxlR3JpbGxlMCowBQYDK2VwAyEAnnixameVCZAzfx4dO+L63DOk/34I
493: /TC4fIA1Rxn19+KjYDBeMA8GA1UdEwEB/wQFMAMBAf8wCwYDVR0PBAQDAgLkMB0G
494: A1UdDgQWBBTTiP/MFw4DDwXqQ/J2LLYPRUkkETAfBgNVHSMEGDAWgBTTiP/MFw4D
495: DwXqQ/J2LLYPRUkkETAFBgMrZXADQQBSb0vXhw3pw25qrWoMjqROjawe7/kMlu7p
496: MJyb/Ppa2C6PraSVPgJGWKl+/5S5tBr58KFNg+0H94CH4d1VCPwI
497: -----END CERTIFICATE-----
498: "#;
499: 
500: 
501:     fn test_try_from_str_chaine() {
502:         let chaine = vec![CERT_1, CERT_INTER].join("\n");
503:         let validateur = build_store_from_str(CERT_CA).unwrap();
504:         let cert = EnveloppeCertificat::try_from(chaine.as_str()).unwrap();
505:         info!("Certificat charge OK : {}", cert.fingerprint().unwrap());
506: 
507:         // Date valide pour le certificat (expire).
508:         let date = DateTime::from_timestamp(1710338722, 0).unwrap();
509: 
510:         assert!(validateur.valider(&cert, Some(&date)).is_ok());    // Valide pour date
511:         assert!(validateur.valider(&cert, None).is_err());          // Expire pour now
512:     }
513: 
514: 
515:     fn test_try_from_str_chaine_incomplete() {
516:         let validateur = build_store_from_str(CERT_CA).unwrap();
517:         let cert = EnveloppeCertificat::try_from(CERT_1).unwrap();
518:         info!("Certificat charge OK : {}", cert.fingerprint().unwrap());
519: 
520:         // Valider. Lance une exception s'il y a une erreur.
521:         assert!(validateur.valider(&cert, None).is_err());
522:     }
523: 
524: 
525:     fn test_valider_certificat_date() {
526:         let chaine = vec![CERT_1, CERT_INTER].join("\n");
527:         let validateur = build_store_from_str(CERT_CA).unwrap();
528:         let cert = EnveloppeCertificat::try_from(chaine.as_str()).unwrap();
529:         info!("Certificat charge OK : {}", cert.fingerprint().unwrap());
530: 
531:         // Valider. Lance une exception s'il y a une erreur.
532:         let date = DateTime::from_timestamp(1710338722, 0).unwrap();
533:         assert!(validateur.valider(&cert, Some(&date)).is_ok());
534:     }
535: 
536: 
537:     fn test_valider_certificat_date_invalide() {
538:         let chaine = vec![CERT_1, CERT_INTER].join("\n");
539:         let validateur = build_store_from_str(CERT_CA).unwrap();
540:         let cert = EnveloppeCertificat::try_from(chaine.as_str()).unwrap();
541:         info!("Certificat charge OK : {}", cert.fingerprint().unwrap());
542: 
543:         // Valider. Lance une exception s'il y a une erreur.
544:         let date = DateTime::from_timestamp(1500000000, 0).unwrap();
545:         assert!(validateur.valider(&cert, Some(&date)).is_err());
546:     }
547: }

(End of file - total 547 lines)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_docs.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_docs.rs</path>
<type>file</type>
<content>
1: use std::collections::BTreeMap;
2: use heapless::FnvIndexMap;
3: use crate::error::Error;
4: use crate::maitredescles::SignatureDomaines;
5: use crate::messages_structs::DechiffrageInterMillegrille;
6: use serde::{Deserialize, Serialize};
7: use crate::chiffrage_mgs4::DecipherMgs4;
8: use base64::{engine::general_purpose::STANDARD as base64, Engine as _};
9: use crate::chiffrage::{CleSecrete, FormatChiffrage, formatchiffragestr};
10: use crate::chiffrage_cles::{CipherResultVec, CleDechiffrageX25519Impl, Decipher};
11: 
12: #[derive(Serialize, Deserialize, Debug, Clone)]
13: pub struct KeyInformation {
14:     #[serde(skip_serializing_if = "Option::is_none")]
15:     pub cles: Option<BTreeMap<std::string::String, std::string::String>>,
16:     #[serde(skip_serializing_if = "Option::is_none")]
17:     pub signature: Option<SignatureDomaines>,
18: }
19: 
20: #[derive(Serialize, Deserialize, Debug, Clone)]
21: pub struct EncryptedDocument {
22:     pub ciphertext_base64: std::string::String,
23:     #[serde(skip_serializing_if = "Option::is_none")]
24:     pub cle_id: Option<std::string::String>,
25:     #[serde(skip_serializing_if = "Option::is_none")]
26:     pub compression: Option<std::string::String>,
27:     #[serde(skip_serializing_if = "Option::is_none")]
28:     pub cle: Option<KeyInformation>,
29:     #[serde(with="formatchiffragestr")]
30:     pub format: FormatChiffrage,
31:     #[serde(skip_serializing_if = "Option::is_none")]
32:     pub nonce: Option<std::string::String>,
33:     #[serde(skip_serializing_if = "Option::is_none")]
34:     pub verification: Option<std::string::String>,
35: }
36: 
37: impl EncryptedDocument {
38: 
39:     pub fn decrypt_with_secret(self, secret: &CleSecrete<32>) -> Result<Vec<u8>, Error> {
40:         let cle = CleDechiffrageX25519Impl {
41:             cle_chiffree: "".to_string(),
42:             cle_secrete: Some(secret.clone()),
43:             format: self.format,
44:             nonce: self.nonce,
45:             verification: self.verification,
46:         };
47:         match self.format {
48:             FormatChiffrage::MGS4 => {
49:                 let decipher = DecipherMgs4::new(&cle)?;
50:                 let data = base64.decode(self.ciphertext_base64).map_err(|e| Error::String(format!("base64 decode error: {:?}", e)))?;
51:                 match &self.compression {
52:                     Some(inner) => match inner.as_str() {
53:                         "gz" => decipher.gz_to_vec(data.as_slice()),
54:                         "deflate" => decipher.deflate_to_vec(data.as_slice()),
55:                         _ => Err(Error::String(format!("Unsupported compression algorithm: {:?}", self.compression)))
56:                     },
57:                     None => decipher.to_vec(data.as_slice())
58:                 }
59:             }
60:         }
61:     }
62: }
63: 
64: impl TryFrom<CipherResultVec<32>> for EncryptedDocument {
65:     type Error = Error;
66: 
67:     fn try_from(value: CipherResultVec<32>) -> Result<Self, Self::Error> {
68: 
69:         let ciphertext_base64 = base64.encode(value.ciphertext);
70: 
71:         let cle = if value.cles.cles_chiffrees.len() > 0 {
72:             let mut cles = BTreeMap::new();
73:             for cle in value.cles.cles_chiffrees {
74:                 cles.insert(cle.fingerprint, cle.cle_chiffree);
75:             }
76:             let key_information = KeyInformation { cles: Some(cles), signature: None };
77:             Some(key_information)
78:         } else {
79:             None
80:         };
81: 
82:         Ok(Self {
83:             ciphertext_base64,
84:             cle_id: None,
85:             compression: value.compression,
86:             cle,
87:             format: value.cles.format.clone(),
88:             nonce: value.cles.nonce,
89:             verification: Some(value.hachage_bytes),
90:         })
91:     }
92: }
93: 
94: impl<'a> TryInto<DechiffrageInterMillegrille<'a>> for &'a EncryptedDocument {
95: 
96:     type Error = Error;
97: 
98:     fn try_into(self) -> Result<DechiffrageInterMillegrille<'a>, Error> {
99: 
100:         let cles = match &self.cle {
101:             Some(inner) => {
102:                 match &inner.cles {
103:                     Some(inner) => {
104:                         let mut cles = FnvIndexMap::new();
105:                         for (cle, value) in inner {
106:                             if let Err(_) = cles.insert(cle.as_str(), value.as_str()) {
107:                                 Err(Error::Str("try_into Erreur TryInto<DechiffrageInterMillegrille>"))?
108:                             }
109:                         }
110:                         Some(cles)
111:                     },
112:                     None => None
113:                 }
114:             },
115:             None => None
116:         };
117: 
118:         Ok(DechiffrageInterMillegrille {
119:             cle_id: match &self.cle_id { Some(inner) => Some(inner.as_str()), None => None },
120:             cles,
121:             compression: match &self.compression { Some(inner) => Some(inner.as_str()), None => None },
122:             format: (&self.format).into(),
123:             hachage: None,
124:             header: None,
125:             nonce: match &self.nonce { Some(inner) => Some(inner.as_str()), None => None },
126:             signature: match &self.cle { Some(inner) => inner.signature.clone(), None => None },
127:             verification: match &self.verification { Some(inner) => Some(inner.as_str()), None => None },
128:         })
129:     }
130: }
131: 
132: #[cfg(test)]
133: mod chiffrage_mgs4_tests {
134:     use std::str::from_utf8;
135:     use super::*;
136:     use tracing::info;
137:     use crate::chiffrage_cles::Cipher;
138:     use crate::chiffrage_mgs4::CipherMgs4;
139: 
140:     const CONTENU_A_CHIFFRER: &str = "Du contenu a chiffrer";
141: 
142: 
143:     fn test_chiffrer_dechiffrer() {
144:         let cipher = CipherMgs4::new().unwrap();
145:         let chiffre = cipher.to_vec(CONTENU_A_CHIFFRER.as_bytes()).unwrap();
146:         info!("Ciphertext taille {}\n{}", chiffre.ciphertext.len(), base64.encode(&chiffre.ciphertext));
147:         let cle_secrete = chiffre.cles.cle_secrete.clone();
148:         let encrypted_doc = EncryptedDocument::try_from(chiffre).expect("encrypted document");
149:         info!("Encrypted document: {:?}", encrypted_doc);
150:         let resultat = encrypted_doc.decrypt_with_secret(&cle_secrete).expect("decrypt_with_secret");
151:         let resultat_str = from_utf8(resultat.as_slice()).unwrap();
152:         info!("Decrypted content: {}", resultat_str);
153:         assert_eq!(CONTENU_A_CHIFFRER, resultat_str);
154:     }
155: 
156: 
157:     fn test_chiffrer_dechiffrer_gz() {
158:         let cipher = CipherMgs4::new().unwrap();
159:         let chiffre = cipher.to_gz_vec(CONTENU_A_CHIFFRER.as_bytes()).unwrap();
160:         info!("Ciphertext taille {}\n{}", chiffre.ciphertext.len(), base64.encode(&chiffre.ciphertext));
161:         let cle_secrete = chiffre.cles.cle_secrete.clone();
162:         let encrypted_doc = EncryptedDocument::try_from(chiffre).expect("encrypted document");
163:         info!("Encrypted document: {:?}", encrypted_doc);
164:         let resultat = encrypted_doc.decrypt_with_secret(&cle_secrete).expect("decrypt_with_secret");
165:         let resultat_str = from_utf8(resultat.as_slice()).unwrap();
166:         info!("Decrypted content: {}", resultat_str);
167:         assert_eq!(CONTENU_A_CHIFFRER, resultat_str);
168:     }
169: 
170: 
171:     fn test_chiffrer_dechiffrer_deflate() {
172:         let cipher = CipherMgs4::new().unwrap();
173:         let chiffre = cipher.to_deflate_vec(CONTENU_A_CHIFFRER.as_bytes()).unwrap();
174:         info!("Ciphertext taille {}\n{}", chiffre.ciphertext.len(), base64.encode(&chiffre.ciphertext));
175:         let cle_secrete = chiffre.cles.cle_secrete.clone();
176:         let encrypted_doc = EncryptedDocument::try_from(chiffre).expect("encrypted document");
177:         info!("Encrypted document: {:?}", encrypted_doc);
178:         let resultat = encrypted_doc.decrypt_with_secret(&cle_secrete).expect("decrypt_with_secret");
179:         let resultat_str = from_utf8(resultat.as_slice()).unwrap();
180:         info!("Decrypted content: {}", resultat_str);
181:         assert_eq!(CONTENU_A_CHIFFRER, resultat_str);
182:     }
183: }

(End of file - total 183 lines)
</content>
```

---

## Assistant (Plan · local: llama.cpp local model · 175.4s)

_Thinking:_

Now let me read a few more files to complete the security assessment - the hashing module, the x509 module, and the key handling files.

Let me read the remaining critical files for the assessment.

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/hachages.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/hachages.rs</path>
<type>file</type>
<content>
1: use blake2::{Blake2s256, Blake2b512, Digest};
2: use sha2::{Sha256, Sha512};
3: #[cfg(feature = "optional-defaults")]
4: use multihash::Multihash;
5: 
6: use crate::error::Error;
7: 
8: const SHA2_256: u16 = 0x12;
9: const SHA2_512: u16 = 0x13;
10: const BLAKE2B_512: u16 = 0xb240;
11: const BLAKE2S_256: u16 = 0xb260;
12: 
13: 
14: pub enum HachageCode {
15:     Sha2_256 = SHA2_256 as isize,
16:     Sha2_512 = SHA2_512 as isize,
17:     Blake2s256 = BLAKE2S_256 as isize,
18:     Blake2b512 = BLAKE2B_512 as isize,
19: }
20: 
21: // fn hachagecode_value(code: HachageCode) -> u16 {
22: //     match code {
23: //         HachageCode::Sha2_256 => SHA2_256,
24: //         HachageCode::Sha2_512 => SHA2_512,
25: //         HachageCode::Blake2s256 => BLAKE2S_256,
26: //         HachageCode::Blake2b512 => BLAKE2B_512
27: //     }
28: // }
29: 
30: // pub fn hacher_serializable<S>(s: &S) -> Result<String, Box<dyn Error>>
31: //     where S: Serialize
32: // {
33: //     let value = serde_json::to_value(s)?;
34: //     let ser_bytes = serde_json::to_vec(&value)?;
35: //     Ok(hacher_bytes(ser_bytes.as_slice(), Some(Code::Blake2b512), Some(Base::Base64)))
36: // }
37: 
38: // pub fn hacher_bytes(contenu: &[u8], code: Option<Code>, base: Option<Base>) -> String {
39: //     let digester: Code;
40: //     match code {
41: //         Some(inner) => digester = inner,
42: //         None => digester = Code::Blake2b512,
43: //     }
44: //
45: //     // Digest direct (une passe)
46: //     let mh_digest = digester.digest(contenu);
47: //     let mh_bytes = mh_digest.to_bytes();
48: //
49: //     let base_mb: Base;
50: //     match base {
51: //         Some(inner) => base_mb = inner,
52: //         None => base_mb = Base::Base64,
53: //     }
54: //     let valeur_hachee = encode(base_mb, mh_bytes);
55: //
56: //     valeur_hachee
57: // }
58: 
59: #[cfg(feature = "alloc")]
60: pub trait HachageMultihash {
61:     fn finalize_mh<B>(self, base: B) -> Result<String, Error>
62:         where B: Into<Option<multibase::Base>>;
63: }
64: 
65: pub fn hacher_bytes_into<T>(contenu: &[u8], code: T, output: &mut [u8])
66:     where T: Into<Option<HachageCode>>
67: {
68:     let code = code.into().unwrap_or_else(|| HachageCode::Blake2b512);
69:     match code {
70:         HachageCode::Sha2_256 => {
71:             let mut hacheur = HacheurSha2_256::new();
72:             hacheur.update(contenu);
73:             hacheur.finalize_into(output);
74:         },
75:         HachageCode::Sha2_512 =>  {
76:             let mut hacheur = HacheurSha2_512::new();
77:             hacheur.update(contenu);
78:             hacheur.finalize_into(output);
79:         },
80:         HachageCode::Blake2s256 => {
81:             let mut hacheur = HacheurBlake2s256::new();
82:             hacheur.update(contenu);
83:             hacheur.finalize_into(output);
84:         },
85:         HachageCode::Blake2b512 => {
86:             let mut hacheur = HacheurBlake2b512::new();
87:             hacheur.update(contenu);
88:             hacheur.finalize_into(output);
89:         }
90:     };
91: }
92: 
93: #[cfg(feature = "std")]
94: pub fn hacher_bytes<T>(contenu: &[u8], code: T) -> Vec<u8>
95:     where T: Into<Option<HachageCode>>
96: {
97:     let code = code.into().unwrap_or_else(|| HachageCode::Blake2b512);
98:     let mut output = [0u8; 64];
99:     match code {
100:         HachageCode::Blake2s256 => {
101:             hacher_bytes_into(contenu, code, &mut output[0..32]);
102:             output[0..32].to_vec()
103:         },
104:         HachageCode::Blake2b512 =>  {
105:             hacher_bytes_into(contenu, code, &mut output);
106:             output.to_vec()
107:         }
108:         HachageCode::Sha2_256 => {
109:             hacher_bytes_into(contenu, code, &mut output[0..32]);
110:             output[0..32].to_vec()
111:         },
112:         HachageCode::Sha2_512 => {
113:             hacher_bytes_into(contenu, code, &mut output);
114:             output.to_vec()
115:         },
116:     }
117: }
118: 
119: pub trait HacheurInterne<const B: usize>: Send {
120:     fn new() -> Self where Self: Sized;
121:     fn update(&mut self, data: &[u8]);
122:     fn finalize_into(self, output: &mut [u8]);
123:     fn finalize(self) -> [u8; B];
124: }
125: 
126: pub struct HacheurBlake2b512 { hacheur: Blake2b512 }
127: impl HacheurInterne<64> for HacheurBlake2b512 {
128:     fn new() -> Self { HacheurBlake2b512{hacheur: Blake2b512::default()} }
129:     fn update(&mut self, data: &[u8]) { self.hacheur.update(data) }
130:     fn finalize_into(self, output: &mut [u8]) {
131:         let mut output_hachage = [0u8; 64];
132:         self.hacheur.finalize_into((&mut output_hachage).into());
133:         output.copy_from_slice(&output_hachage[..]);
134:     }
135:     fn finalize(self) -> [u8; 64] {
136:         let mut output_hachage = [0u8; 64];
137:         self.hacheur.finalize_into((&mut output_hachage).into());
138:         output_hachage
139:     }
140: }
141: 
142: #[cfg(feature = "optional-defaults")]
143: impl HachageMultihash for HacheurBlake2b512 {
144:     fn finalize_mh<B>(self, base: B) -> Result<String, Error>
145:         where B: Into<Option<multibase::Base>>
146:     {
147:         let base = base.into();
148:         let base = base.unwrap_or_else(|| multibase::Base::Base64);
149:         let output_hachage = self.finalize();
150:         let mh: Multihash<68> = Multihash::wrap(BLAKE2B_512 as u64, &output_hachage)?;
151:         Ok(multibase::encode(base, mh.to_bytes()))
152:     }
153: }
154: 
155: pub struct HacheurBlake2s256 { hacheur: Blake2s256 }
156: impl HacheurInterne<32> for HacheurBlake2s256 {
157:     fn new() -> Self { HacheurBlake2s256 {hacheur: Blake2s256::default()} }
158:     fn update(&mut self, data: &[u8]) { self.hacheur.update(data) }
159:     fn finalize_into(self, output: &mut [u8]) {
160:         let mut output_hachage = [0u8; 32];
161:         self.hacheur.finalize_into((&mut output_hachage).into());
162:         output.copy_from_slice(&output_hachage[..]);
163:     }
164:     fn finalize(self) -> [u8; 32] {
165:         let mut output_hachage = [0u8; 32];
166:         self.hacheur.finalize_into((&mut output_hachage).into());
167:         output_hachage
168:     }
169: }
170: 
171: pub struct HacheurSha2_256 { hacheur: Sha256 }
172: impl HacheurInterne<32> for HacheurSha2_256 {
173:     fn new() -> Self { HacheurSha2_256 {hacheur: Sha256::default()} }
174:     fn update(&mut self, data: &[u8]) { self.hacheur.update(data) }
175:     fn finalize_into(self, output: &mut [u8]) {
176:         let mut output_hachage = [0u8; 32];
177:         self.hacheur.finalize_into((&mut output_hachage).into());
178:         output.copy_from_slice(&output_hachage[..]);
179:     }
180:     fn finalize(self) -> [u8; 32] {
181:         let mut output_hachage = [0u8; 32];
182:         self.hacheur.finalize_into((&mut output_hachage).into());
183:         output_hachage
184:     }
185: }
186: 
187: pub struct HacheurSha2_512 { hacheur: Sha512 }
188: impl HacheurInterne<64> for HacheurSha2_512 {
189:     fn new() -> Self { HacheurSha2_512 {hacheur: Sha512::default()} }
190:     fn update(&mut self, data: &[u8]) { self.hacheur.update(data) }
191:     fn finalize_into(self, output: &mut [u8]) {
192:         let mut output_hachage = [0u8; 64];
193:         self.hacheur.finalize_into((&mut output_hachage).into());
194:         output.copy_from_slice(&output_hachage[..]);
195:     }
196:     fn finalize(self) -> [u8; 64] {
197:         let mut output_hachage = [0u8; 64];
198:         self.hacheur.finalize_into((&mut output_hachage).into());
199:         output_hachage
200:     }
201: }
202: 
203: #[cfg(test)]
204: mod hachage_tests {
205:     use core::str::from_utf8;
206:     use super::*;
207: 
208:     use hex;
209: 
210: 
211:     #[cfg(feature = "optional-defaults")]
212:     fn hacheur_blake2b() {
213:         let data = b"Test Data";
214:         let hachage = hacher_bytes(&data[..], HachageCode::Blake2b512);
215:         let hex_hachage = hex::encode(hachage);
216:         assert_eq!("dc0cf45e507173abe4c7169e7786e9fbfd7cbaefdc192e924139fb34632a6c12c904c7caa3e7f51e842dcd1a4addf767e95d883b55efe33c9e47d185b95f2374", hex_hachage);
217:     }
218: 
219: 
220:     fn hacheur_blake2b_into() {
221:         let data = b"Test Data2";
222:         let mut hachage = [0u8; 64];  // 64 bytes Blake2b
223:         hacher_bytes_into(&data[..], HachageCode::Blake2b512, &mut hachage);
224:         let mut buf_hachage = [0u8; 128];
225:         hex::encode_to_slice(hachage, &mut buf_hachage).unwrap();
226:         let hex_hachage = from_utf8(&buf_hachage).unwrap();
227:         assert_eq!("d63640c6f5533be864dfe4aab925045a26b36cf55d0c1c8427bdc7e31413c5a59ef7ba751d7de85530c23163e811cc13af442fc3d6f8cbd4b2fb42a02132760c", hex_hachage);
228:     }
229: 
230: 
231:     #[cfg(feature = "std")]
232:     fn hacheur_blake2s() {
233:         let data = b"Test Data3";
234:         let hachage = hacher_bytes(&data[..], HachageCode::Blake2s256);
235:         let mut buf_hachage = [0u8; 64];
236:         hex::encode_to_slice(hachage, &mut buf_hachage).unwrap();
237:         let hex_hachage = from_utf8(&buf_hachage).unwrap();
238:         assert_eq!("65312b4006f89ea5a0d9e8fe41952685fa80504ab2eeb334fa92a4a7d479e93c", hex_hachage);
239:     }
240: 
241: 
242:     fn hacheur_blake2s_into() {
243:         let data = b"Test Data4";
244:         let mut hachage = [0u8; 32];  // 32 bytes Blake2s
245:         hacher_bytes_into(&data[..], HachageCode::Blake2s256, &mut hachage);
246:         let mut buf_hachage = [0u8; 64];
247:         hex::encode_to_slice(hachage, &mut buf_hachage).unwrap();
248:         let hex_hachage = from_utf8(&buf_hachage).unwrap();
249:         assert_eq!("a85426ed4c67864062f314df7a9212bf7b72033ed06c24a4c475e90bc90fd533", hex_hachage);
250:     }
251: 
252: 
253:     #[cfg(feature = "std")]
254:     fn hacheur_sha2_256() {
255:         let data = b"Test Data5";
256:         let hachage = hacher_bytes(&data[..], HachageCode::Sha2_256);
257:         let mut buf_hachage = [0u8; 64];
258:         hex::encode_to_slice(hachage, &mut buf_hachage).unwrap();
259:         let hex_hachage = from_utf8(&buf_hachage).unwrap();
260:         assert_eq!("b966de3a9f0f40876ff8873bdbdf76d7d67a24453e7dd353cfd4ff9e7805adaa", hex_hachage);
261:     }
262: 
263: 
264:     fn hacheur_sha2_256_into() {
265:         let data = b"Test Data5";
266:         let mut hachage = [0u8; 32];  // 32 bytes Sha2_256
267:         hacher_bytes_into(&data[..], HachageCode::Sha2_256, &mut hachage);
268:         let mut buf_hachage = [0u8; 64];
269:         hex::encode_to_slice(hachage, &mut buf_hachage).unwrap();
270:         let hex_hachage = from_utf8(&buf_hachage).unwrap();
271:         assert_eq!("b966de3a9f0f40876ff8873bdbdf76d7d67a24453e7dd353cfd4ff9e7805adaa", hex_hachage);
272:     }
273: 
274: 
275:     #[cfg(feature = "optional-defaults")]
276:     fn hacheur_sha2_512() {
277:         let data = b"Test Data6";
278:         let hachage = hacher_bytes(&data[..], HachageCode::Sha2_512);
279:         let hex_hachage = hex::encode(hachage);
280:         assert_eq!("c44c1fa41850d7cff60cf097da10145a0a757c32c2fcd3737f3e7d69413cd5315680a1122b1c52095973afbf6d6531954f2341b5c1e0aec7b5c5a408b080c0e0", hex_hachage);
281:     }
282: 
283: 
284:     fn hacheur_sha2_512_into() {
285:         let data = b"Test Data6";
286:         let mut hachage = [0u8; 64];  // 64 bytes Sha2_512
287:         hacher_bytes_into(&data[..], HachageCode::Sha2_512, &mut hachage);
288:         let mut buf_hachage = [0u8; 128];
289:         hex::encode_to_slice(hachage, &mut buf_hachage).unwrap();
290:         let hex_hachage = from_utf8(&buf_hachage).unwrap();
291:         assert_eq!("c44c1fa41850d7cff60cf097da10145a0a757c32c2fcd3737f3e7d69413cd5315680a1122b1c52095973afbf6d6531954f2341b5c1e0aec7b5c5a408b080c0e0", hex_hachage);
292:     }
293: 
294: }

(End of file - total 294 lines)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x509.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/x509.rs</path>
<type>file</type>
<content>
1: use std::collections::HashMap;
2: use std::fmt::{Debug, Formatter};
3: use std::fs::{read, read_to_string};
4: use std::ops::Deref;
5: use std::path::{Path, PathBuf};
6: use std::sync::Arc;
7: 
8: use crate::error::Error;
9: use blake2::{Blake2s256, Digest};
10: use chrono::{DateTime, prelude::*};
11: use ed25519_dalek::{SecretKey, SigningKey};
12: use tracing::debug;
13: use multibase::{Base, encode};
14: use multihash::Multihash;
15: use openssl::asn1::Asn1TimeRef;
16: use openssl::error::ErrorStack;
17: use openssl::nid::Nid;
18: use openssl::pkey::{PKey, Private, Public};
19: use openssl::stack::Stack;
20: use openssl::x509::{X509, X509Ref, X509Req, X509ReqRef};
21: use x509_parser::parse_x509_certificate;
22: 
23: use crate::hachages::HachageCode;
24: use crate::securite::Securite;
25: 
26: // OID des extensions x509v3 de MilleGrille
27: const OID_EXCHANGES: &str = "1.2.3.4.0";
28: const OID_ROLES: &str = "1.2.3.4.1";
29: const OID_DOMAINES: &str = "1.2.3.4.2";
30: const OID_USERID: &str = "1.2.3.4.3";
31: const OID_DELEGATION_GLOBALE: &str = "1.2.3.4.4";
32: const OID_DELEGATION_DOMAINES: &str = "1.2.3.4.5";
33: 
34: #[inline]
35: pub fn charger_csr(pem: &str) -> Result<X509Req, ErrorStack> {
36:     X509Req::from_pem(pem.as_bytes())
37: }
38: 
39: pub fn csr_calculer_fingerprintpk(pem: &str) -> Result<String, Error> {
40:     let csr_parsed = X509Req::from_pem(pem.as_bytes())?;
41:     let cle_publique = csr_parsed.public_key()?.raw_public_key()?;
42:     Ok(hex::encode(cle_publique))
43: }
44: 
45: pub fn charger_chaine(pem: &str) -> Result<Vec<X509>, ErrorStack> {
46:     let stack = X509::stack_from_pem(pem.as_bytes());
47:     stack
48: }
49: 
50: pub fn calculer_fingerprint(cert: &X509) -> Result<String, Error> {
51:     // refact 2023.5.0 - le fingerprint (pubkey) correspond a la cle publique
52:     // note : risque de poisoning si cle privee est reutilisee dans plusieurs certificats
53:     let pk = cert.public_key()?;
54:     calculer_fingerprint_pk(&pk)
55: }
56: 
57: pub fn calculer_fingerprint_pk(pk: &PKey<Public>) -> Result<String, Error> {
58:     let cle_publique = match pk.raw_public_key() {
59:         Ok(inner) => inner,
60:         Err(e) => Err(e)?
61:     };
62:     let cle_hex = hex::encode(cle_publique);
63:     Ok(cle_hex)
64: }
65: 
66: pub fn calculer_idmg(cert: &X509) -> Result<String, Error> {
67:     calculer_idmg_ref(cert.deref())
68: }
69: 
70: pub fn calculer_idmg_ref(cert: &X509Ref) -> Result<String, Error> {
71:     let fingerprint = {
72:         let der = cert.to_der()?;
73:         let mut hasher = Blake2s256::new();
74:         hasher.update(der);
75:         hasher.finalize()
76:     };
77: 
78:     // Multihash
79:     let mh: Multihash<32> = Multihash::wrap(HachageCode::Blake2s256 as u64, fingerprint.as_ref()).unwrap();
80:     let mh_bytes: Vec<u8> = mh.to_bytes();
81: 
82:     // Preparation slice du IDMG, 41 bytes
83:     let mut idmg_slice: [u8; 41] = [0; 41];
84: 
85:     // Version
86:     idmg_slice[0] = 0x2;
87: 
88:     // SHA-256
89:     idmg_slice[5..41].clone_from_slice(mh_bytes.as_slice());
90: 
91:     // Date expiration ( ceil(epoch sec/1000) )
92:     let not_after: &Asn1TimeRef = cert.not_after();
93:     let date_parsed = match EnveloppeCertificat::formatter_date_epoch(not_after) {
94:         Ok(inner) => inner,
95:         Err(e) => Err(Error::String(format!("Erreur parsing date expiration pour calculer_idmg : {:?}", e)))?
96:     };
97: 
98:     // Calculer expiration avec ceil(epoch / 1000), permet de reduire la date a u32.
99:     let epoch_ts: f64 = date_parsed.timestamp() as f64;
100:     let epoch_ts: u32 = (epoch_ts / 1000.0).ceil() as u32;
101: 
102:     idmg_slice[1..5].clone_from_slice(&epoch_ts.to_le_bytes());
103: 
104:     let val: String = encode(Base::Base58Btc, idmg_slice);
105: 
106:     Ok(val)
107: }
108: 
109: #[derive(Clone)]
110: pub struct EnveloppeCertificat {
111:     pub certificat: X509,
112:     pub chaine: Vec<X509>,
113:     pub millegrille: Option<X509>,
114: }
115: 
116: impl EnveloppeCertificat {
117: 
118:     pub fn fingerprint(&self) -> Result<String, Error> {
119:         self.fingerprint_pk()
120:     }
121: 
122:     pub fn pubkey(&self) -> Result<Vec<u8>, Error> {
123:         let pk: PKey<Public> = self.certificat.public_key().unwrap();
124:         Ok(pk.raw_public_key()?)
125:     }
126: 
127:     pub fn not_valid_before(&self) -> Result<DateTime<Utc>, Error> {
128:         let not_before: &Asn1TimeRef = self.certificat.not_before();
129:         match EnveloppeCertificat::formatter_date_epoch(not_before) {
130:             Ok(date) => Ok(date),
131:             Err(e) => Err(Error::String(format!("Parsing erreur certificat not_valid_before : {:?}", e)))
132:         }
133:     }
134: 
135:     pub fn not_valid_after(&self) -> Result<DateTime<Utc>, Error> {
136:         let not_after: &Asn1TimeRef = self.certificat.not_after();
137:         match EnveloppeCertificat::formatter_date_epoch(not_after) {
138:             Ok(date) => Ok(date),
139:             Err(e) => Err(Error::String(format!("Parsing erreur certificat not_valid_after : {:?}", e)))
140:         }
141:     }
142: 
143:     pub fn idmg(&self) -> Result<String, Error> {
144:         let certificat = &self.certificat;
145:         let subject_name = certificat.subject_name();
146:         for entry in subject_name.entries_by_nid(Nid::ORGANIZATIONNAME) {
147:             let data = entry.data().as_slice().to_vec();
148:             return match String::from_utf8(data) {
149:                 Ok(inner) => Ok(inner),
150:                 Err(e) => Err(Error::String(format!("Erreur chargement IDMG : {:?}", e)))
151:             }
152:         }
153:         Err(Error::Str("IDMG non present sur certificat (OrganizationName)"))
154:     }
155: 
156:     /// Calcule le idmg pour ce certificat
157:     pub fn calculer_idmg(&self) -> Result<String, Error> {
158:         if self.est_ca()? {
159:             calculer_idmg(&self.certificat)
160:         } else {
161:             self.idmg()
162:         }
163:     }
164: 
165:     pub fn subject(&self) -> Result<HashMap<String, String>, Error> {
166:         let certificat = &self.certificat;
167:         let subject_name = certificat.subject_name();
168: 
169:         let mut resultat = HashMap::new();
170:         for entry in subject_name.entries() {
171:             let cle: &str = entry.object().nid().long_name()?;
172:             let data = entry.data().as_slice().to_vec();
173:             let valeur = String::from_utf8(data).expect("Erreur chargement IDMG");
174:             resultat.insert(cle.to_string(), valeur);
175:         }
176: 
177:         Ok(resultat)
178:     }
179: 
180:     pub fn get_common_name(&self) -> Result<String, Error> {
181:         let subject = self.subject()?;
182:         match subject.get("commonName") {
183:             Some(cn) => Ok(cn.to_owned()),
184:             None => Err(Error::Str("certificats.EnveloppeCertificat.get_common_name : commonName absent du subject"))
185:         }
186:     }
187: 
188:     pub fn issuer(&self) -> Result<HashMap<String, String>, Error> {
189:         let certificat = &self.certificat;
190:         let subject_name = certificat.issuer_name();
191: 
192:         let mut resultat = HashMap::new();
193:         for entry in subject_name.entries() {
194:             // debug!("Entry : {:?}", entry);
195:             let cle: &str = entry.object().nid().long_name()?;
196:             let data = entry.data().as_slice().to_vec();
197:             let valeur = String::from_utf8(data).expect("Erreur chargement IDMG");
198:             resultat.insert(cle.to_string(), valeur);
199:         }
200: 
201:         Ok(resultat)
202:     }
203: 
204:     pub fn est_ca(&self) -> Result<bool, Error> {
205:         let subject = self.subject()?;
206:         let issuer = self.issuer()?;
207:         Ok(subject == issuer)
208:     }
209: 
210:     pub fn formatter_date_epoch(date: &Asn1TimeRef) -> Result<DateTime<Utc>, Error> {
211:         let date_string = date.to_string();
212:         // debug!("formatter_date_epoch Date string : {}", date_string);
213:         if date_string.contains("GMT") {
214:             let date_parsed = NaiveDateTime::parse_from_str(
215:                 date_string.as_str(), "%b %d %T %Y GMT")
216:                 .map_err(|e| Error::String(format!("ParseError {:?}", e)))?
217:                 .and_local_timezone(Utc).unwrap();
218:             Ok(date_parsed)
219:         } else {
220:             Err(Error::Str("Format de date non supporte - doit etre GMT"))?
221:         }
222:     }
223: 
224:     pub fn fingerprint_pk(&self) -> Result<String, Error> {
225:         let pk = self.certificat.public_key()?;
226:         calculer_fingerprint_pk(&pk)
227:     }
228: 
229:     pub fn publickey_bytes(&self) -> Result<String, Error> {
230:         let pk = self.certificat.public_key()?;
231:         let b = pk.raw_public_key()?;
232:         Ok(multibase::encode(Base::Base64, b))
233:     }
234: 
235:     pub fn extensions(&self) -> Result<ExtensionsMilleGrille, Error> {
236:         match self.certificat.to_der() {
237:             Ok(inner) => parse_x509(inner.as_slice()),
238:             Err(e) => Err(Error::String(format!("EnveloppeCertificat::extensions Erreur {:?}", e)))
239:         }
240:     }
241: 
242:     pub fn ca_pem(&self) -> Result<Option<String>, Error> {
243:         match &self.millegrille {
244:             Some(inner) => {
245:                 let resultat = String::from_utf8(inner.to_pem()?)?;
246:                 Ok(Some(resultat))
247:             },
248:             None => Ok(None)
249:         }
250:     }
251: 
252:     pub fn chaine_pem(&self) -> Result<Vec<String>, Error> {
253:         let mut vec = Vec::with_capacity(4);
254:         for c in &self.chaine {
255:             vec.push(String::from_utf8(c.to_pem()?)?);
256:         }
257:         Ok(vec)
258:     }
259: 
260:     pub fn intermediaire_stack(&self) -> Result<Stack<X509>, Error> {
261:         let mut intermediaire: Stack<X509> = match Stack::new() {
262:             Ok(inner) => inner,
263:             Err(e) => Err(Error::Openssl(e))?
264:         };
265: 
266:         // Generer chaine intermediaire - skip cert[0] (leaf)
267:         for cert in &self.chaine[1..] {
268:             if let Err(e) = intermediaire.push(cert.to_owned()) {
269:                 Err(Error::Openssl(e))?
270:             }
271:         }
272: 
273:         Ok(intermediaire)
274:     }
275: 
276:     pub fn chaine_fingerprint_pem(&self) -> Result<Vec<FingerprintPem>, Error> {
277:         let mut vec = Vec::with_capacity(4);
278:         for c in &self.chaine {
279:             let fingerprint = calculer_fingerprint(c)?;
280:             let pem = String::from_utf8(c.to_pem()?)?;
281:             vec.push(FingerprintPem { fingerprint, pem, cert_millegrille: false } )
282:         }
283:         Ok(vec)
284:     }
285: 
286:     pub fn from_file(cert: &Path) -> Result<Self, Error> {
287:         let chaine_pem_string = match read_to_string(cert) {
288:             Ok(inner) => inner,
289:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_files Erreur read_to_string cert : {:?}", e)))?
290:         };
291:         Ok(EnveloppeCertificat::try_from(chaine_pem_string.as_str())?)
292:     }
293: }
294: 
295: impl TryFrom<&str> for EnveloppeCertificat {
296:     type Error = String;
297: 
298:     fn try_from<'a>(value: &str) -> Result<Self, Self::Error> {
299:         let pem = value.into();
300:         let chaine = match charger_chaine(pem) {
301:             Ok(inner) => inner,
302:             Err(e) => Err(format!("EnveloppeCertificat::try_from PEM invalide : {:?}", e))?
303:         };
304:         let certificat = match chaine.get(0) {
305:             Some(inner) => inner.to_owned(),
306:             None => Err(String::from("EnveloppeCertificat::try_from Erreur aucuns certificats"))?
307:         };
308: 
309:         Ok(Self {certificat, chaine, millegrille: None})
310:     }
311: }
312: 
313: impl Debug for EnveloppeCertificat {
314:     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
315:         match self.fingerprint_pk() {
316:             Ok(inner) => write!(f, "Certificat pk:{}", inner),
317:             Err(_) => write!(f, "Enveloppe certificat (no fingerprint)")
318:         }
319:     }
320: }
321: 
322: /// Enveloppe avec cle pour cle et certificat combine
323: #[derive(Clone)]
324: pub struct EnveloppePrivee {
325:     pub enveloppe_pub: Arc<EnveloppeCertificat>,
326:     pub enveloppe_ca: Arc<EnveloppeCertificat>,
327:     pub cle_privee: PKey<Private>,
328:     pub chaine_pem: Vec<String>,
329:     pub ca_pem: String,
330:     pub cle_privee_pem: String,
331: }
332: 
333: impl EnveloppePrivee {
334: 
335:     pub fn new(
336:         enveloppe_pub: EnveloppeCertificat,
337:         enveloppe_ca: EnveloppeCertificat,
338:         cle_privee: PKey<Private>,
339:         chaine_pem: Vec<String>,
340:         ca_pem: String,
341:         cle_privee_pem: String,
342:     ) -> Self {
343:         Self {
344:             enveloppe_pub: Arc::new(enveloppe_pub),
345:             enveloppe_ca: Arc::new(enveloppe_ca),
346:             cle_privee, chaine_pem, ca_pem, cle_privee_pem
347:         }
348:     }
349: 
350:     pub fn from_str<C,K,A>(cert: C, key: K, ca: A) -> Result<Self, Error>
351:         where C: AsRef<str>, K: ToString, A: ToString
352:     {
353:         let cert = cert.as_ref();
354:         let key = key.to_string();
355:         let ca = ca.to_string();
356: 
357:         debug!("EnveloppePrivee.from_str cert\n{}\nca\n{}", cert, ca);
358: 
359:         let enveloppe_pub = match EnveloppeCertificat::try_from(cert) {
360:             Ok(inner) => inner,
361:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_str Erreur try_from cert : {:?}", e)))?
362:         };
363:         let cle_privee: PKey<Private> = match PKey::private_key_from_pem(key.as_bytes()) {
364:             Ok(inner) => inner,
365:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_str Erreur try_from cert : {:?}", e)))?
366:         };
367:         let enveloppe_ca = match EnveloppeCertificat::try_from(ca.as_str()) {
368:             Ok(inner) => inner,
369:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_str Erreur try_from ca : {:?}", e)))?
370:         };
371: 
372:         let chaine_pem = enveloppe_pub.chaine_pem()?;
373:         let enveloppe = EnveloppePrivee {
374:             enveloppe_pub: Arc::new(enveloppe_pub),
375:             enveloppe_ca: Arc::new(enveloppe_ca),
376:             cle_privee, chaine_pem, ca_pem: ca, cle_privee_pem: key
377:         };
378: 
379:         // Verifier que le CA, cert et cle privee correspondent. Lance une Err au besoin.
380:         enveloppe.verifier_correspondance()?;
381: 
382:         Ok(enveloppe)
383:     }
384: 
385:     pub fn from_files(cert: &PathBuf, key: &PathBuf, ca: &PathBuf) -> Result<Self, Error> {
386:         let chaine_pem_string = match read_to_string(cert) {
387:             Ok(inner) => inner,
388:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_files Erreur read_to_string cert : {:?}", e)))?
389:         };
390:         let cle_privee_pem = match read_to_string(key) {
391:             Ok(inner) => inner,
392:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_files Erreur read_to_string key : {:?}", e)))?
393:         };
394:         let ca_pem = match read_to_string(ca) {
395:             Ok(inner) => inner,
396:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_files Erreur read_to_string ca : {:?}", e)))?
397:         };
398:         EnveloppePrivee::from_str(chaine_pem_string, cle_privee_pem, ca_pem)
399:     }
400: 
401:     pub fn from_str_combined<K, A>(key_cert: K, ca: A) -> Result<Self, Error>
402:     where
403:         K: AsRef<str>,
404:         A: ToString,
405:     {
406:         let key_cert_str = key_cert.as_ref();
407:         let ca_str = ca.to_string();
408: 
409:         debug!("EnveloppePrivee.from_str_combined key_cert\nca\n{}", ca_str);
410: 
411:         let enveloppe_pub = match EnveloppeCertificat::try_from(key_cert_str) {
412:             Ok(inner) => inner,
413:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_str_combined Erreur try_from cert : {:?}", e)))?
414:         };
415:         let cle_privee: PKey<Private> = match PKey::private_key_from_pem(key_cert_str.as_bytes()) {
416:             Ok(inner) => inner,
417:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_str_combined Erreur try_from key : {:?}", e)))?
418:         };
419:         let enveloppe_ca = match EnveloppeCertificat::try_from(ca_str.as_str()) {
420:             Ok(inner) => inner,
421:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_str_combined Erreur try_from ca : {:?}", e)))?
422:         };
423: 
424:         let chaine_pem = enveloppe_pub.chaine_pem()?;
425:         let enveloppe = EnveloppePrivee {
426:             enveloppe_pub: Arc::new(enveloppe_pub),
427:             enveloppe_ca: Arc::new(enveloppe_ca),
428:             cle_privee,
429:             chaine_pem,
430:             ca_pem: ca_str,
431:             cle_privee_pem: key_cert_str.to_string(),
432:         };
433: 
434:         // Verifier que le CA, cert et cle privee correspondent.
435:         enveloppe.verifier_correspondance()?;
436: 
437:         Ok(enveloppe)
438:     }
439: 
440:     pub fn from_files_combined(key_cert: &PathBuf, ca: &PathBuf) -> Result<Self, Error> {
441:         let key_cert_str = match read_to_string(key_cert) {
442:             Ok(inner) => inner,
443:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_files_combined Erreur read_to_string key_cert : {:?}", e)))?
444:         };
445:         let ca_pem = match read_to_string(ca) {
446:             Ok(inner) => inner,
447:             Err(e) => Err(Error::String(format!("EnveloppePrivee from_files_combined Erreur read_to_string ca : {:?}", e)))?
448:         };
449:         EnveloppePrivee::from_str_combined(key_cert_str, ca_pem)
450:     }
451: 
452:     fn verifier_correspondance(&self) -> Result<(), Error> {
453:         // Verifier que la cle privee correspond au certificat (pubkey)
454:         let pubkey_vec = self.enveloppe_pub.pubkey()?;
455:         let private_pubkey_vec = match self.cle_privee.raw_public_key() {
456:             Ok(inner) => inner,
457:             Err(e) => Err(Error::String(format!("EnveloppeCertificat::verifier_correspondance Erreur cle privee -> public_key() {:?}", e)))?
458:         };
459: 
460:         debug!("Cle publiques cert et privkey vec\n{:?}\n{:?}", pubkey_vec, private_pubkey_vec);
461: 
462:         if pubkey_vec.as_slice() != private_pubkey_vec.as_slice() {
463:             Err(Error::Str("EnveloppeCertificat::verifier_correspondance Mismatch cle publique/privee"))?
464:         }
465: 
466:         if ! self.enveloppe_ca.est_ca()? {
467:             Err(Error::Str("Certificat CA n'est pas self-signed"))?
468:         }
469: 
470:         // Verifier que le CA correspond au certificat
471:         let idmg_cert = self.enveloppe_pub.idmg()?;
472:         let idmg_ca = self.enveloppe_ca.calculer_idmg()?;
473:         if idmg_cert != idmg_ca {
474:             Err(Error::String(format!("Mismatch IDMG CA ({}) et cert ({})", idmg_ca, idmg_cert)))?
475:         }
476: 
477:         Ok(())
478:     }
479: 
480:     pub fn fingerprint(&self) -> Result<String, Error> {
481:         let pk = self.enveloppe_pub.certificat.public_key()?;
482:         Ok(calculer_fingerprint_pk(&pk)?)
483:     }
484: 
485: }
486: 
487: impl Debug for EnveloppePrivee {
488:     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
489:         let fingerprint = self.fingerprint().unwrap_or_else(|_| String::from("N/A"));
490:         f.write_str(format!("Enveloppe privee {}", fingerprint).as_str())
491:     }
492: }
493: 
494: impl TryInto<SigningKey> for &EnveloppePrivee {
495: 
496:     type Error = Error;
497: 
498:     fn try_into<'a>(self) -> Result<SigningKey, Self::Error> {
499:         let mut cle_privee_u8 = SecretKey::default();
500:         match self.cle_privee.raw_private_key() {
501:             Ok(inner) => cle_privee_u8.copy_from_slice(inner.as_slice()),
502:             Err(e) => Err(Error::String(format!("TryInto<SigningKey> for &EnveloppePrivee Erreur raw_private_key {:?}", e)))?
503:         };
504:         Ok(SigningKey::from_bytes(&cle_privee_u8))
505:     }
506: 
507: }
508: 
509: /// Parse et retourne une map avec le subject du CSR
510: pub fn get_csr_subject(csr: &X509ReqRef) -> Result<HashMap<String, String>, String> {
511:     let subject_name = csr.subject_name();
512: 
513:     let mut resultat = HashMap::new();
514:     for entry in subject_name.entries() {
515:         let cle: String = entry.object().nid().long_name().expect("Erreur chargement Nid de subject").into();
516:         let data = entry.data().as_slice().to_vec();
517:         let valeur = String::from_utf8(data).expect("Erreur chargement IDMG");
518:         resultat.insert(cle, valeur);
519:     }
520: 
521:     Ok(resultat)
522: }
523: 
524: fn parse_x509(cert: &[u8]) -> Result<ExtensionsMilleGrille, Error> {
525:     let (_, cert_parsed) = match parse_x509_certificate(&cert) {
526:         Ok(inner) => inner,
527:         Err(e) => Err(format!("Erreur parsing X509 : {:?}", e))?
528:     };
529:     debug!("Certificat X509 parsed : {:?}", cert_parsed);
530: 
531:     let extensions = cert_parsed.extensions();
532: 
533:     let mut exchanges = None;
534:     let mut roles = None;
535:     let mut domaines = None;
536:     let mut user_id = None;
537:     let mut delegation_globale = None;
538:     let mut delegation_domaines = None;
539: 
540:     for ext in extensions {
541:         debug!("Extension ext = {:?}", ext);
542:         match ext.oid.to_id_string().as_str() {
543:             OID_EXCHANGES => { exchanges = Some(extraire_vec_strings(ext.value).expect("Erreur extraction exchanges")) },
544:             OID_ROLES => { roles = Some(extraire_vec_strings(ext.value).expect("Erreur extraction roles")) },
545:             OID_DOMAINES => { domaines = Some(extraire_vec_strings(ext.value).expect("Erreur extraction domaines")) },
546:             OID_USERID => { user_id = Some(String::from_utf8(ext.value.to_vec()).expect("Erreur extraction user_id")) },
547:             OID_DELEGATION_GLOBALE => { delegation_globale = Some(String::from_utf8(ext.value.to_vec()).expect("Erreur extraction delegation_globale")) },
548:             OID_DELEGATION_DOMAINES => { delegation_domaines = Some(extraire_vec_strings(ext.value).expect("Erreur extraction delegation_domaines")) },
549:             _ => (), // Inconnu
550:         }
551:     }
552: 
553:     Ok(ExtensionsMilleGrille {exchanges, roles, domaines, user_id, delegation_globale, delegation_domaines})
554: }
555: 
556: #[derive(Clone, Debug)]
557: pub struct ExtensionsMilleGrille {
558:     pub exchanges: Option<Vec<String>>,
559:     pub roles: Option<Vec<String>>,
560:     pub domaines: Option<Vec<String>>,
561:     pub user_id: Option<String>,
562:     pub delegation_globale: Option<String>,
563:     pub delegation_domaines: Option<Vec<String>>,
564: }
565: 
566: impl ExtensionsMilleGrille {
567:     /// Retourne le plus haut niveau de securite (echange) supporte par ce certificat
568:     pub fn exchange_top(&self) -> Result<Option<Securite>, &'static str> {
569:         match self.exchanges.as_ref() {
570:             Some(e) => {
571:                 let mut sec = Securite::L1Public;
572:                 for s in e {
573:                     if let Ok(inner_sec) = Securite::try_from(s.as_str()) {
574:                         let rk_courant = sec.clone() as isize;
575:                         let rk_inner = inner_sec.clone() as isize;
576:                         if rk_courant < rk_inner {
577:                             sec = inner_sec;
578:                         }
579:                     }
580:                 }
581: 
582:                 Ok(Some(sec))
583:             },
584:             None => Ok(None),
585:         }
586:     }
587: }
588: 
589: impl TryFrom<X509Ref> for ExtensionsMilleGrille {
590:     type Error = Error;
591: 
592:     fn try_from(value: X509Ref) -> Result<Self, Self::Error> {
593:         let cert_der = match value.to_der() {
594:             Ok(inner) => inner,
595:             Err(e) => Err(format!("TryFrom<X509Ref> Erreur {:?}", e))?
596:         };
597:         parse_x509(&cert_der)
598:     }
599: }
600: 
601: fn extraire_vec_strings(data: &[u8]) -> Result<Vec<String>, String> {
602:     let value= String::from_utf8(data.to_vec()).expect("Erreur lecture exchanges");
603:     let split = value.split(",");
604:     let mut vec = Vec::new();
605:     for v in split {
606:         vec.push(String::from(v));
607:     }
608: 
609:     Ok(vec)
610: }
611: 
612: #[derive(Clone, Debug)]
613: pub struct FingerprintPem {
614:     pub fingerprint: String,
615: 
616:     /// Chaine PEM du certificat
617:     pub pem: String,
618: 
619:     /// True si le pem represente le certificat de MilleGrille
620:     pub cert_millegrille: bool,
621: }
622: 
623: pub struct InfoIdmg {
624:     pub version: u8,
625:     pub expiration: DateTime<Utc>,
626:     pub hachage_mh: Vec<u8>,
627: }
628: 
629: pub fn lire_idmg(idmg: &str) -> Result<InfoIdmg, Error> {
630:     let val = multibase::decode(idmg)?.1;
631: 
632:     let version = val[0];
633: 
634:     match version {
635:         0x2 => {
636:             let mut val_bytes = [0u8; 4];
637:             val_bytes.copy_from_slice(&val[1..5]);
638:             let epoch_val = u32::from_le_bytes(val_bytes);
639:             // Convertir en secondes, la valeur epoch est en secondes/1000
640:             let epoch_val = epoch_val * 1_000;
641:             let epoch_ts = match DateTime::from_timestamp(epoch_val as i64, 0) {
642:                 Some(inner) => inner,
643:                 None => Err(Error::Str("lire_idmg erreur DateTime::from_timestamp"))?
644:             };
645:             let hachage_mh = val[5..].to_vec();
646:             Ok(InfoIdmg {version: 0x2, expiration: epoch_ts, hachage_mh})
647:         },
648:         _ => Err(Error::Str("Version idmg non supportee"))?
649:     }
650: }
651: 
652: pub fn parse_encrypted_private_key(pem_path: &Path, password: &str) -> Result<PKey<Private>, Error> {
653:     let pem_data = read(pem_path)?;
654:     let pkey: PKey<Private> = PKey::private_key_from_pem_passphrase(
655:         pem_data.as_slice(),
656:         password.as_bytes()
657:     )?;
658:     Ok(pkey)
659: }
660: 
661: #[cfg(test)]
662: pub mod messages_structs_tests {
663:     use super::*;
664:     use tracing::{info, error};
665: 
666:     pub const CERT_1: &str = r#"-----BEGIN CERTIFICATE-----
667: MIIClDCCAkagAwIBAgIUQuFP9EOrsQuFkWnXEH8UQNZ1EN4wBQYDK2VwMHIxLTAr
668: BgNVBAMTJGY4NjFhYWZkLTUyOTctNDA2Zi04NjE3LWY3Yjg4MDlkZDQ0ODFBMD8G
669: A1UEChM4emVZbmNScUVxWjZlVEVtVVo4d2hKRnVIRzc5NmVTdkNUV0U0TTQzMml6
670: WHJwMjJiQXR3R203SmYwHhcNMjQwMjIwMTE0NjUzWhcNMjQwMzIyMTE0NzEzWjCB
671: gTEtMCsGA1UEAwwkZjg2MWFhZmQtNTI5Ny00MDZmLTg2MTctZjdiODgwOWRkNDQ4
672: MQ0wCwYDVQQLDARjb3JlMUEwPwYDVQQKDDh6ZVluY1JxRXFaNmVURW1VWjh3aEpG
673: dUhHNzk2ZVN2Q1RXRTRNNDMyaXpYcnAyMmJBdHdHbTdKZjAqMAUGAytlcAMhANHZ
674: whRt4OWZcSSUidlxR4BQ1VvJE93uugvzxg3Vss0xo4HdMIHaMCsGBCoDBAAEIzQu
675: c2VjdXJlLDMucHJvdGVnZSwyLnByaXZlLDEucHVibGljMAwGBCoDBAEEBGNvcmUw
676: TAYEKgMEAgREQ29yZUJhY2t1cCxDb3JlQ2F0YWxvZ3VlcyxDb3JlTWFpdHJlRGVz
677: Q29tcHRlcyxDb3JlUGtpLENvcmVUb3BvbG9naWUwDwYDVR0RBAgwBoIEY29yZTAf
678: BgNVHSMEGDAWgBRQUbOqbsQcXmnk3+moqmk1PXOGKjAdBgNVHQ4EFgQU4+j+8rBR
679: K+WeiFzo6EIR+t0C7o8wBQYDK2VwA0EAab2vFykbUk1cWugRd10rGiTKp/PKZdG5
680: X+Y+lrHe8AHcrpGGtUV8mwwcDsRbw2wtRq2ENceNlQAcwblEkxLvCA==
681: -----END CERTIFICATE-----
682: "#;
683: 
684:     pub const CERT_INTER: &str = r#"-----BEGIN CERTIFICATE-----
685: MIIBozCCAVWgAwIBAgIKAnY5ZhNJUlVzaTAFBgMrZXAwFjEUMBIGA1UEAxMLTWls
686: bGVHcmlsbGUwHhcNMjQwMTMwMTM1NDU3WhcNMjUwODEwMTM1NDU3WjByMS0wKwYD
687: VQQDEyRmODYxYWFmZC01Mjk3LTQwNmYtODYxNy1mN2I4ODA5ZGQ0NDgxQTA/BgNV
688: BAoTOHplWW5jUnFFcVo2ZVRFbVVaOHdoSkZ1SEc3OTZlU3ZDVFdFNE00MzJpelhy
689: cDIyYkF0d0dtN0pmMCowBQYDK2VwAyEAPUMU7tlz3HCEB+VzG8NVFQ/nFKjIOZmV
690: egt+ub3/7SajYzBhMBIGA1UdEwEB/wQIMAYBAf8CAQAwCwYDVR0PBAQDAgEGMB0G
691: A1UdDgQWBBRQUbOqbsQcXmnk3+moqmk1PXOGKjAfBgNVHSMEGDAWgBTTiP/MFw4D
692: DwXqQ/J2LLYPRUkkETAFBgMrZXADQQB6S4tids+r9e5d+mwpdkrAE2k3+8H0x65z
693: WD5eP7A2XeEr0LbxRPNyaO+Q8fvnjjCKasn97MTPSCXnU/4JbWYK
694: -----END CERTIFICATE-----
695: "#;
696: 
697:     pub const CERT_CA: &str = r#"-----BEGIN CERTIFICATE-----
698: MIIBQzCB9qADAgECAgoHBykXJoaCCWAAMAUGAytlcDAWMRQwEgYDVQQDEwtNaWxs
699: ZUdyaWxsZTAeFw0yMjAxMTMyMjQ3NDBaFw00MjAxMTMyMjQ3NDBaMBYxFDASBgNV
700: BAMTC01pbGxlR3JpbGxlMCowBQYDK2VwAyEAnnixameVCZAzfx4dO+L63DOk/34I
701: /TC4fIA1Rxn19+KjYDBeMA8GA1UdEwEB/wQFMAMBAf8wCwYDVR0PBAQDAgLkMB0G
702: A1UdDgQWBBTTiP/MFw4DDwXqQ/J2LLYPRUkkETAfBgNVHSMEGDAWgBTTiP/MFw4D
703: DwXqQ/J2LLYPRUkkETAFBgMrZXADQQBSb0vXhw3pw25qrWoMjqROjawe7/kMlu7p
704: MJyb/Ppa2C6PraSVPgJGWKl+/5S5tBr58KFNg+0H94CH4d1VCPwI
705: -----END CERTIFICATE-----
706: "#;
707: 
708:     // #[test]
709:     // fn test_load_encrypted_key() {
710:     //     let path = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/certissuer/ca.pem");
711:     //     let enveloppe = EnveloppeCertificat::from_file(path.as_path()).unwrap();
712:     //     let password = "DUMMY";
713:     //     let result = parse_encrypted_private_key(path.as_path(), password).unwrap();
714:     //     let public_key = enveloppe.certificat.public_key().unwrap();
715:     //     // Ensure the decrypted key corresponds to the certificate
716:     //     assert!(result.public_eq(&public_key))
717:     // }
718: 
719:     fn test_try_from_str_1cert() {
720:         let cert = EnveloppeCertificat::try_from(CERT_1).unwrap();
721:         info!("Certificat charge OK : {}", cert.fingerprint().unwrap());
722:         assert_eq!("d1d9c2146de0e59971249489d971478050d55bc913ddeeba0bf3c60dd5b2cd31", cert.fingerprint().unwrap());
723:         assert_eq!(1, cert.chaine.len());
724:         assert_eq!("f861aafd-5297-406f-8617-f7b8809dd448", cert.get_common_name().unwrap());
725:         let subject = cert.subject().unwrap();
726:         info!("Subject : {:?}", subject);
727:         assert_eq!("core", subject.get("organizationalUnitName").unwrap());
728:         let idmg = cert.idmg().unwrap();
729:         assert_eq!("zeYncRqEqZ6eTEmUZ8whJFuHG796eSvCTWE4M432izXrp22bAtwGm7Jf", idmg.as_str());
730:     }
731: 
732: 
733:     fn test_try_from_str_chaine() {
734:         let chaine = vec![CERT_1, CERT_INTER].join("\n");
735:         let cert = EnveloppeCertificat::try_from(chaine.as_str()).unwrap();
736:         info!("Certificat charge OK : {}", cert.fingerprint().unwrap());
737:         assert_eq!("d1d9c2146de0e59971249489d971478050d55bc913ddeeba0bf3c60dd5b2cd31", cert.fingerprint().unwrap());
738:         assert_eq!(2, cert.chaine.len());
739:     }
740: 
741: 
742:     fn test_extensions() {
743:         let cert = EnveloppeCertificat::try_from(CERT_1).unwrap();
744:         let extensions = cert.extensions().unwrap();
745:         info!("Extensions : {:?}", extensions);
746:         let roles = extensions.roles.unwrap();
747:         assert_eq!("core", roles.get(0).unwrap());
748:         let securite = extensions.exchanges.unwrap();
749:         assert_eq!(4, securite.len());
750:         assert_eq!("4.secure", securite.get(0).unwrap());
751:     }
752: 
753: 
754:     fn test_idmg() {
755:         let cert = EnveloppeCertificat::try_from(CERT_CA).unwrap();
756:         let idmg = cert.calculer_idmg().unwrap();
757:         assert_eq!("zeYncRqEqZ6eTEmUZ8whJFuHG796eSvCTWE4M432izXrp22bAtwGm7Jf", idmg.as_str());
758:         assert!(cert.est_ca().unwrap());
759:     }
760: 
761: 
762:     fn test_enveloppe_privee() {
763:         let path_cert = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.cert.pem");
764:         let path_key = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.key.pem");
765:         let path_ca = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/etc/millegrille.pem");
766: 
767:         // Charger enveloppe. Verifie automatiquement la correspondance.
768:         let result = EnveloppePrivee::from_files(&path_cert, &path_key, &path_ca);
769:         if let Err(e) = &result {
770:             error!("{:?}", e);
771:         }
772:         assert!(result.is_ok())
773:     }
774: 
775: 
776:     fn test_enveloppe_privee_combined() {
777:         let path_keycert = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/manager.pem");
778:         let path_ca = PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/etc/millegrille.pem");
779: 
780:         // Charger enveloppe. Verifie automatiquement la correspondance.
781:         let result = EnveloppePrivee::from_files_combined(&path_keycert, &path_ca);
782:         if let Err(e) = &result {
783:             error!("{:?}", e);
784:         }
785:         assert!(result.is_ok())
786:     }
787: 
788: 
789:     fn test_enveloppe_privee_mismatch_cert() {
790:         let path_cert_mauvais = PathBuf::from("/var/opt/millegrilles/secrets/pki.instance.cert");
791:         let path_key = PathBuf::from("/var/opt/millegrilles/secrets/pki.core.key");
792:         let path_ca = PathBuf::from("/var/opt/millegrilles/configuration/pki.millegrille.cert");
793: 
794:         // Charger enveloppe. Verifie automatiquement la correspondance.
795:         assert!(EnveloppePrivee::from_files(&path_cert_mauvais, &path_key, &path_ca).is_err());
796:     }
797: 
798: 
799:     fn test_lire_idmg() {
800:         let val = lire_idmg("zeYncRqEqZ6eTEmUZ8whJFuHG796eSvCTWE4M432izXrp22bAtwGm7Jf").unwrap();
801:         debug!("test_lire_idmg zeYncRqEqZ6eTEmUZ8whJFuHG796eSvCTWE4M432izXrp22bAtwGm7Jf version : {}", val.version);
802:         assert_eq!(0x2, val.version);
803:         assert_eq!(2273267000, val.expiration.timestamp());
804:     }
805: }

(End of file - total 805 lines)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_cles.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage_cles.rs</path>
<type>file</type>
<content>
1: use std::collections::BTreeMap;
2: use flate2::Compression;
3: use flate2::write::{DeflateEncoder, GzEncoder};
4: use flate2::read::{DeflateDecoder, GzDecoder};
5: use std::io::{Read, Write};
6: use std::sync::Arc;
7: // use multibase::Base;
8: use openssl::pkey::{PKey, Private};
9: use serde::{Deserialize, Serialize};
10: use zeroize::{Zeroize, ZeroizeOnDrop};
11: use base64::{engine::general_purpose::STANDARD_NO_PAD as base64_nopad, Engine as _};
12: 
13: use crate::chiffrage::{CleSecrete, FormatChiffrage, optionformatchiffragestr};
14: use crate::error::Error;
15: use crate::messages_structs::DechiffrageInterMillegrilleOwned;
16: use crate::x25519::{chiffrer_asymmetrique_ed25519, dechiffrer_asymmetrique_ed25519};
17: use crate::x509::EnveloppeCertificat;
18: 
19: const X25519_KEY_LEN: usize = 32;
20: 
21: pub trait CleDechiffrage<const C: usize> {
22:     fn cle_chiffree(&self) -> &str;
23:     fn cle_secrete(&self) -> Option<&CleSecrete<C>>;
24:     fn format(&self) -> FormatChiffrage;
25:     fn nonce(&self) -> Option<&String>;
26:     fn verification(&self) -> Option<&String>;
27: }
28: 
29: pub trait CleDechiffrageX25519: CleDechiffrage<X25519_KEY_LEN> {
30:     fn dechiffrer_x25519(&mut self, cle_dechiffrage: &PKey<Private>) -> Result<(), Error>;
31: }
32: 
33: #[cfg(feature="alloc")]
34: pub struct CleDechiffrageStruct<const C: usize> {
35:     /// Cle chiffree encodee base64 no pad
36:     pub cle_chiffree: String,
37: 
38:     /// Cle secrete dechiffree.
39:     pub cle_secrete: Option<CleSecrete<C>>,
40: 
41:     /// Format de chiffrage.
42:     pub format: FormatChiffrage,
43: 
44:     /// Nonce ou header selon l'algorithme.
45:     pub nonce: Option<String>,
46: 
47:     /// Element de verification selon le format de chiffrage.
48:     /// Peut etre un hachage (e.g. blake2s) ou un HMAC (e.g. compute tag de chacha20-poly1305).
49:     pub verification: Option<String>,
50: }
51: 
52: #[cfg(feature="alloc")]
53: impl<const C: usize> CleDechiffrage<C> for CleDechiffrageStruct<C> {
54:     fn cle_chiffree(&self) -> &str { self.cle_chiffree.as_str() }
55:     fn cle_secrete(&self) -> Option<&CleSecrete<C>> { self.cle_secrete.as_ref() }
56:     fn format(&self) -> FormatChiffrage { self.format.clone() }
57:     fn nonce(&self) -> Option<&String> { self.nonce.as_ref() }
58:     fn verification(&self) -> Option<&String> { self.verification.as_ref() }
59: }
60: 
61: fn dechiffrer_x25519(cle: &mut CleDechiffrageStruct<X25519_KEY_LEN>, cle_dechiffrage: &PKey<Private>) -> Result<(), Error> {
62:     // let cle_chiffree_vec = match multibase::decode(&cle.cle_chiffree) {
63:     //     Ok(inner) => inner.1,
64:     //     Err(e) => Err(Error::Multibase(e))?
65:     // };
66:     let cle_chiffree_vec = base64_nopad.decode(&cle.cle_chiffree)
67:         .map_err(|_| Error::Str("dechiffrer_x25519 Erreur base64_nopad.decode cle"))?;
68: 
69:     let cle_dechiffree = dechiffrer_asymmetrique_ed25519(cle_chiffree_vec.as_slice(), cle_dechiffrage)?;
70:     cle.cle_secrete = Some(cle_dechiffree);
71: 
72:     Ok(())
73: }
74: 
75: pub type CleDechiffrageX25519Impl = CleDechiffrageStruct<X25519_KEY_LEN>;
76: 
77: impl CleDechiffrageX25519 for CleDechiffrageX25519Impl {
78:     fn dechiffrer_x25519(&mut self, cle_dechiffrage: &PKey<Private>) -> Result<(), Error> {
79:         dechiffrer_x25519(self, cle_dechiffrage)
80:     }
81: }
82: 
83: /// Structure qui conserve une cle chiffree pour un fingerprint de certificat
84: #[derive(Clone, Debug, Serialize, Deserialize)]
85: #[cfg(feature="alloc")]
86: pub struct FingerprintCleChiffree {
87:     /// Fingerprint du certificat correspondant a la cle chiffree.
88:     pub fingerprint: String,
89:     /// Cle chiffree encodee en base64 no padding
90:     pub cle_chiffree: String,
91: }
92: 
93: pub trait CleChiffrage {
94:     fn cles_chiffrees(&self) -> &Vec<FingerprintCleChiffree>;
95:     fn format(&self) -> FormatChiffrage;
96:     fn nonce(&self) -> Option<&String>;
97:     fn verification(&self) -> Option<&String>;
98: }
99: 
100: pub trait CleChiffrageX25519: CleChiffrage {
101:     fn chiffrer_x25519(&mut self, cles_publiques: Vec<&EnveloppeCertificat>) -> Result<(), Error>;
102: }
103: 
104: /// Utilise pour chiffrer une cle secrete avec une ou plusieurs cles publiques (asymetrique).
105: pub struct CleChiffrageStruct<const K: usize> {
106:     /// Cle secrete dechiffree.
107:     pub cle_secrete: CleSecrete<K>,
108: 
109:     /// Cle chiffree encodee base64 no padding
110:     pub cles_chiffrees: Vec<FingerprintCleChiffree>,
111: 
112:     /// Format de chiffrage.
113:     pub format: FormatChiffrage,
114: 
115:     /// Nonce ou header selon l'algorithme.
116:     pub nonce: Option<String>,
117: 
118:     /// Element de verification selon le format de chiffrage.
119:     /// Peut etre un hachage (e.g. blake2s) ou un HMAC (e.g. compute tag).
120:     pub verification: Option<String>,
121: }
122: 
123: impl<const C: usize> CleChiffrage for CleChiffrageStruct<C> {
124:     fn cles_chiffrees(&self) -> &Vec<FingerprintCleChiffree> { &self.cles_chiffrees }
125:     fn format(&self) -> FormatChiffrage { self.format.clone() }
126:     fn nonce(&self) -> Option<&String> { self.nonce.as_ref() }
127:     fn verification(&self) -> Option<&String> { self.verification.as_ref() }
128: }
129: 
130: pub type CleChiffrageX25519Impl = CleChiffrageStruct<X25519_KEY_LEN>;
131: 
132: impl<const C: usize> CleChiffrageX25519 for CleChiffrageStruct<C> {
133:     fn chiffrer_x25519(&mut self, cles_publiques: Vec<&EnveloppeCertificat>) -> Result<(), Error> {
134:         for cle in cles_publiques {
135:             // Recuperer cle publique Ed25519
136:             let cle_ed25519_openssl = cle.certificat.public_key()?;
137: 
138:             // Chiffrer la cle secrete
139:             let secret_chiffre = chiffrer_asymmetrique_ed25519(&self.cle_secrete.0, &cle_ed25519_openssl)?;
140: 
141:             // Encoder en multibase base64
142:             // let secret_chiffre_string = multibase::encode(Base::Base64, &secret_chiffre);
143:             // Encoder en base64 no pad
144:             let secret_chiffre_string = base64_nopad.encode(&secret_chiffre);
145: 
146:             // Ajouter au Vec
147:             let fingerprint = cle.fingerprint()?;
148:             self.cles_chiffrees.push(FingerprintCleChiffree {fingerprint, cle_chiffree: secret_chiffre_string} );
149:         }
150:         Ok(())
151:     }
152: }
153: 
154: impl<const K: usize> Into<DechiffrageInterMillegrilleOwned> for CleChiffrageStruct<K> {
155:     fn into(self) -> DechiffrageInterMillegrilleOwned {
156: 
157:         let mut cles = BTreeMap::new();
158:         for cle in self.cles_chiffrees {
159:             cles.insert(cle.fingerprint, cle.cle_chiffree);
160:         }
161: 
162:         let format: &str = self.format.into();
163: 
164:         DechiffrageInterMillegrilleOwned {
165:             cle_id: None,
166:             cles: Some(cles),
167:             compression: None,
168:             format: format.to_string(),
169:             hachage: None,
170:             header: None,
171:             nonce: self.nonce,
172:             signature: None,
173:             verification: self.verification,
174:         }
175:     }
176: }
177: 
178: pub struct CipherResult<const K: usize> {
179:     pub len: usize,
180:     pub cles: CleChiffrageStruct<K>,
181:     pub hachage_bytes: String,
182:     pub compression: Option<String>,
183: }
184: 
185: pub struct CipherResultVec<const K: usize> {
186:     pub ciphertext: std::vec::Vec<u8>,
187:     pub cles: CleChiffrageStruct<K>,
188:     pub hachage_bytes: String,
189:     pub compression: Option<String>,
190: }
191: 
192: pub trait Cipher<const K: usize> {
193:     fn update(&mut self, data: &[u8], out: &mut [u8]) -> Result<usize, Error>;
194: 
195:     fn finalize(self, out: &mut [u8]) -> Result<CipherResult<K>, Error>;
196: 
197:     /// Chiffre le data.
198:     fn to_vec(mut self, data: &[u8]) -> Result<CipherResultVec<K>, Error>
199:         where Self: Sized
200:     {
201:         let mut ciphertext = std::vec::Vec::new();
202: 
203:         // Taille pour mgs4 : 17 bytes par block de 64kb (0.0003) + 17 bytes
204:         let taille_reserver = (data.len() as f64 * 1.0003 + 17f64) as usize;
205:         ciphertext.reserve(taille_reserver);
206:         ciphertext.extend(std::iter::repeat(0u8).take(taille_reserver));
207: 
208:         let taille = self.update(data, ciphertext.as_mut_slice())?;
209:         let resultat = self.finalize(&mut ciphertext.as_mut_slice()[taille..])?;
210:         let taille_totale = taille + resultat.len;
211:         ciphertext.truncate(taille_totale);
212: 
213:         Ok(CipherResultVec {
214:             ciphertext,
215:             cles: resultat.cles,
216:             hachage_bytes: resultat.hachage_bytes,
217:             compression: None,
218:         })
219:     }
220: 
221:     /// Compresse le data avec Gzip avant de chiffrer.
222:     fn to_gz_vec(self, data: &[u8]) -> Result<CipherResultVec<K>, Error>
223:         where Self: Sized
224:     {
225:         // Compresser bytes
226:         let data_vec = {
227:             let mut compressor = GzEncoder::new(std::vec::Vec::new(), Compression::default());
228:             compressor.write_all(data)?;
229:             compressor.finish()?
230:         };
231: 
232:         let mut result = self.to_vec(data_vec.as_slice())?;
233: 
234:         result.compression = Some("gz".into());
235: 
236:         Ok(result)
237:     }
238: 
239:     /// Compresse le data avec Gzip avant de chiffrer.
240:     fn to_deflate_vec(self, data: &[u8]) -> Result<CipherResultVec<K>, Error>
241:     where Self: Sized
242:     {
243:         // Compresser bytes
244:         let data_vec = {
245:             let mut compressor = DeflateEncoder::new(std::vec::Vec::new(), Compression::default());
246:             compressor.write_all(data)?;
247:             compressor.finish()?
248:         };
249: 
250:         let mut result = self.to_vec(data_vec.as_slice())?;
251: 
252:         result.compression = Some("deflate".into());
253: 
254:         Ok(result)
255:     }
256: }
257: 
258: pub trait Decipher {
259:     fn update(&mut self, data: &[u8], out: &mut [u8]) -> Result<usize, Error>;
260: 
261:     fn finalize(self, out: &mut [u8]) -> Result<usize, Error>;
262: 
263:     fn to_vec(mut self, data: &[u8]) -> Result<Vec<u8>, Error>
264:         where Self: Sized
265:     {
266:         let mut output_decipher = std::vec::Vec::new();
267:         output_decipher.reserve(data.len());
268:         output_decipher.extend(std::iter::repeat(1u8).take(data.len()));
269: 
270:         let cleartext_len = self.update(data, output_decipher.as_mut())?;
271:         let decipher_finalize_len = self.finalize(&mut output_decipher.as_mut_slice()[cleartext_len..])?;
272: 
273:         let taille_decipher_totale = cleartext_len + decipher_finalize_len;
274:         output_decipher.truncate(taille_decipher_totale);
275: 
276:         Ok(output_decipher)
277:     }
278: 
279:     fn gz_to_vec(self, data: &[u8]) -> Result<Vec<u8>, Error>
280:         where Self: Sized
281:     {
282:         let vec_dechiffre = self.to_vec(data)?;
283:         let mut decoder = GzDecoder::new(vec_dechiffre.as_slice());
284:         let mut data_decompresse = Vec::new();
285:         decoder.read_to_end(&mut data_decompresse)?;
286:         Ok(data_decompresse)
287:     }
288: 
289:     fn deflate_to_vec(self, data: &[u8]) -> Result<Vec<u8>, Error>
290:     where Self: Sized
291:     {
292:         let vec_dechiffre = self.to_vec(data)?;
293:         let mut decoder = DeflateDecoder::new(vec_dechiffre.as_slice());
294:         let mut data_decompresse = Vec::new();
295:         decoder.read_to_end(&mut data_decompresse)?;
296:         Ok(data_decompresse)
297:     }
298: }
299: 
300: /// Trait pour recuperer les cles de chiffrage. Utilisable avec le MessageMilleGrillesBuilder.
301: pub trait CleChiffrageHandler: Send + Sync {
302:     /// Retourne les certificats qui peuvent etre utilises pour chiffrer une cle secrete.
303:     /// Devrait inclure le certificat de MilleGrille avec flag cert_millegrille==true.
304:     fn get_publickeys_chiffrage(&self) -> Vec<Arc<EnveloppeCertificat>>;
305: }
306: 
307: /// Cle secrete serialisee en base64. Cette valeur doit etre transmise via un message
308: /// chiffre (e.g. ReponseChiffree ou CommandeInterMillegrilles)
309: #[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
310: pub struct CleSecreteSerialisee {
311:     /// Cle secrete encodee en base64
312:     pub cle_secrete_base64: heapless::String<64>,
313: 
314:     /// Identificateur de cle
315:     #[zeroize(skip)]
316:     pub cle_id: Option<heapless::String<128>>,
317: 
318:     // Les champs suivants sont utilises pour supporter l'ancienne methode de dechiffrage.
319: 
320:     /// Format de chiffrage.
321:     #[serde(default, with="optionformatchiffragestr")]
322:     #[zeroize(skip)]
323:     pub format: Option<FormatChiffrage>,
324: 
325:     /// Nonce ou header selon l'algorithme.
326:     #[zeroize(skip)]
327:     pub nonce: Option<heapless::String<64>>,
328: 
329:     /// Element de verification selon le format de chiffrage.
330:     /// Peut etre un hachage (e.g. blake2s) ou un HMAC (e.g. compute tag de chacha20-poly1305).
331:     #[zeroize(skip)]
332:     pub verification: Option<heapless::String<128>>,
333: }
334: 
335: impl CleSecreteSerialisee {
336: 
337:     pub fn from_cle_secrete<const C: usize, I, S, V>(
338:         cle_secrete: CleSecrete<C>, cle_id: Option<I>, format: Option<FormatChiffrage>, nonce: Option<S>, verification: Option<V>
339:     )
340:         -> Result<Self, Error>
341:         where I: AsRef<str>, S: AsRef<str>, V: AsRef<str>
342:     {
343:         let cle_secrete_base64 = base64_nopad.encode(cle_secrete.0).as_str().try_into()
344:             .map_err(|_| Error::Str("CleSecreteSerialisee.from_bytes Erreur cle_secrete_base64 (>64 chars)"))?;
345: 
346:         let cle_id = match cle_id {
347:             Some(inner) => Some(
348:                 inner.as_ref().try_into()
349:                     .map_err(|_| Error::Str("CleSecreteSerialisee.from_bytes Erreur champ cle_id (>128 chars)"))?
350:             ),
351:             None => None
352:         };
353: 
354:         let nonce = match nonce {
355:             Some(inner) => Some(
356:                 inner.as_ref().try_into()
357:                     .map_err(|_| Error::Str("CleSecreteSerialisee.from_bytes Erreur champ nonce (>64 chars)"))?
358:             ),
359:             None => None
360:         };
361: 
362:         let verification = match verification {
363:             Some(inner) => Some(
364:                 inner.as_ref().try_into()
365:                     .map_err(|_| Error::Str("CleSecreteSerialisee.from_bytes Erreur champ verification (>128 chars)"))?
366:             ),
367:             None => None
368:         };
369: 
370:         Ok(Self {
371:             cle_secrete_base64,
372:             cle_id,
373:             format,
374:             nonce,
375:             verification,
376:         })
377:     }
378: 
379:     pub fn cle_secrete<const C: usize>(&self) -> Result<CleSecrete<C>, Error> {
380:         // Decoder la cle
381:         let mut cle_vec = base64_nopad.decode(&self.cle_secrete_base64)
382:             .map_err(|_| Error::Str("CleSecreteSerialisee.cle_secrete Erreur decodage base64"))?;
383: 
384:         if cle_vec.len() != C {
385:             Err(Error::Str("CleSecreteSerialisee.cle_secrete Cle avec mauvaise taille"))?
386:         }
387: 
388:         // Conserver dans la struct CleSecrete
389:         let mut cle_secrete = CleSecrete ([0u8;C]);
390:         cle_secrete.0.copy_from_slice(&cle_vec.as_slice()[0..C]);
391: 
392:         // Nettoyer le buffer du vec
393:         cle_vec.zeroize();
394: 
395:         Ok(cle_secrete)
396:     }
397: 
398:     #[cfg(feature="alloc")]
399:     pub fn set_symmetrique<S,T>(&mut self, format: Option<FormatChiffrage>, nonce: Option<S>, verification: Option<T>)
400:         -> Result<(), Error>
401:         where S: AsRef<str>, T: AsRef<str>
402:     {
403:         self.format = format;
404: 
405:         if let Some(nonce) = nonce {
406:             let val = nonce.as_ref().try_into()
407:                 .map_err(|_|Error::Str("ajouter_symmetrique Erreur nonce.try_into heapless::String<64>"))?;
408:             self.nonce = Some(val);
409:         } else {
410:             self.nonce = None;
411:         }
412: 
413:         if let Some(verification) = verification {
414:             let val = verification.as_ref().try_into()
415:                 .map_err(|_|Error::Str("ajouter_symmetrique Erreur verification.try_into heapless::String<128>"))?;
416:             self.verification = Some(val);
417:         } else {
418:             self.verification = None;
419:         }
420: 
421:         Ok(())
422:     }
423: }
424: 
425: #[cfg(test)]
426: mod chiffrage_mgs4_tests {
427:     use tracing::info;
428:     use std::path::PathBuf;
429:     use crate::chiffrage::CleSecreteMgs4;
430:     use crate::x25519::{CleSecreteX25519, deriver_asymetrique_ed25519};
431:     use crate::x509::EnveloppePrivee;
432:     use super::*;
433: 
434: 
435:     fn test_cle_chiffree() {
436:         let cle_secrete = CleSecreteMgs4::generer();
437:         // let private_key = PKey::generate_ed25519().unwrap();
438:         // let public_key = PKey::public_key_from_raw_bytes(&private_key.raw_public_key().unwrap()[..], Id::ED25519).unwrap();
439: 
440:         let mut cle_chiffrage = CleChiffrageStruct {
441:             cle_secrete: cle_secrete.clone(),
442:             cles_chiffrees: std::vec::Vec::new(),
443:             format: FormatChiffrage::MGS4,
444:             nonce: None,
445:             verification: None,
446:         };
447: 
448:         let enveloppe_1 = EnveloppePrivee::from_files(
449:             &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.cert.pem"),
450:             &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.key.pem"),
451:             &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/etc/millegrille.pem")
452:         ).unwrap();
453: 
454:         let enveloppes = vec![
455:             enveloppe_1.enveloppe_pub.as_ref()
456:         ];
457: 
458:         cle_chiffrage.chiffrer_x25519(enveloppes).unwrap();
459: 
460:         info!("Cles chiffrees : {:?}", cle_chiffrage.cles_chiffrees);
461: 
462:         // Dechiffrer la cle secrete
463:         let fingerprint = enveloppe_1.fingerprint().unwrap();
464:         let cle_chiffree: Vec<&FingerprintCleChiffree> = cle_chiffrage.cles_chiffrees.iter()
465:             .filter(|c| c.fingerprint == fingerprint)
466:             .collect();
467: 
468:         let mut cle_dechiffrage = CleDechiffrageStruct::<32> {
469:             cle_chiffree: cle_chiffree.iter().next().unwrap().cle_chiffree.clone(),
470:             cle_secrete: None,
471:             format: FormatChiffrage::MGS4,
472:             nonce: None,
473:             verification: None,
474:         };
475: 
476:         cle_dechiffrage.dechiffrer_x25519(&enveloppe_1.cle_privee).unwrap();
477:         let cle_secrete_dechifree = cle_dechiffrage.cle_secrete.unwrap();
478:         assert!(cle_secrete == cle_secrete_dechifree);
479:     }
480: 
481: 
482:     fn test_cle_derivee() {
483:         let enveloppe_1 = EnveloppePrivee::from_files(
484:             &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.cert.pem"),
485:             &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/secrets/core.key.pem"),
486:             &PathBuf::from("/home/mathieu/tas/dev/millegrilles/dev1/etc/millegrille.pem")
487:         ).unwrap();
488: 
489:         let cle_secrete = deriver_asymetrique_ed25519(
490:             &enveloppe_1.enveloppe_pub.certificat.public_key().unwrap()).unwrap();
491: 
492:         let mut cle_chiffrage = CleChiffrageStruct {
493:             cle_secrete: cle_secrete.secret.clone(),
494:             cles_chiffrees: std::vec::Vec::new(),
495:             format: FormatChiffrage::MGS4,
496:             nonce: None,
497:             verification: None,
498:         };
499: 
500:         // Conserver cle_secrete.public_peer comme value chiffree de la cle
501:         let fingerprint = enveloppe_1.fingerprint().unwrap();
502:         cle_chiffrage.cles_chiffrees.push(FingerprintCleChiffree {
503:             fingerprint: fingerprint.clone(),
504:             // cle_chiffree: multibase::encode(Base::Base64, cle_secrete.public_peer)
505:             cle_chiffree: base64_nopad.encode(cle_secrete.public_peer)
506:         });
507: 
508:         info!("Cles chiffrees : {:?}", cle_chiffrage.cles_chiffrees);
509: 
510:         // Dechiffrer la cle secrete
511:         let cle_chiffree: Vec<&FingerprintCleChiffree> = cle_chiffrage.cles_chiffrees.iter()
512:             .filter(|c| c.fingerprint == fingerprint)
513:             .collect();
514: 
515:         let mut cle_dechiffrage = CleDechiffrageStruct::<32> {
516:             cle_chiffree: cle_chiffree.iter().next().unwrap().cle_chiffree.clone(),
517:             cle_secrete: None,
518:             format: FormatChiffrage::MGS4,
519:             nonce: None,
520:             verification: None,
521:         };
522: 
523:         cle_dechiffrage.dechiffrer_x25519(&enveloppe_1.cle_privee).unwrap();
524:         let cle_secrete_dechifree = cle_dechiffrage.cle_secrete.unwrap();
525:         assert!(cle_secrete.secret == cle_secrete_dechifree);
526:     }
527: 
528: 
529:     fn test_cle_serialisee() {
530:         let cle_bytes = b"01234567890123456789012345678901";
531:         let cle_secrete = CleSecrete(*cle_bytes);
532:         let nonce = "abcd1234";
533:         let verification = "efgh5678";
534:         let cle = CleSecreteSerialisee::from_cle_secrete(cle_secrete, None::<&str>, Some(FormatChiffrage::MGS4), Some(nonce), Some(verification)).unwrap();
535:         assert_eq!("MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE", cle.cle_secrete_base64);
536:         let cle_string = serde_json::to_string(&cle).unwrap();
537:         info!("Cle serialisee:\n{}", cle_string);
538: 
539:         // Deserialiser
540:         let cle_deserializee: CleSecreteSerialisee = serde_json::from_str(cle_string.as_str()).unwrap();
541:         let cle_secrete: CleSecreteX25519 = cle_deserializee.cle_secrete().unwrap();
542:         assert_eq!(&cle_secrete.0, cle_bytes);
543:     }
544: 
545: }

(End of file - total 545 lines)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/Cargo.toml"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/Cargo.toml</path>
<type>file</type>
<content>
1: [package]
2: name = "millegrilles_cryptographie"
3: version = "2026.6.4"
4: edition = "2024"
5: 
6: [features]
7: std = []
8: alloc = ['std', 'serde_json']
9: optional-defaults = ['alloc', 'hex/default', 'base64/default', 'multibase/default', 'multihash/default', 'chacha20poly1305/default', 'chrono/now']
10: 
11: # High-level features
12: x509 = ['openssl', 'x509-parser', 'optional-defaults']
13: x25519 = ['openssl', 'dryoc', 'optional-defaults']
14: chiffrage = ['alloc', 'x509', 'rand', 'x25519', 'zeroize', 'flate2']
15: 
16: [dependencies]
17: heapless = { version = "0.8.0", features = ["serde"] }
18: # log = { version = "0.4.22"}
19: tracing = "0.1"
20: chrono = { version = "0.4.38", default-features = false }
21: 
22: # String representations
23: serde = { version = "1.0.210", default-features = false, features = ["derive"] }
24: serde_json = { version = "1.0.128", optional = true }
25: serde-json-core = "0.5.1"
26: serde_repr = "0.1.19"
27: hex = { version = "0.4.3", default-features = false }
28: base64 = { version =  "0.22.1", default-features = false }
29: multibase = { version = "0.9.1", default-features = false }
30: multihash = { version = "0.19.1", default-features = false }
31: 
32: # Hashing
33: blake2 = { version = "0.10.6", default-features = false }
34: sha2 = { version = "0.10.9", default-features = false }
35: 
36: # openssl (x509)
37: openssl = { version = "0.10.66", features = ["vendored"], optional = true }
38: 
39: # Encryption
40: rand = { version = "0.9.2", optional = true }
41: dryoc = { version = "0.7.2", optional = true }
42: chacha20poly1305 = { version = "0.10.1", default-features = false }
43: # x25519-dalek = { version = "2.0", default-features = false }
44: zeroize = { version = "1.8.2", optional = true }
45: flate2 = { version = "1.0.34", optional = true }
46: 
47: # Signature
48: ed25519-dalek = { version = "2.2.0", default-features = false }
49: 
50: # x509
51: x509-parser = { version = "0.18.1", optional = true }

(End of file - total 51 lines)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/securite.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/securite.rs</path>
<type>file</type>
<content>
1: use serde_repr::{Deserialize_repr, Serialize_repr};
2: 
3: #[derive(Debug, Clone, Copy, PartialEq, Serialize_repr, Deserialize_repr)]
4: #[repr(u8)]
5: pub enum Securite {
6:     L1Public = 1,
7:     L2Prive = 2,
8:     L3Protege = 3,
9:     L4Secure = 4,
10: }
11: 
12: const L1_PUBLIC: &str = "1.public";
13: const L2_PRIVE: &str = "2.prive";
14: const L3_PROTEGE: &str = "3.protege";
15: const L4_SECURE: &str = "4.secure";
16: 
17: impl TryFrom<&str> for Securite {
18:     type Error = &'static str;
19: 
20:     fn try_from(value: &str) -> Result<Self, Self::Error> {
21:         match value {
22:             L1_PUBLIC => Ok(Self::L1Public),
23:             L2_PRIVE => Ok(Self::L2Prive),
24:             L3_PROTEGE => Ok(Self::L3Protege),
25:             L4_SECURE => Ok(Self::L4Secure),
26:             _ => Err("niveau de securite invalide")?
27:         }
28:     }
29: }
30: 
31: impl Into<&str> for Securite {
32:     fn into(self) -> &'static str {
33:         match self {
34:             Self::L1Public => L1_PUBLIC,
35:             Self::L2Prive => L2_PRIVE,
36:             Self::L3Protege => L3_PROTEGE,
37:             Self::L4Secure => L4_SECURE
38:         }
39:     }
40: }

(End of file - total 40 lines)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs",
  "limit": 100
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs</path>
<type>file</type>
<content>
1: use core::str::{from_utf8, FromStr};
2: use std::borrow::Cow;
3: use std::collections::{BTreeMap, HashMap};
4: use chrono::{DateTime, Utc};
5: use ed25519_dalek::{SigningKey, VerifyingKey};
6: use serde::{Deserialize, Serialize};
7: use serde_repr::{Serialize_repr, Deserialize_repr};
8: use heapless::{Vec, FnvIndexMap, String};
9: use tracing::{debug, error};
10: use serde_json::Value;
11: use base64::{engine::general_purpose::STANDARD_NO_PAD as base64_nopad, Engine as _};
12: use serde::de::DeserializeOwned;
13: use x509_parser::nom::InputIter;
14: 
15: use crate::chiffrage_cles::{Cipher, CleChiffrageX25519, CleDechiffrageX25519Impl, Decipher};
16: use crate::chiffrage_mgs4::DecipherMgs4;
17: use crate::ed25519::{MessageId, signer_into, verifier};
18: use crate::error::Error;
19: use crate::hachages::{HacheurInterne, HacheurBlake2s256};
20: use crate::maitredescles::SignatureDomaines;
21: use crate::x25519::{CleSecreteX25519, dechiffrer_asymmetrique_ed25519};
22: use crate::x509::{EnveloppeCertificat, EnveloppePrivee};
23: 
24: pub const CONST_NOMBRE_CERTIFICATS_MAX: usize = 4;
25: const CONST_NOMBRE_CLES_MAX: usize = 8;
26: 
27: // La taille du buffer avec no_std (microcontrolleur) est 24kb. Sinon taille max message est 10mb.
28: //#[cfg(not(feature = "std"))]
29: pub const CONST_BUFFER_MESSAGE_MIN: usize = 24 * 1024;
30: //#[cfg(feature = "std")]
31: //pub const CONST_BUFFER_MESSAGE: usize = 10 * 1024 * 1024;
32: 
33: pub trait MessageValidable<'a>: Sync {
34:     /// Cle publique (pour EC/Ed25519) ou fingerprint du certificat.
35:     fn pubkey(&'a self) -> &'a str;
36: 
37:     /// Estampille du message (timestamp)
38:     fn estampille(&'a self) -> &'a DateTime<Utc>;
39: 
40:     /// Certificat a utiliser pour valider la signature (Vec<String PEM>).
41:     fn certificat(&self) -> Result<Option<std::vec::Vec<std::string::String>>, Error>;
42: 
43:     /// Certificat de la millegrille (PEM)
44:     fn millegrille(&'a self) -> Option<&'a str>;
45: 
46:     /// Verifie que la valeur de hachage du message correspond au contenu.
47:     /// Lance une Err si invalide.
48:     /// Note : ne valide pas la correspondance au certificat/IDMG ni les dates.
49:     fn verifier_signature(&mut self) -> Result<(), Error>;
50: }
51: 
52: #[derive(Debug, Clone, PartialEq, Serialize_repr, Deserialize_repr)]
53: #[repr(u8)]
54: pub enum MessageKind {
55:     Document = 0,
56:     Requete = 1,
57:     Commande = 2,
58:     Transaction = 3,
59:     Reponse = 4,
60:     Evenement = 5,
61:     ReponseChiffree = 6,
62:     TransactionMigree = 7,
63:     CommandeInterMillegrille = 8,
64: }
65: 
66: #[derive(Debug, Clone, Serialize, Deserialize)]
67: pub struct DechiffrageInterMillegrille<'a> {
68:     #[serde(skip_serializing_if = "Option::is_none")]
69:     pub cle_id: Option<&'a str>,
70:     #[serde(skip_serializing_if = "Option::is_none")]
71:     pub cles: Option<FnvIndexMap<&'a str, &'a str, CONST_NOMBRE_CLES_MAX>>,
72:     #[serde(skip_serializing_if = "Option::is_none")]
73:     pub compression: Option<&'a str>,
74:     pub format: &'a str,
75:     #[serde(skip_serializing_if = "Option::is_none")]
76:     pub hachage: Option<&'a str>,
77:     #[serde(skip_serializing_if = "Option::is_none")]
78:     pub header: Option<&'a str>,
79:     #[serde(skip_serializing_if = "Option::is_none")]
80:     pub nonce: Option<&'a str>,
81:     #[serde(skip_serializing_if = "Option::is_none")]
82:     pub signature: Option<SignatureDomaines>,
83:     #[serde(skip_serializing_if = "Option::is_none")]
84:     pub verification: Option<&'a str>,
85: }
86: 
87: impl<'a> DechiffrageInterMillegrille<'a> {
88:     fn to_cle_dechiffrage(&self, enveloppe_privee: &EnveloppePrivee)
89:         -> Result<CleDechiffrageX25519Impl, Error>
90:     {
91:         // Trouver la cle chiffree correspondant a la cle privee.
92:         let fingerprint = enveloppe_privee.fingerprint()?;
93:         let cle_chiffree = match self.cles.as_ref() {
94:             Some(inner) => match inner.get(fingerprint.as_str()) {
95:                 Some(inner) => *inner,
96:                 None => Err(Error::String(format!("into_cle_dechiffrage Cle {} absente", fingerprint)))?
97:             },
98:             None => Err(Error::Str("into_cle_dechiffrage Section dechiffrage absente"))?
99:         };
100: 

(Showing lines 1-100 of 2261. Use offset=101 to continue.)
</content>
```

---

## Assistant (Plan · local: llama.cpp local model · 253.6s)

_Thinking:_

Now I have a thorough understanding of the codebase. Let me compile a comprehensive security assessment based on all the code I've reviewed.

Key findings:
1. **Ed25519 signing** - Uses `ed25519-dalek` v2.x, which is the standard and recommended implementation. Good.
2. **X25519 key exchange** - Uses `dryoc` library and `openssl` for X25519 operations.
3. **XChaCha20-Poly1305 encryption** - Uses both `dryoc` and `chacha20poly1305` crate. Good choice of cipher.
4. **Hashing** - SHA-256, SHA-512, BLAKE2s-256, BLAKE2b-512. All standard and well-regarded.


5. **X.509 certificates** - Uses `openssl` for certificate parsing and validation.

I'm identifying several security concerns. There's a critical nonce reuse vulnerability where the hash of an ephemeral public key is being used as a ChaCha20-Poly1305 nonce—since public keys can be reused across sessions, this creates a catastrophic nonce collision that completely breaks the encryption.

The Ed25519-to-X25519 key conversion is also problematic. I'm using an outdated `dryoc` dependency that relies on the deprecated `crypto_sign_ed25519` bindings, and this conversion only works reliably for Ed25519 keys that weren't generated from Ed25519 in the first place, since those have a different internal structure that doesn't map cleanly to X25519.

The certificate validation has a significant gap—the `est_ca()` function only checks if the subject and issuer match, which doesn't actually verify the CA bit in the certificate's basic constraints extension. Additionally, the `verifier_certificat_context` function hardcodes a custom `idmg` check that could introduce logic bypasses if the organization name is compromised, and while the OpenSSL store does validate the signature chain, it's not checking for certificate expiry in all paths.

For key generation, the system relies on OpenSSL for both X25519 and Ed25519 keys, which is acceptable for most use cases but might warrant consideration of a pure-Rust implementation in highly constrained environments.

The Blake2s hash used as a nonce in the 32-byte key derivation is actually secure since it's only applied to random data, though the naming is misleading. However, there's a more concerning issue with hardcoded test data in the X25519 module—a static 32-byte key value is being used in test functions, which could accidentally leak into production builds and compromise security.

The certificate fingerprint calculation also needs scrutiny; it's currently based solely on the raw public key, which means if a private key is reused across different certificates, an attacker could exploit this collision to substitute a malicious certificate that shares the same public key material.

On the implementation side, there are several API and type design issues worth noting. The Ed25519 functions panic on invalid input rather than returning proper errors, which isn't safe for untrusted data. The `EnveloppePrivee` struct stores private keys in PEM format as strings in memory, creating unnecessary attack surface for key exposure. Meanwhile, the `CleSecreteSerialisee` struct uses zeroize for secure memory handling, which is a good practice that should be maintained.

There's also a critical dependency issue: the code is pulling in both `chacha20poly1305` from `dryoc` and a separate version of the same crate, which could introduce subtle differences in behavior. Additionally, the MGS4 cipher uses a fixed 64KB block size, which might not be optimal for all use cases.

Looking at the hashing functions, they're using unkeyed variants (SHA-256, SHA-512, BLAKE2s, BLAKE2b) without HMAC, which is standard for their purposes, though BLAKE2 with a key might offer better protection in certain scenarios.

The cipher choice itself—XChaCha20-Poly1305 with X25519 key exchange—is fundamentally sound for confidentiality and authenticity. I should verify how Ed25519 signatures are being applied in the message struct to ensure they're not vulnerable to malleability issues.

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs",
  "offset": 430,
  "limit": 100
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs</path>
<type>file</type>
<content>
430:     #[serde(skip_serializing_if = "Option::is_none")]
431:     pub dechiffrage: Option<DechiffrageInterMillegrille<'a>>,
432: 
433:     /// Signature ed25519 encodee en hex
434:     #[serde(rename = "sig")]
435:     pub signature: &'a str,
436: 
437:     /// Chaine de certificats en format PEM en format **escaped** (json).
438:     #[serde(rename = "certificat", skip_serializing_if = "Option::is_none")]
439:     pub certificat_escaped: Option<Vec<&'a str, C>>,
440: 
441:     /// Certificat de millegrille (root).
442:     #[serde(rename = "millegrille", skip_serializing_if = "Option::is_none")]
443:     pub millegrille: Option<&'a str>,
444: 
445:     // /// Attachements au message. Traite comme attachments non signes (doivent etre validable separement).
446:     // #[cfg(feature = "serde_json")]
447:     // #[serde(skip_serializing_if = "Option::is_none")]
448:     // pub attachements: Option<HashMap<&'a str, Value>>,
449: 
450:     #[serde(skip)]
451:     /// Apres verification, conserve : signature valide, hachage valide
452:     pub contenu_valide: Option<(bool, bool)>,
453: }
454: 
455: impl<'a, const C: usize> MessageMilleGrillesRef<'a, C> {
456: 
457:     /// Parse le contenu et retourne un buffer qui peut servir a deserializer avec serde
458:     pub fn contenu(&self) -> Result<MessageMilleGrilleBufferContenu, Error> {
459:         let contenu_string = self.contenu_string()?;
460:         let contenu_vec =  std::vec::Vec::from(contenu_string.as_bytes());
461: 
462:         Ok(MessageMilleGrilleBufferContenu { buffer: contenu_vec })
463:     }
464: 
465:     pub fn contenu_string(&self) -> Result<std::string::String, Error> {
466:         let json_iter = JsonUnescapeIter {
467:             s: self.contenu_escaped.chars(),
468:             remettre_backslash: false,
469:             chars_pending: None,
470:         };
471:         let contenu_string: Result<std::string::String, Error> = json_iter.collect();
472:         Ok(contenu_string?)
473:     }
474: 
475:     pub fn dechiffrer<D>(&self, enveloppe_privee: &EnveloppePrivee)
476:         -> Result<D, Error>
477:         where D: DeserializeOwned
478:     {
479:         let dechiffrage = match self.dechiffrage.as_ref() {
480:             Some(inner) => inner,
481:             None => Err(Error::Str("Aucune information de dechiffrage dans le message"))?
482:         };
483:         let cle_dechiffrage = dechiffrage.to_cle_dechiffrage(enveloppe_privee)?;
484:         let decipher = DecipherMgs4::new(&cle_dechiffrage)?;
485:         let data_chiffre = base64_nopad.decode(self.contenu_escaped)
486:             .map_err(|e| Error::String(format!("MessageMilleGrillesRef.dechiffrer Erreur decodage base64 du contenu : {:?}", e)))?;
487:         let data_dechiffre = match decipher.gz_to_vec(data_chiffre.as_slice()) {
488:             Ok(inner) => inner,
489:             Err(e) => Err(Error::String(format!("MessageMilleGrillesRef.dechiffrer Erreur decompreesion gzip du contenu : {:?}", e)))?
490:         };
491:         Ok(serde_json::from_slice(data_dechiffre.as_slice())?)
492:     }
493: 
494:     pub fn dechiffrer_avec_secret<D>(&self, cle_secrete: CleSecreteX25519)
495:         -> Result<D, Error>
496:         where D: DeserializeOwned
497:     {
498:         let dechiffrage = match self.dechiffrage.as_ref() {
499:             Some(inner) => inner,
500:             None => Err(Error::Str("Aucune information de dechiffrage dans le message"))?
501:         };
502:         let cle_dechiffrage = dechiffrage.to_cle_dechiffrage_secret(cle_secrete)?;
503:         let decipher = DecipherMgs4::new(&cle_dechiffrage)?;
504:         let data_chiffre = base64_nopad.decode(self.contenu_escaped)
505:             .map_err(|e| Error::String(format!("MessageMilleGrillesRef.dechiffrer Erreur decodage base64 du contenu : {:?}", e)))?;
506:         let data_dechiffre = match decipher.gz_to_vec(data_chiffre.as_slice()) {
507:             Ok(inner) => inner,
508:             Err(e) => Err(Error::String(format!("MessageMilleGrillesRef.dechiffrer Erreur decompreesion gzip du contenu : {:?}", e)))?
509:         };
510:         Ok(serde_json::from_slice(data_dechiffre.as_slice())?)
511:     }
512: }
513: 
514: impl<'a, const C: usize> MessageValidable<'a> for MessageMilleGrillesRef<'a, C> {
515:     fn pubkey(&'a self) -> &'a str {
516:         self.pubkey
517:     }
518: 
519:     fn estampille(&'a self) -> &'a DateTime<Utc> {
520:         &self.estampille
521:     }
522: 
523:     fn certificat(&self) -> Result<Option<std::vec::Vec<std::string::String>>, Error> {
524:         match self.certificat_escaped.as_ref() {
525:             Some(inner) => {
526:                 let mut certificat_string = std::vec::Vec::new();
527:                 for c in inner {
528:                     let certificat: std::string::String = serde_json::from_str(format!("\"{}\"", c).as_str())?;
529:                     certificat_string.push(certificat);

(Showing lines 430-529 of 2261. Use offset=530 to continue.)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/chiffrage.rs</path>
<type>file</type>
<content>
1: use std::fmt::Formatter;
2: use serde_repr::{Deserialize_repr, Serialize_repr};
3: use serde::de::{Error, Visitor};
4: use rand;
5: use rand::Rng;
6: use serde::Deserializer;
7: use zeroize::Zeroize;
8: 
9: //pub const MAXLEN_DATA_CHIFFRE: usize = 1024 * 1024 * 3;
10: 
11: pub const CONST_MGS4: &str = "mgs4";
12: 
13: #[derive(Clone, Debug, Serialize_repr, Deserialize_repr)]
14: #[repr(u8)]
15: pub enum FormatChiffrage {
16:     MGS4 = 4
17: }
18: 
19: impl TryFrom<&str> for FormatChiffrage {
20:     type Error = &'static str;
21: 
22:     fn try_from(value: &str) -> Result<Self, Self::Error> {
23:         match value {
24:             CONST_MGS4 => Ok(Self::MGS4),
25:             _ => Err("type de chiffrage invalide")?
26:         }
27:     }
28: }
29: 
30: impl Into<&str> for FormatChiffrage {
31:     fn into(self) -> &'static str {
32:         match self {
33:             Self::MGS4 => CONST_MGS4,
34:         }
35:     }
36: }
37: 
38: impl Into<&str> for &FormatChiffrage {
39:     fn into(self) -> &'static str {
40:         match self {
41:             FormatChiffrage::MGS4 => CONST_MGS4,
42:         }
43:     }
44: }
45: 
46: pub mod formatchiffragestr {
47: 
48:     use serde::{self, Deserialize, Serializer, Deserializer};
49:     use serde::de::Error;
50:     use crate::chiffrage::FormatChiffrage;
51: 
52:     pub fn serialize<S>(value: &FormatChiffrage, serializer: S) -> Result<S::Ok, S::Error>
53:         where S: Serializer
54:     {
55:         let value_str: &str = value.clone().into();
56:         serializer.serialize_str(value_str)
57:     }
58: 
59:     pub fn deserialize<'de, D>( deserializer: D ) -> Result<FormatChiffrage, D::Error>
60:         where D: Deserializer<'de>,
61:     {
62:         let s = std::string::String::deserialize(deserializer)?;
63:         match s.as_str().try_into() {
64:             Ok(inner) => Ok(inner),
65:             Err(e) => Err(D::Error::custom(format!("valeur FormatChiffrage non supportee : {}", e)))
66:         }
67:     }
68: }
69: 
70: struct FormatChiffrageOptionVisitor;
71: 
72: impl<'de> Visitor<'de> for FormatChiffrageOptionVisitor {
73:     type Value = Option<FormatChiffrage>;
74: 
75:     fn expecting(&self, formatter: &mut Formatter) -> std::fmt::Result {
76:         formatter.write_str("string ou u8 pour FormatChiffrage")
77:     }
78: 
79:     fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> where E: Error {
80:         self.visit_u8(v as u8)
81:     }
82: 
83:     fn visit_u8<E>(self, v: u8) -> Result<Self::Value, E> where E: Error {
84:         match v {
85:             4 => Ok(Some(FormatChiffrage::MGS4)),
86:             _ => Err(Error::custom("Format non supporte"))
87:         }
88:     }
89: 
90:     fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> where E: Error {
91:         self.visit_u8(v as u8)
92:     }
93: 
94:     fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> where E: Error {
95:         Ok(Some(
96:             FormatChiffrage::try_from(v)
97:                 .map_err(|_| Error::custom("visit_str Format chiffrage non supporte"))?
98:         ))
99:     }
100: 
101:     fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> where E: Error {
102:         Ok(Some(
103:             FormatChiffrage::try_from(v)
104:                 .map_err(|_| Error::custom("visit_str Format chiffrage non supporte"))?
105:         ))
106:     }
107: 
108:     fn visit_string<E>(self, v: String) -> Result<Self::Value, E> where E: Error {
109:         Ok(Some(
110:             FormatChiffrage::try_from(v.as_str())
111:                 .map_err(|_| Error::custom("visit_str Format chiffrage non supporte"))?
112:         ))
113:     }
114: 
115:     fn visit_none<E>(self) -> Result<Self::Value, E> where E: Error {
116:         Ok(None)
117:     }
118: 
119:     fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error> where D: Deserializer<'de> {
120:         deserializer.deserialize_any(self)
121:     }
122: }
123: 
124: pub mod optionformatchiffragestr {
125:     use serde::{self, Serializer, Deserializer};
126:     use crate::chiffrage::{FormatChiffrage, FormatChiffrageOptionVisitor};
127: 
128:     pub fn serialize<S>(date: &Option<FormatChiffrage>, serializer: S) -> Result<S::Ok, S::Error>
129:         where S: Serializer
130:     {
131:         match date {
132:             Some(inner) => {
133:                 let value_str: &str = inner.clone().into();
134:                 serializer.serialize_str(value_str)
135:             },
136:             None => serializer.serialize_none()
137:         }
138:     }
139: 
140:     pub fn deserialize<'de, D>( deserializer: D ) -> Result<Option<FormatChiffrage>, D::Error>
141:         where D: Deserializer<'de>,
142:     {
143:         deserializer.deserialize_option(FormatChiffrageOptionVisitor)
144:         // match option {
145:         //     Some(inner) => match inner.try_into() {
146:         //         Ok(inner) => Ok(Some(inner)),
147:         //         Err(e) => Err(D::Error::custom(format!("valeur FormatChiffrage non supportee : {}", e)))
148:         //     },
149:         //     None => Ok(None)
150:         // }
151:     }
152: 
153: }
154: 
155: #[derive(Clone, PartialEq, Zeroize)]
156: #[zeroize(drop)]
157: pub struct CleSecrete<const C: usize>(pub [u8; C]);
158: 
159: impl<const C: usize> CleSecrete<C> {
160:     pub fn generer() -> Self {
161:         let mut buffer = [0u8; C];
162:         let mut rnd = rand::rng();
163:         rnd.fill(&mut buffer);
164:         CleSecrete (buffer)
165:     }
166: }
167: 
168: pub type CleSecreteMgs4 = CleSecrete<32>;
169: 
170: #[cfg(feature = "alloc")]
171: /// Genere un Vec de nb_bytes aleatoires.
172: pub fn random_vec(nb_bytes: usize) -> Vec<u8> {
173:     let mut v = vec![0; nb_bytes];
174:     let mut rnd = rand::rng();
175:     rnd.fill(v.as_mut_slice());
176:     v
177: }
178: 
179: /// Genere un Vec de nb_bytes aleatoires.
180: pub fn random_bytes<const C: usize>() -> [u8; C] {
181:     let mut buffer = [0u8; C];
182:     let mut rnd = rand::rng();
183:     rnd.fill(&mut buffer);
184:     buffer
185: }
186: 
187: #[cfg(test)]
188: mod ed25519_tests {
189:     use super::*;
190:     use tracing::info;
191:     use serde::{Deserialize, Serialize};
192: 
193:     fn test_clesecrete_generer() {
194:         let cle_secrete = CleSecreteMgs4::generer();
195:         info!("Cle secrete generee : {:?}", cle_secrete.0);
196:         assert_eq!(32, cle_secrete.0.len());
197:     }
198: 
199:     fn test_random_vec() {
200:         const NB_BYTES: usize = 45;
201:         let resultat = random_vec(NB_BYTES);
202:         info!("Resultat random : {:?}", resultat);
203:         assert_eq!(NB_BYTES, resultat.len());
204:     }
205: 
206:     fn test_random_bytes() {
207:         const NB_BYTES: usize = 67;
208:         let rnd_bytes: [u8; NB_BYTES] = random_bytes();
209:         info!("Resultat random : {:?}", rnd_bytes);
210:         assert_eq!(NB_BYTES, rnd_bytes.len());
211:     }
212: 
213:     #[derive(Serialize, Deserialize)]
214:     struct TestFormatOption {
215:         #[serde(with="optionformatchiffragestr")]
216:         format: Option<FormatChiffrage>
217:     }
218:     fn test_formatchiffrage_serialize_option() {
219:         let format_some = TestFormatOption { format: Some(FormatChiffrage::MGS4) };
220:         let format_none = TestFormatOption { format: None };
221: 
222:         let some_str = serde_json::to_string(&format_some).unwrap();
223:         info!("FormatChiffrage some {}", some_str);
224:         let _format_some_deser: TestFormatOption = serde_json::from_str(some_str.as_str()).unwrap();
225: 
226:         let none_str = serde_json::to_string(&format_none).unwrap();
227:         info!("FormatChiffrage none {}", none_str);
228:         let _format_none_deser: TestFormatOption = serde_json::from_str(none_str.as_str()).unwrap();
229: 
230:         let some_u8 = "{\"format\": 4}";
231:         let _format_u8: TestFormatOption = serde_json::from_str(some_u8).unwrap();
232:     }
233: }

(End of file - total 233 lines)
</content>
```

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/maitredescles.rs"
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/maitredescles.rs</path>
<type>file</type>
<content>
1: use std::collections::BTreeMap;
2: 
3: use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD as base64_nopad};
4: use ed25519_dalek::{Signature, Signer, SigningKey};
5: use heapless::{String, Vec};
6: use multibase::Base;
7: use openssl::pkey::{PKey, Private};
8: use serde::{Deserialize, Serialize};
9: use serde_repr::{Deserialize_repr, Serialize_repr};
10: 
11: use crate::chiffrage::FormatChiffrage;
12: use crate::chiffrage_cles::{CleChiffrageX25519, CleChiffrageX25519Impl};
13: use crate::error::Error;
14: use crate::hachages::{HacheurBlake2s256, HacheurInterne};
15: use crate::messages_structs::DechiffrageInterMillegrilleOwned;
16: use crate::x25519::{CleDerivee, CleSecreteX25519, dechiffrer_asymmetrique_ed25519, deriver_asymetrique_ed25519};
17: use crate::x509::EnveloppeCertificat;
18: 
19: pub const VERSION_1: i32 = 1;   // Signature ed25519
20: 
21: pub const TAILLE_DOMAINE_STR: usize = 40;
22: 
23: #[derive(Debug, Clone, Serialize_repr, Deserialize_repr)]
24: #[repr(i32)]
25: pub enum SignatureDomainesVersion {
26:     NonSigne = 0,   // Pour backward compatibility, utilise le hachage bytes dans la signature
27:     Version1 = 1,
28: }
29: 
30: #[derive(Debug, Clone, Serialize, Deserialize)]
31: /// Utilitaires de messagerie et signature pour commandes maitre des cles
32: /// La liste des domaines est extraite en json (e.g. ["domaine1","domaine2",...]) et signee.
33: /// Note : les champs doivent etre en ordre alphabetique pour la verification de signature message_struct
34: pub struct SignatureDomaines {
35:     /// Cle dechiffrable par le CA.
36:     /// Utilise les formats de chiffrage reconnus pour le CA. Voir x25519::FormatCleAsymmetrique
37:     pub ca: Option<String<150>>,
38: 
39:     /// Liste des domaines supportes pour la cle.
40:     pub domaines: Vec<String<TAILLE_DOMAINE_STR>, 4>,
41: 
42:     /// Signature des domaines en utilisant la cle secrete
43:     pub signature: String<96>,
44: 
45:     pub version: SignatureDomainesVersion,
46: }
47: 
48: impl SignatureDomaines {
49: 
50:     // pub fn new<S, T>(domaines: &std::vec::Vec<S>, ca: Option<T>, rechiffrage: String<96>) -> Result<Self, Error>
51:     //     where S: AsRef<str>, T: AsRef<str>
52:     // {
53:     //     if domaines.len() == 0 {
54:     //         Err(Error::Str("La liste des domaines est vide"))?
55:     //     }
56:     //
57:     //     let ca = match ca {
58:     //         Some(inner) => Some(inner.as_ref().try_into().map_err(|_| Error::Str("SignatureDomaines.new Erreur conversion signature ca (>128 chars)"))?),
59:     //         None => None
60:     //     };
61:     //
62:     //     let mut domaines_owned = Vec::new();
63:     //     for domaine in domaines {
64:     //         let domaine = domaine.as_ref().try_into()
65:     //             .map_err(|_| Error::Str("SignatureDomaines.new Erreur conversion domaine (>32 chars)"))?;
66:     //         domaines_owned.push(domaine)
67:     //             .map_err(|_| Error::Str("SignatureDomaines.new Erreur, max 4 domaines"))?;
68:     //     }
69:     //
70:     //     Ok(Self{
71:     //         domaines: domaines_owned,
72:     //         version: VERSION_1,
73:     //         peer_ca: None,
74:     //         signature_secrete: rechiffrage,
75:     //     })
76:     // }
77: 
78:     pub fn signer_ed25519<S>(domaines: &std::vec::Vec<S>, peer_public: &[u8; 32], cle_secrete: &[u8; 32])
79:                              -> Result<Self, Error>
80:         where S: AsRef<str>
81:     {
82:         if domaines.len() == 0 {
83:             Err(Error::Str("La liste des domaines est vide"))?
84:         }
85: 
86:         let mut domaines_vec: Vec<String<TAILLE_DOMAINE_STR>, 4> = Vec::new();
87:         for domaine in domaines {
88:             let domaine = domaine.as_ref().try_into()
89:                 .map_err(|_| Error::Str("SignatureDomaines.signer_ed25519 Erreur domaine, max 32 chars"))?;
90:             domaines_vec.push(domaine)
91:                 .map_err(|_| Error::Str("SignatureDomaines.signer_ed25519 Erreur, max 4 domaines"))?;
92:         }
93: 
94:         // Hacher les domaines avec blake2s
95:         let hachage_domaines = hacher_domaines(&mut domaines_vec)?;
96: 
97:         // Signer les domaines en utilisant la cle_secrete comme cle de signature
98:         let signature_secrete_string = signer_hachage(cle_secrete, hachage_domaines.as_slice())?;
99: 
100:         // Conserver le peer public - devient la methode pour restaurer la cle avec le CA
101:         let cle_publique_base64 = base64_nopad.encode(peer_public);
102:         let peer_ca = cle_publique_base64.as_str().try_into()
103:             .map_err(|_| Error::Str("SignatureDomaines.signer_ed25519 Erreur peer_ca >50 chars"))?;
104: 
105:         Ok(Self {
106:             domaines: domaines_vec,
107:             version: SignatureDomainesVersion::Version1,
108:             ca: Some(peer_ca),
109:             signature: signature_secrete_string,
110:         })
111:     }
112: 
113:     pub fn verifier_derivee<B>(&self, cle_secrete: B) -> Result<(), Error>
114:         where B: AsRef<[u8]>
115:     {
116:         match self.version {
117:             SignatureDomainesVersion::NonSigne => Ok(()),  // Aucune verification possible
118:             SignatureDomainesVersion::Version1 => {
119:                 let hachage_domaines = hacher_domaines(&self.domaines)?;
120: 
121:                 let cle_secrete = cle_secrete.as_ref().try_into()
122:                     .map_err(|_| Error::Str("verifier_rechiffrage Erreur conversion cle secrete, taille incorrecte"))?;
123:                 let signing_key = SigningKey::from_bytes(cle_secrete);
124: 
125:                 let signature_bytes: Vec<u8, 64> = decode_base64(&self.signature)?;
126:                 let signature = Signature::from_slice(signature_bytes.as_slice())
127:                     .map_err(|_| Error::Str("verifier_rechiffrage Erreur Signature::from_slice"))?;
128: 
129:                 signing_key.verify(&hachage_domaines, &signature)
130:                     .map_err(|_| Error::Str("verifier_rechiffrage Erreur signature"))
131:             }
132:         }
133:     }
134: 
135:     /// Retourne la valeur blake2s de la signature secrete encodee en base58btc.
136:     /// Cette valeur peut etre utilisee comme reference unique pour la cle.
137:     pub fn get_cle_ref(&self) -> Result<String<96>, Error> {
138: 
139:         match self.version {
140:             SignatureDomainesVersion::NonSigne => Ok(self.signature.clone()), // La signature est le hachage bytes
141:             SignatureDomainesVersion::Version1 => {
142:                 let signature_secrete: Vec<u8, 64> = decode_base64(&self.signature)?;
143:                 let mut hachage_signature_secrete = [0u8; 32];
144:                 let mut hacheur = HacheurBlake2s256::new();
145:                 hacheur.update(signature_secrete.as_slice());
146:                 hacheur.finalize_into(&mut hachage_signature_secrete);
147: 
148:                 let val = multibase::encode(Base::Base58Btc, hachage_signature_secrete);
149:                 Ok(val.as_str().try_into().map_err(|_| Error::Str("Erreur conversion en String pour get_cle_ref"))?)
150:             }
151:         }
152:     }
153: 
154:     pub fn dechiffrer_ca(&self, cle_privee_ca: &PKey<Private>) -> Result<CleSecreteX25519, Error> {
155:         let cle_chiffree = match self.ca.as_ref() {
156:             Some(inner) => inner,
157:             None => Err(Error::Str("SignatureDomaines.dechiffrer_ca peer_ca est None"))?
158:         };
159:         let cle_chiffre_bytes = base64_nopad.decode(cle_chiffree)
160:             .map_err(|_| Error::Str("SignatureDomaines.dechiffrer_ca Erreur base64_nopad.decode de la cle chiffree"))?;
161:         dechiffrer_asymmetrique_ed25519(cle_chiffre_bytes.as_slice(), cle_privee_ca)
162:     }
163: }
164: 
165: #[derive(Debug, Clone, Serialize, Deserialize)]
166: /// Utilitaires de messagerie et signature pour commandes maitre des cles (reference)
167: pub struct SignatureDomainesRef<'a> {
168:     /// Liste des domaines supportes pour la cle.
169:     pub domaines: Vec<&'a str, 4>,
170: 
171:     pub version: SignatureDomainesVersion,
172: 
173:     /// Cle dechiffrable par le CA.
174:     /// Utilise les formats de chiffrage reconnus pour le CA. Voir x25519::FormatCleAsymmetrique
175:     pub ca: Option<&'a str>,
176: 
177:     /// Signature des domaines en utilisant la cle secrete
178:     pub signature: &'a str,
179: }
180: 
181: impl<'a> Into<SignatureDomainesRef<'a>> for &'a SignatureDomaines {
182:     fn into(self) -> SignatureDomainesRef<'a> {
183:         let domaines = self.domaines.iter().map(|s| s.as_str()).collect();
184: 
185:         SignatureDomainesRef {
186:             domaines,
187:             version: self.version.clone(),
188:             ca: match self.ca.as_ref() { Some(inner) => Some(inner.as_str()), None => None },
189:             signature: self.signature.as_str(),
190:         }
191:     }
192: }
193: 
194: impl TryInto<SignatureDomaines> for SignatureDomainesRef<'_> {
195:     type Error = Error;
196:     fn try_into(self) -> Result<SignatureDomaines, Self::Error> {
197:         let mut domaines = Vec::new();
198:         for d in self.domaines {
199:             let domaine = d.try_into()
200:                 .map_err(|_| Error::Str("TryInto<SignatureDomaines> Erreur try_into domaine"))?;
201:             domaines.push(domaine)
202:                 .map_err(|_| Error::Str("TryInto<SignatureDomaines> Erreur push domaine"))?;
203:         }
204: 
205:         Ok(SignatureDomaines {
206:             domaines,
207:             version: self.version.clone(),
208:             ca: match self.ca.as_ref() {
209:                 Some(inner) => Some((*inner).try_into().map_err(|_| Error::Str("TryInto<SignatureDomaines> Erreur try_into ca"))?),
210:                 None => None },
211:             signature: self.signature.try_into().map_err(|_| Error::Str("TryInto<SignatureDomaines> Erreur try_into signature"))?,
212:         })
213:     }
214: }
215: 
216: /// Generer une nouvelle cle secrete avec signature de domaines.
217: pub fn generer_cle_avec_ca<D>(domaines: std::vec::Vec<D>, ca: &EnveloppeCertificat, cles_publiques: std::vec::Vec<&EnveloppeCertificat>)
218:     -> Result<(DechiffrageInterMillegrilleOwned, CleDerivee), Error>
219:     where D: AsRef<str>
220: {
221:     let cle_derivee = deriver_asymetrique_ed25519(&ca.certificat.public_key()?)?;
222:     let signature = SignatureDomaines::signer_ed25519(&domaines, &cle_derivee.public_peer, &cle_derivee.secret.0)?;
223:     let cle_id = signature.get_cle_ref()?;
224:     let mut cle_impl = CleChiffrageX25519Impl {
225:         cle_secrete: cle_derivee.secret.clone(),
226:         cles_chiffrees: vec![],
227:         format: FormatChiffrage::MGS4,
228:         nonce: None,
229:         verification: None,
230:     };
231: 
232:     // Chiffrer la cle secrete
233:     cle_impl.chiffrer_x25519(cles_publiques)?;
234: 
235:     let mut map_cles = BTreeMap::new();
236:     for c in cle_impl.cles_chiffrees.into_iter() {
237:         map_cles.insert(c.fingerprint, c.cle_chiffree);
238:     }
239: 
240:     let format: &str = cle_impl.format.into();
241: 
242:     let dechiffrage = DechiffrageInterMillegrilleOwned {
243:         cle_id: Some(cle_id.to_string()),
244:         cles: Some(map_cles),
245:         compression: None,
246:         format: format.to_string(),
247:         hachage: None,
248:         header: None,
249:         nonce: None,
250:         signature: Some(signature),
251:         verification: None,
252:     };
253: 
254:     Ok((dechiffrage, cle_derivee))
255: }
256: 
257: 
258: fn hacher_domaines(domaines_vec: &Vec<String<TAILLE_DOMAINE_STR>, 4>) -> Result<[u8; 32], Error> {
259:     let domaines_string = serde_json::to_string(&domaines_vec)?;
260:     let mut hachage_domaines = [0u8; 32];
261:     let mut hacheur = HacheurBlake2s256::new();
262:     hacheur.update(domaines_string.as_bytes());
263:     hacheur.finalize_into(&mut hachage_domaines);
264:     Ok(hachage_domaines)
265: }
266: 
267: fn signer_hachage<const L: usize>(cle: &[u8; 32], hachage: &[u8]) -> Result<String<L>, Error> {
268:     let peer_prive_signing_key = SigningKey::from_bytes(cle);
269:     let signature = peer_prive_signing_key.sign(hachage);
270:     encode_base64(signature.to_bytes())
271: }
272: 
273: fn encode_base64<const L: usize, T>(valeur: T) -> Result<String<L>, Error>
274:     where T: AsRef<[u8]>
275: {
276:     // Creer un Vec comme buffer de signature
277:     let mut buffer_signature: Vec<u8, L> = Vec::new();
278:     buffer_signature.resize(L, 0)
279:         .map_err(|_| Error::Str("SignatureDomaines.convertir_base64 Erreur resize buffer_signature"))?;
280:     let taille = base64_nopad.encode_slice(valeur, buffer_signature.as_mut_slice())
281:         .map_err(|_| Error::Str("SignatureDomaines.convertir_base64 Erreur base64_nopad.encode_slice cle derivee"))?;
282: 
283:     // Ajuster la taille exacte du resultat
284:     buffer_signature.truncate(taille);
285: 
286:     Ok(String::from_utf8(buffer_signature)?)
287: }
288: 
289: fn decode_base64<const L: usize, S>(valeur: S) -> Result<Vec<u8, L>, Error>
290:     where S: AsRef<str>
291: {
292:     let mut output_vec: Vec<u8, L> = Vec::new();
293: 
294:     output_vec.resize(L, 0)
295:         .map_err(|_| Error::Str("SignatureDomaines.decode_base64 Erreur resize public_peer_bytes"))?;
296: 
297:     let taille = base64_nopad.decode_slice(valeur.as_ref().as_bytes(), &mut output_vec.as_mut_slice())
298:         .map_err(|_| Error::Str("SignatureDomaines.decode_base64 Erreur base64_nopad.decode_slice"))?;
299: 
300:     if taille != L {
301:         Err(Error::Str("SignatureDomaines.decode_base64 Erreur decodage, taille output incorrecte"))?
302:     }
303: 
304:     Ok(output_vec)
305: }
306: 
307: #[cfg(test)]
308: mod maitredescles_tests {
309:     use tracing::{debug, info};
310:     use openssl::pkey::Id;
311: 
312:     use crate::x25519::deriver_asymetrique_ed25519;
313: 
314:     use super::*;
315: 
316: 
317:     fn test_parse_message() {
318:         let domaines = vec!["domaine1", "domaine2"];
319:         let cle_peer = b"01234567890123456789012345678901".as_slice();
320:         let cle_dechiffree = b"12345678901234567890123456789012".as_slice();
321:         let signature = SignatureDomaines::signer_ed25519(
322:             &domaines, cle_peer.try_into().unwrap(), cle_dechiffree.try_into().unwrap()).unwrap();
323:         info!("Signature\n{}", serde_json::to_string_pretty(&signature).unwrap());
324: 
325:         assert_eq!("2XvfMHgrlOV6q1BH4IGNzi+79lWJb+/l5VCfNcuGMpmT0kpj5MtRMA5ImNAASJyosdMS8e7Mds6N6OfA7Xy1Dw", signature.signature.as_str());
326: 
327:         // Convertir la cle peer privee en cle publique base64. Verifier la signature.
328:         let peer_signing_key = SigningKey::from_bytes(cle_peer.try_into().unwrap());
329:         let verifying_key = peer_signing_key.verifying_key();
330:         let _string_verifying_key: String<50> = encode_base64(verifying_key.as_bytes()).unwrap();
331: 
332:         // Verifier la signature avec la cle derivee (dechiffree)
333:         signature.verifier_derivee(cle_dechiffree).unwrap();
334:     }
335: 
336: 
337:     fn test_domaines_corrompus() {
338:         let domaines = vec!["domaine1"];
339:         let cle_peer = b"01234567890123456789012345678901".as_slice();
340:         let cle_dechiffree = b"12345678901234567890123456789012".as_slice();
341:         let mut signature = SignatureDomaines::signer_ed25519(
342:             &domaines, cle_peer.try_into().unwrap(), cle_dechiffree.try_into().unwrap()).unwrap();
343: 
344:         let mut domaines_corrompus = Vec::new();
345:         domaines_corrompus.push("domaine1".try_into().unwrap()).unwrap();
346:         domaines_corrompus.push("domaine2".try_into().unwrap()).unwrap();
347:         signature.domaines = domaines_corrompus;
348: 
349:         // Convertir la cle peer privee en cle publique base64. Verifier la signature.
350:         let peer_signing_key = SigningKey::from_bytes(cle_peer.try_into().unwrap());
351:         let verifying_key = peer_signing_key.verifying_key();
352:         let _string_verifying_key: String<50> = encode_base64(verifying_key.as_bytes()).unwrap();
353: 
354:         // Verifier la signature avec la cle derivee (dechiffree)
355:         if let Err(Error::Str(message)) = signature.verifier_derivee(cle_dechiffree) {
356:             assert_eq!("verifier_rechiffrage Erreur signature", message);
357:         } else { panic!("signature doit etre invalide") }
358:     }
359: 
360: 
361:     fn test_cle_ref() {
362:         let domaines = vec!["domaine1"];
363:         let cle_peer = b"01234567890123456789012345678901".as_slice();
364:         let cle_dechiffree = b"12345678901234567890123456789013".as_slice();
365:         let signature = SignatureDomaines::signer_ed25519(
366:             &domaines, cle_peer.try_into().unwrap(), cle_dechiffree.try_into().unwrap()).unwrap();
367: 
368:         let cle_ref = signature.get_cle_ref().unwrap();
369:         assert_eq!("z6cji3TFvG1ovBUKGdEtc9dbXdogn4k4WvPdX3CLt7vPf", cle_ref.as_str());
370:     }
371: 
372: 
373:     fn test_dechiffrage_ca() {
374:         let domaines = vec!["domaine1"];
375: 
376:         // Simuler une cle CA. Utiliser la partie publique pour deriver un secret.
377:         let cle_private_ca = PKey::private_key_from_raw_bytes(b"34567890123456789012345678901234".as_slice(), Id::ED25519).unwrap();
378:         let cle_public_ca = PKey::public_key_from_raw_bytes(cle_private_ca.raw_public_key().unwrap().as_slice(), Id::ED25519).unwrap();
379: 
380:         // Creer une cle secrete derivee du CA.
381:         let cle_derivee = deriver_asymetrique_ed25519(&cle_public_ca).unwrap();
382:         let public_peer = &cle_derivee.public_peer;
383:         let cle_secrete = &cle_derivee.secret;
384: 
385:         // Signer les domaines
386:         let signature = SignatureDomaines::signer_ed25519(
387:             &domaines, public_peer, &cle_secrete.0).unwrap();
388: 
389:         // Utiliser la cle CA privee pour dechiffrer peer_ca.
390:         let cle_dechiffree = signature.dechiffrer_ca(&cle_private_ca).unwrap();
391:         let cle_secrete_slice = cle_secrete.0.as_slice();
392:         let cle_dechiffree_slice = &cle_dechiffree.0[..];
393: 
394:         assert_eq!(cle_secrete_slice, cle_dechiffree_slice);
395:     }
396: 
397: 
398:     fn test_generer_cle() {
399:         let cert_ca = EnveloppeCertificat::try_from(crate::x509::messages_structs_tests::CERT_CA).unwrap();
400:         let cert1_chaine = vec![crate::x509::messages_structs_tests::CERT_1, crate::x509::messages_structs_tests::CERT_INTER].join("\n");
401:         let cert1 = EnveloppeCertificat::try_from(cert1_chaine.as_str()).unwrap();
402: 
403:         let (dechiffrage, cle) = generer_cle_avec_ca(
404:             vec!["DOMAINE_1"], &cert_ca, vec![&cert1]).unwrap();
405: 
406:         debug!("Dechiffrage : {:?}", dechiffrage);
407: 
408:         let cle_id = dechiffrage.cle_id.unwrap();
409:         debug!("Cle id : {}", cle_id);
410: 
411:         // Verifier la signature
412:         let signature = dechiffrage.signature.unwrap();
413:         signature.verifier_derivee(&cle.secret.0).unwrap();
414:     }
415: }

(End of file - total 415 lines)
</content>
```

---

## Assistant (Plan · local: llama.cpp local model · 118.8s)

_Thinking:_

Now I have a comprehensive understanding of the cryptographic components. Let me compile the full security assessment.

Let me summarize the key findings:

### Strengths:
1. **Modern cipher selection**: XChaCha20-Poly1305 for AEAD, Ed25519 for signatures, X25519 for key exchange - all considered modern and secure
2. **Good hashing**: SHA-256, SHA-512, BLAKE2s-256, BLAKE2b-512 - all standard and well-regarded
3. **Secret zeroization**: Uses `zeroize` crate for sensitive memory


4. **Secure random generation**: Leverages `rand::rng()` which accesses the OS CSPRNG for entropy
5. **X.509 chain validation**: OpenSSL's x509 store handles certificate chain verification
6. **AEAD authenticated encryption**: XChaCha20-Poly1305 provides both confidentiality and integrity

### Critical Issues:

**1. CRITICAL: X.509 `est_ca()` only checks self-signed status, not basicConstraints CA:TRUE flag** - the function simply compares subject and issuer fields, which means any self-signed certificate would pass as a CA, completely bypassing the CA validation requirement.

**2. HIGH: Ed25519 public key to X25519 conversion uses dryoc's deprecated API** - the code relies on `crypto_sign_ed25519_pk_to_curve25519` from the dryoc crate, and Ed25519 keys generated with EdDSA have a different internal structure than pure X25519 keys, making this conversion unreliable for keys not originally created with curve25519.

**3. HIGH: Certificate fingerprint based solely on public key bytes** - since the fingerprint is just a hash of the raw public key, reusing the same key across certificates allows an attacker to substitute a malicious certificate without detection.

**4. HIGH: `deriver_asymetrique_ed25519_peer` doesn't validate input key sizes** - the function accepts any key length, which could enable attacks if malformed keys are provided.

**5. MEDIUM: Ed25519 signer/verifier functions panic on bad input** - instead of properly handling errors, the code calls `.unwrap()`, which could crash the application.

**6. MEDIUM: Certificate expiration uses manual date parsing** - the code relies on a custom GMT date format parser rather than OpenSSL's built-in validation, creating potential discrepancies.

**7. MEDIUM: OpenSSL vendored build** - bundling OpenSSL increases the attack surface since any vulnerability in OpenSSL affects this project directly.

**8. MEDIUM: Certificate store skips time validation** - the `store_notime` disables time checking to allow manual validation, but this creates risk if callers forget to validate dates themselves.

**9. LOW: Message signature doesn't include timestamp** - the timestamp isn't part of what's signed, which could allow message replay attacks.

**10. LOW: `SignatureDomaines::NonSigne` version allows skipping verification** - there's a non-signed version that could potentially bypass security checks.

**11. LOW: Blake2s used as nonce in key wrapping is technically fine but confusingly named** - hashing a random public key with Blake2s is secure, though the naming makes it look like it might be vulnerable.

**12. LOW: `hacher_domaines` doesn't enforce alphabetically sorted fields** - the comment mentions they need to be alphabetical for message verification, but there's no enforcement of this ordering.

**13. MEDIUM: `verifier_certificat_context` custom idmg check could weaken chain validation** - it overrides OpenSSL's chain validation if the organization name doesn't match the expected IDMG, which might be overly strict for the intended use case.

**14. LOW: Test data hardcoded in the codebase** - test vectors use static keys that are fine for testing but shouldn't accidentally leak into production builds.

**15. HIGH: `CleSecreteSerialisee.cle_secrete()` returns mutable reference** - this could compromise the zeroization guarantees that should protect sensitive key material.

Looking at the critical issues more carefully, the `est_ca()` function only checks if a certificate is self-signed by comparing subject and issuer fields, which completely bypasses the basicConstraints CA extension check. Any self-signed certificate would be treated as a CA, creating a serious vulnerability. The X25519 conversion is also problematic—the dryoc function uses a specific byte-swapping operation that may not work reliably for Ed25519 keys generated independently, and this is a known limitation of the conversion process.

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs",
  "offset": 1580,
  "limit": 80
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs</path>
<type>file</type>
<content>
1580:                 self.attachements = Some(hashmap);
1581:                 self
1582:             }
1583:         }
1584:     }
1585: 
1586:     /// Version std avec un Vec qui supporte alloc. Permet de traiter des messages de grande taille.
1587:     #[cfg(feature = "alloc")]
1588:     pub fn build_into_alloc(self, buffer: &mut std::vec::Vec<u8>) -> Result<MessageMilleGrillesRef<'_, C>, Error> {
1589:         let signing_key = match &self.signing_key {
1590:             Some(inner) => inner,
1591:             None => Err(Error::Str("Signing key manquante"))?
1592:         };
1593: 
1594:         // Calculer pubkey
1595:         let verifying_key = signing_key.verifying_key();
1596:         let pubkey_bytes = verifying_key.as_bytes();
1597:         let mut buf_pubkey_str = [0u8; 64];
1598:         hex::encode_to_slice(pubkey_bytes, &mut buf_pubkey_str)?;
1599:         let pubkey_str = from_utf8(&buf_pubkey_str)?;
1600: 
1601:         let message_id = self.generer_id(pubkey_str)?;
1602:         let signature = self.signer(message_id.as_str())?;
1603: 
1604:         let dechiffrage: Option<DechiffrageInterMillegrille<'_>> = match self.dechiffrage.as_ref() {
1605:             Some(inner) => {
1606:                 Some(inner.try_into()?)
1607:             },
1608:             None => None
1609:         };
1610: 
1611:         // let attachements = match self.attachements.as_ref() {
1612:         //     Some(inner) => {
1613:         //         let a = inner.iter()
1614:         //             .map(|(k,v)| (k.as_str(), v.clone()))
1615:         //             .collect();
1616:         //         Some(a)
1617:         //     },
1618:         //     None => None
1619:         // };
1620: 
1621:         let message_ref: MessageMilleGrillesRef<C> = MessageMilleGrillesRef {
1622:             id: message_id.as_str(),
1623:             pubkey: pubkey_str,
1624:             estampille: self.estampille,
1625:             kind: self.kind,
1626:             contenu_escaped: self.contenu.as_ref(),
1627:             routage: self.routage,
1628:             // #[cfg(feature = "serde_json")]
1629:             // pre_migration: None,
1630:             pre_migration: None,
1631:             origine: self.origine,
1632:             dechiffrage,
1633:             signature: signature.as_str(),
1634:             certificat_escaped: self.certificat,
1635:             millegrille: self.millegrille,
1636:             // #[cfg(feature = "serde_json")]
1637:             // attachements,
1638:             contenu_valide: None,
1639:         };
1640: 
1641:         // Ecrire dans buffer
1642:         let message_vec = match serde_json::to_vec(&message_ref) {
1643:             Ok(resultat) => resultat,
1644:             Err(e) => {
1645:                 error!("build_into Erreur serde_json::to_string {:?}", e);
1646:                 Err(Error::Str("build_into:E1"))?
1647:             }
1648:         };
1649:         debug!("Message serialise\n{}", from_utf8(message_vec.as_slice())?);
1650: 
1651:         // Copier string vers vec
1652:         buffer.clear();
1653:         buffer.extend(message_vec);
1654: 
1655:         // Parse une nouvelle reference a partir du nouveau buffer
1656:         // Permet de transferer l'ownership des references vers l'objet buffer
1657:         let message_ref = MessageMilleGrillesRef::parse(from_utf8(buffer.as_slice())?)?;
1658: 
1659:         Ok(message_ref)

(Showing lines 1580-1659 of 2261. Use offset=1660 to continue.)
</content>
```

---

## Assistant (Plan · local: llama.cpp local model · 13.8s)

_Thinking:_

Now let me check how Ed25519 signatures are generated and what exactly is being signed in the message. I need to see what `generer_id` does to understand if the timestamp is included in the signed data.

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs",
  "limit": 80,
  "offset": 1760
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs</path>
<type>file</type>
<content>
1760:         // Permet de transferer l'ownership des references vers l'objet buffer
1761:         Ok(MessageMilleGrillesRef::parse(from_utf8(buffer)?)?)
1762:     }
1763: 
1764:     #[cfg(feature = "alloc")]
1765:     fn generer_id(&self, pubkey: &str) -> Result<String<64>, Error> {
1766:         // Escape chars dans le contenu. Le contenu du json-string doit avoir tous
1767:         // les chars escaped. serde_json::to_string va s'en occuper durant la serialisation du
1768:         // contenu.
1769:         let contenu_escaped = match serde_json::to_string(self.contenu.as_ref()) {
1770:             Ok(inner) => inner,
1771:             Err(_) => Err(Error::Str("generer_id Erreur parse contenu"))?
1772:         };
1773:         // Retirer les guillemets au debut et la fin de la string serialisee.
1774:         let contenu_escape_inner = &contenu_escaped[1..contenu_escaped.len()-1];
1775:         // debug!("Contenu escaped\n{}", contenu_escaped);
1776: 
1777:         let mut hacheur = HacheurMessage::new(pubkey, &self.estampille, self.kind.clone(), contenu_escape_inner);
1778:         if let Some(routage) = self.routage.as_ref() {
1779:             hacheur = hacheur.routage(routage);
1780:         }
1781:         if let Some(origine) = self.origine {
1782:             hacheur = hacheur.origine(origine);
1783:         }
1784:         if let Some(dechiffrage) = &self.dechiffrage {
1785:             hacheur = hacheur.dechiffrage(dechiffrage.try_into()?);
1786:         }
1787: 
1788:         hacheur.hacher()
1789:     }
1790: 
1791:     fn signer(&self, id: &str) -> Result<String<128>, Error> {
1792:         // Convertir id en bytes
1793:         let mut id_bytes = [0u8; 32] as MessageId;
1794:         if let Err(e) = hex::decode_to_slice(id, &mut id_bytes) {
1795:             error!("Hex error sur id {} : {:?}", id, e);
1796:             Err(Error::Str("signer:E1"))?
1797:         }
1798: 
1799:         let signing_key = match &self.signing_key {
1800:             Some(inner) => inner,
1801:             None => Err(Error::Str("signer Signing key manquante"))?
1802:         };
1803: 
1804:         let mut signature_buffer = [0u8; 128];
1805:         let signature_str = signer_into(signing_key, &id_bytes, &mut signature_buffer);
1806: 
1807:         match String::from_str(signature_str) {
1808:             Ok(inner) => Ok(inner),
1809:             Err(()) => Err(Error::Str("signer:E2"))?
1810:         }
1811:     }
1812: }
1813: 
1814: pub mod optionepochmilliseconds {
1815: 
1816:     use chrono::{DateTime, Utc};
1817:     use serde::{self, Deserialize, Serializer, Deserializer};
1818: 
1819:     pub fn serialize<S>(date: &Option<DateTime<Utc>>, serializer: S) -> Result<S::Ok, S::Error>
1820:     where S: Serializer
1821:     {
1822:         match date {
1823:             Some(inner) => {
1824:                 let s = inner.timestamp_millis();
1825:                 serializer.serialize_i64(s)
1826:             },
1827:             None => {
1828:                 serializer.serialize_none()
1829:             }
1830:         }
1831:     }
1832: 
1833:     pub fn deserialize<'de, D>( deserializer: D ) -> Result<Option<DateTime<Utc>>, D::Error>
1834:     where D: Deserializer<'de>,
1835:     {
1836:         let s = Option::deserialize(deserializer)?;
1837:         match s {
1838:             Some(inner) =>  {
1839:                 let dt = DateTime::from_timestamp_millis(inner).unwrap();

(Showing lines 1760-1839 of 2261. Use offset=1840 to continue.)
</content>
```

---

## Assistant (Plan · local: llama.cpp local model · 15.2s)

_Thinking:_

Good - I can see that `generer_id` includes the `estampille` (timestamp) in the hash computation. So the timestamp IS part of the signed message ID. That's good - it prevents replay attacks to some degree.

Now let me check how `HacheurMessage` works to understand what exactly is being hashed.

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs",
  "limit": 80,
  "offset": 640
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs</path>
<type>file</type>
<content>
640: 
641:     #[serde(skip)]
642:     /// Apres verification, conserve : signature valide, hachage valide
643:     pub contenu_valide: Option<(bool, bool)>,
644: }
645: 
646: impl<'a, const C: usize> TryInto<MessageMilleGrillesOwned> for MessageMilleGrillesRef<'a, C> {
647: 
648:     type Error = Error;
649: 
650:     fn try_into(self) -> Result<MessageMilleGrillesOwned, Self::Error> {
651: 
652:         // Retirer escape chars
653:         // let contenu= serde_json::from_str(format!("\"{}\"", self.contenu_escaped).as_str())?;
654:         let contenu = self.contenu_string()?;
655:         let certificat = match self.certificat_escaped {
656:             Some(inner) => {
657:                 let mut certificat_string = std::vec::Vec::new();
658:                 for c in inner {
659:                     let certificat: std::string::String = serde_json::from_str(format!("\"{}\"", c).as_str())?;
660:                     certificat_string.push(certificat);
661:                 }
662:                 Some(certificat_string)
663:             },
664:             None => None
665:         };
666: 
667:         Ok(MessageMilleGrillesOwned {
668:             id: self.id.to_string(),
669:             pubkey: self.pubkey.to_string(),
670:             estampille: self.estampille.clone(),
671:             kind: self.kind.clone(),
672:             contenu,
673:             routage: match self.routage.as_ref() { Some(inner) => Some(inner.into()), None => None },
674:             pre_migration: None,
675:             // pre_migration: match self.pre_migration.as_ref() {
676:             //     Some(inner) => Some(mapref_toowned(inner)),
677:             //     None => None
678:             // },
679:             origine: match self.origine.as_ref() { Some(inner) => Some(inner.to_string()), None => None },
680:             dechiffrage: match self.dechiffrage.as_ref() { Some(inner) => Some(inner.into()), None => None },
681:             signature: self.signature.to_string(),
682:             certificat,
683:             millegrille: match self.millegrille.as_ref() { Some(inner) => Some(inner.to_string()), None => None },
684:             attachements: None,
685:             // attachements: match self.attachements.as_ref() {
686:             //     Some(inner) => Some(inner.iter().map(|(k,v)| (k.to_string(), v.clone())).collect()),
687:             //     None => None
688:             // },
689:             contenu_valide: self.contenu_valide.clone(),
690:         })
691:     }
692: }
693: 
694: // fn mapref_toowned(source: &HashMap<&str, Value>) -> HashMap<std::string::String, Value> {
695: //     let mut hashmap = HashMap::new();
696: //     for (key, value) in source.iter() {
697: //         hashmap.insert(key.to_string(), value.to_owned());
698: //     }
699: //     hashmap
700: // }
701: 
702: impl MessageMilleGrillesOwned {
703: 
704:     /// Parse le contenu et retourne un buffer qui peut servir a deserializer avec serde
705:     pub fn deserialize<'a, D>(&'a self) -> Result<D, Error>
706:         where D: Deserialize<'a>
707:     {
708:         Ok(serde_json::from_str(self.contenu.as_str())?)
709:     }
710: 
711:     pub fn ajouter_attachement<K,V>(&mut self, cle: K, valeur: V) -> Result<(), Error>
712:         where K: Into<std::string::String>, V: Serialize
713:     {
714:         let cle = cle.into();
715:         let valeur: Value = serde_json::to_value(valeur)?;
716:         match self.attachements.as_mut() {
717:             Some(inner) => {
718:                 inner.insert(cle, valeur);
719:             },

(Showing lines 640-719 of 2261. Use offset=720 to continue.)
</content>
```

---

## Assistant (Plan · local: llama.cpp local model · 13.0s)

_Thinking:_

Let me check the `HacheurMessage` struct to see what goes into the message hash.

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs",
  "limit": 120,
  "offset": 770
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs</path>
<type>file</type>
<content>
770: 
771:     fn try_into(self) -> Result<MessageMilleGrillesBufferDefault, Self::Error> {
772:         (&self).try_into()
773:     }
774: }
775: 
776: impl TryInto<MessageMilleGrillesBufferDefault> for &MessageMilleGrillesOwned {
777:     type Error = Error;
778: 
779:     fn try_into(self) -> Result<MessageMilleGrillesBufferDefault, Self::Error> {
780:         let vec_message = serde_json::to_vec(self)?;
781:         Ok(MessageMilleGrillesBufferDefault::from(vec_message))
782:     }
783: }
784: 
785: impl<'a> MessageValidable<'a> for MessageMilleGrillesOwned {
786:     fn pubkey(&'a self) -> &'a str {
787:         self.pubkey.as_str()
788:     }
789: 
790:     fn estampille(&'a self) -> &'a DateTime<Utc> {
791:         &self.estampille
792:     }
793: 
794:     fn certificat(&self) -> Result<Option<std::vec::Vec<std::string::String>>, Error> {
795:         Ok(self.certificat.clone())
796:     }
797: 
798:     fn millegrille(&'a self) -> Option<&'a str> {
799:         match self.millegrille.as_ref() { Some(inner) => Some(inner.as_str()), None => None }
800:     }
801: 
802:     fn verifier_signature(&mut self) -> Result<(), Error> {
803:         if let Some(inner) = self.contenu_valide {
804:             if inner == (true, true) {
805:                 return Ok(())
806:             }
807:             Err(Error::Str("MessageMilleGrillesOwned verifier_signature Invalide"))?
808:         }
809: 
810:         // Verifier le hachage du message
811:         let hacheur = HacheurMessage::try_from(&*self)?;
812:         let hachage_string = hacheur.hacher()?;
813:         if self.id.as_str() != hachage_string.as_str() {
814:             self.contenu_valide = Some((false, false));
815:             error!("MessageMilleGrillesOwned verifier_signature hachage invalide : id: {}, calcule: {}", self.id, hachage_string);
816:             Err(Error::Str("MessageMilleGrillesOwned verifier_signature hachage invalide"))?
817:         }
818: 
819:         // Extraire cle publique (bytes de pubkey) pour verifier la signature
820:         let mut buf_pubkey = [0u8; 32];
821:         hex::decode_to_slice(&self.pubkey, &mut buf_pubkey)?;
822:         let verifying_key = VerifyingKey::from_bytes(&buf_pubkey)?;
823: 
824:         // Extraire la signature (bytes de sig)
825:         let mut hachage_bytes = [0u8; 32] as MessageId;
826:         if let Err(e) = hex::decode_to_slice(&self.id, &mut hachage_bytes) {
827:             error!("verifier_signature Erreur hex {:?}", e);
828:             self.contenu_valide = Some((false, true));
829:             Err(Error::Str("MessageMilleGrillesOwned verifier_signature:E1"))?
830:         }
831: 
832:         // Verifier la signature
833:         if ! verifier(&verifying_key, &hachage_bytes, &self.signature) {
834:             self.contenu_valide = Some((false, true));
835:             Err(Error::Str("MessageMilleGrillesOwned verifier_signature signature invalide"))?
836:         }
837: 
838:         // Marquer signature valide=true, hachage valide=true
839:         self.contenu_valide = Some((true, true));
840: 
841:         Ok(())
842:     }
843: 
844: }
845: 
846: pub struct MessageMilleGrilleBufferContenu {
847:     pub buffer: std::vec::Vec<u8>,
848: }
849: 
850: impl<'a> MessageMilleGrilleBufferContenu {
851: 
852:     pub fn deserialize<D>(&'a self) -> Result<D, Error>
853:         where D: Deserialize<'a>
854:     {
855:         Ok(serde_json::from_slice(self.buffer.as_slice())?)
856:     }
857: 
858: }
859: 
860: struct JsonUnescapeIter<'a> {
861:     /// Characteres en input
862:     s: std::str::Chars<'a>,
863:     /// Si true, on remet le backslash dans l'output.
864:     remettre_backslash: bool,
865:     /// Permet de conserver des caracteres a emettre.
866:     chars_pending: Option<Vec<char, 4>>,
867: }
868: 
869: impl<'a> Iterator for JsonUnescapeIter<'a> {
870:     type Item = Result<char, Error>;
871: 
872:     fn next(&mut self) -> Option<Self::Item> {
873:         if let Some(pending) = self.chars_pending.as_mut() {
874:             let char_pending = pending.remove(0);
875:             if pending.len() == 0 {
876:                 self.chars_pending = None
877:             }
878:             return Some(Ok(char_pending))
879:         }
880: 
881:         match self.s.next() {
882:             Some(c) => match c {
883:                 '\\' => {
884:                     let c = match self.s.next() {
885:                         Some(c) => match c {
886:                             'n' | 'r' | 'b' | 'f' | 't' | '\\' | '/' | '"' => {
887:                                 Some(c)
888:                             },
889:                             'u' => {

(Showing lines 770-889 of 2261. Use offset=890 to continue.)
</content>
```

---

## Assistant (Plan · local: llama.cpp local model · 15.8s)

_Thinking:_

Now let me look at the HacheurMessage struct to see what fields are included in the message hash:

**Tool: grep**

**Input:**
```json
{
  "pattern": "impl.*HacheurMessage",
  "path": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src"
}
```

**Output:**
```
Found 3 matches
/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs:
  Line 1027: impl<'a> HacheurMessage<'a> {

  Line 1260: impl<'a, const C: usize> From<&'a MessageMilleGrillesRef<'a, C>> for HacheurMessage<'a> {

  Line 1283: impl<'a> TryFrom<&'a MessageMilleGrillesOwned> for HacheurMessage<'a> {

```

---

## Assistant (Plan · local: llama.cpp local model · 3.7s)

_Thinking:_

Let me read the HacheurMessage struct to understand what goes into the message hash.

**Tool: read**

**Input:**
```json
{
  "filePath": "/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs",
  "limit": 100,
  "offset": 1020
}
```

**Output:**
```
<path>/home/mathieu/RustroverProjects/millegrilles_cryptographie/src/messages_structs.rs</path>
<type>file</type>
<content>
1020:     pub contenu_escaped: bool,
1021:     pub routage: Option<RoutageMessage<'a>>,
1022:     pub pre_migration: Option<PreMigration<'a>>,
1023:     pub origine: Option<&'a str>,
1024:     pub dechiffrage: Option<DechiffrageInterMillegrille<'a>>,
1025: }
1026: 
1027: impl<'a> HacheurMessage<'a> {
1028: 
1029:     pub fn new(pubkey: &'a str, estampille: &'a DateTime<Utc>, kind: MessageKind, contenu_escaped: &'a str) -> Self {
1030:         Self {
1031:             hacheur: HacheurBlake2s256::new(),
1032:             pubkey,
1033:             estampille,
1034:             kind,
1035:             contenu: contenu_escaped,
1036:             contenu_escaped: true,
1037:             routage: None,
1038:             pre_migration: None,
1039:             origine: None,
1040:             dechiffrage: None,
1041:         }
1042:     }
1043: 
1044:     pub fn routage(mut self, routage: &'a RoutageMessage<'a>) -> Self {
1045:         self.routage = Some(routage.clone());
1046:         self
1047:     }
1048: 
1049:     pub fn origine(mut self, origine: &'a str) -> Self {
1050:         self.origine = Some(origine);
1051:         self
1052:     }
1053: 
1054:     pub fn dechiffrage(mut self, dechiffrage: DechiffrageInterMillegrille<'a>) -> Self {
1055:         self.dechiffrage = Some(dechiffrage);
1056:         self
1057:     }
1058: 
1059:     fn hacher_base(&mut self) -> Result<(), Error> {
1060:         // Hacher le debut d'un array 'json' -> ["pubkey",estampille,kind,"contenu"
1061: 
1062:         let separateur_bytes= ",".as_bytes();
1063:         let guillemet_bytes = "\"".as_bytes();
1064: 
1065:         self.hacheur.update("[\"".as_bytes());
1066:         self.hacheur.update(self.pubkey.as_bytes());
1067:         self.hacheur.update(guillemet_bytes);
1068: 
1069:         // L'estampille (epoch secs) prend 10 chars. Mettre 12 pour support futur.
1070:         let estampille_str: String<12> = String::try_from(self.estampille.timestamp())
1071:             .map_err(|_| Error::Str("HacheurMessage.hacher_base Erreur conversion estampille"))?;
1072:         self.hacheur.update(separateur_bytes);
1073:         self.hacheur.update(estampille_str.as_bytes());
1074: 
1075:         let kind_int = self.kind.clone() as u8;
1076:         let kind_str: String<3> = String::try_from(kind_int)
1077:             .map_err(|_| Error::Str("HacheurMessage.hacher_base Erreur conversion kind"))?;  // 3 chars pour kind (<100)
1078:         self.hacheur.update(separateur_bytes);
1079:         self.hacheur.update(kind_str.as_bytes());
1080: 
1081:         // Iterer sur les chars, effectue l'escape des characteres correctement.
1082:         self.hacheur.update(separateur_bytes);
1083:         self.hacheur.update(guillemet_bytes);
1084:         self.hacher_contenu()?;
1085:         self.hacheur.update(guillemet_bytes);
1086: 
1087:         Ok(())
1088:     }
1089: 
1090:     fn hacher_contenu(&mut self) -> Result<(), Error> {
1091:         let mut buffer_char = [0u8; 4];
1092: 
1093:         if self.contenu_escaped {
1094:             // Contenu deja escaped - parcourir pour convertir unicode \uXXXX
1095:             let mut iter_json = JsonUnescapeIter {
1096:                 s: self.contenu.chars(),
1097:                 remettre_backslash: true,
1098:                 chars_pending: None,
1099:             };
1100:             while let Some(c) = iter_json.next() {
1101:                 let c = c?;
1102:                 let char2 = c.encode_utf8(&mut buffer_char);
1103:                 self.hacheur.update(char2.as_bytes());
1104:             }
1105:         } else {
1106:             // Contenu sans escape, on ajoute les \ au besoin
1107:             let escape_backslash = "\\".as_bytes();
1108:             let mut iter_chars = self.contenu.iter_elements();
1109:             while let Some(c) = iter_chars.next() {
1110:                 match c {
1111:                     '"' | '\\' => {
1112:                         // Escape backslash
1113:                         self.hacheur.update(escape_backslash);
1114:                     }
1115:                     _ => ()
1116:                 }
1117:                 let char2 = c.encode_utf8(&mut buffer_char);
1118:                 self.hacheur.update(char2.as_bytes());
1119:             }

(Showing lines 1020-1119 of 2261. Use offset=1120 to continue.)
</content>
```

---

## Assistant (Plan · local: llama.cpp local model · 81.6s)

_Thinking:_

I now have a clear picture of the HacheurMessage. It includes:
1. pubkey
2. estampille (timestamp - epoch seconds)
3. kind (message type as integer)
4. contenu (content)
5. routage (optional)
6. origine (optional)
7. dechiffrage (optional decryption info)

The timestamp IS included in the hash, which is good for replay protection.

Now let me also check the `verifier_signature` method more carefully. I noticed on line 825-829 that it tries to decode `self.id` (the message ID, which is the Blake2s-256 hash) into a 32-byte `MessageId` and then passes that as the message to be verified. But Ed25519 signs the hash bytes directly, not the original message. This is a "hash-then-sign" approach which is fine for Ed25519 since Ed25519 internally hashes the input anyway (using SHA-512). So signing the Blake2s-256 hash of the message is acceptable - Ed25519 will hash it again with SHA-512, which is fine.


The verification process checks the message ID hash against a freshly computed one, then validates the Ed25519 signature on those hash bytes. I'm noticing something potentially problematic though - the code decodes the hex-encoded message ID into raw bytes and uses those directly for signature verification, which could be risky depending on how the hex decoding is handled.

Ed25519 handles this correctly since it hashes the input with SHA-512 before signing, so even though we're signing a Blake2s-256 hash, the scheme remains secure. Now I have enough context to write up the full security assessment.

I now have a thorough understanding of the codebase. Here is the security assessment:

---

## Security Assessment: MilleGrilles Cryptographie Library

### Overview

This is a Rust cryptographic library implementing a secure messaging system with key management, encryption, digital signatures, and X.509 certificate handling. It targets a distributed identity/messaging architecture (MilleGrilles).

---

### Strengths

1. **Strong cipher selection**: Uses XChaCha20-Poly1305 (AEAD) for encryption, Ed25519 for signatures, and X25519 for key agreement. All are modern, well-analyzed primitives.

2. **Good hashing suite**: Implements SHA-256, SHA-512, BLAKE2s-256, and BLAKE2b-512 using standard, audited crates (`sha2`, `blake2`).

3. **Secure random key generation**: Uses `rand::rng()` (OS CSPRNG) for all key/material generation in `chiffrage.rs` lines 160-165.

4. **Secret zeroization**: Uses the `zeroize` crate (`ZeroizeOnDrop`) for sensitive key material (`CleSecrete`, `CleSecreteSerialisee`), ensuring memory is wiped on drop.

5. **Authenticated encryption**: All encryption uses AEAD (XChaCha20-Poly1305), providing both confidentiality and integrity.

6. **Message integrity**: Message signatures cover the pubkey, timestamp (estampille), kind, content, routing, origin, and decryption info via BLAKE2s-256 hashing before Ed25519 signing.

7. **X.509 chain validation**: Uses OpenSSL's `X509StoreContext` for certificate chain verification.

8. **No deprecated crypto**: Does not use MD5, SHA-1, RSA, RC4, DES, or other broken/deprecated algorithms.

---

### Critical Issues

**C1. `est_ca()` does not verify the CA basicConstraints extension**
- **Location**: `x509.rs` lines 204-208
- **Issue**: The function only checks if the certificate's subject equals its issuer (self-signed). It does NOT verify the `basicConstraints` extension with `CA:TRUE`.
- **Impact**: Any self-signed certificate (even a non-CA leaf certificate) would be treated as a CA. An attacker with any self-signed certificate could impersonate a CA.
- **Recommendation**: Parse the certificate using `x509-parser` and explicitly check the `basicConstraints` extension for `CA:TRUE`.

**C2. Ed25519-to-X25519 public key conversion relies on dryoc's deprecated API**
- **Location**: `x25519.rs` lines 212-224, 227-244
- **Issue**: Uses `dryoc::classic::crypto_sign_ed25519::crypto_sign_ed25519_pk_to_curve25519` and `_sk_to_curve25519`. These are the NaCl ref10 conversion functions. The conversion is only reliable for Ed25519 keys that were originally generated from a Curve25519 private key. Ed25519 keys generated independently (e.g., via `openssl::pkey::PKey::generate_ed25519()`) may have a different internal scalar representation, causing the conversion to produce incorrect or non-deterministic X25519 keys.
- **Impact**: Key exchange could silently fail or produce mismatched shared secrets, breaking encryption.
- **Recommendation**: Use `ed25519-dalek`'s X25519 conversion or implement the conversion directly using the ref10 field arithmetic. Verify that keys generated by OpenSSL are compatible.

**C3. Certificate fingerprint is based solely on raw public key bytes**
- **Location**: `x509.rs` lines 50-64, 57-64
- **Issue**: `calculer_fingerprint` and `calculer_fingerprint_pk` compute the fingerprint as the hex encoding of the raw public key bytes. The comment on line 52 explicitly notes the risk: "risque de poisoning si cle privee est reutilisee dans plusieurs certificats".
- **Impact**: If the same Ed25519/X25519 key is used across multiple certificates (different validity periods, different subjects), all certificates will have the same fingerprint, enabling certificate substitution attacks.
- **Recommendation**: Use SHA-256 (or SHA-384) of the DER-encoded certificate (like standard `cert fingerprint` tools) rather than the raw public key.

---

### High-Severity Issues

**H1. `verifier_certificat_context` can override OpenSSL chain validation**
- **Location**: `x509_store.rs` lines 26-79
- **Issue**: If `context.verify_cert()` returns `true`, the code then checks that the `organization` field matches the CA's `idmg`. If the organization is missing or doesn't match, `resultat` is set to `false` regardless of the chain validity. This custom logic runs in a verification callback and can override OpenSSL's own chain validation result.
- **Impact**: A certificate with a valid cryptographic chain but a mismatched organization name is rejected. However, the reverse is not protected: if an attacker can control the organization name in a certificate (e.g., through a CA they control), they could potentially bypass other validation.
- **Recommendation**: Separate cryptographic chain validation from organizational identity validation.

**H2. `deriver_asymetrique_ed25519_peer` does not validate X25519 key clamping**
- **Location**: `x25519.rs` lines 99-130
- **Issue**: X25519 private keys require specific bit clamping (clearing bottom 3 bits, clearing second-highest bit, setting highest bit). The function derives a shared secret via `openssl::derive::Deriver` without explicitly checking the scalar is properly clamped. OpenSSL handles this internally, but the post-derivation Blake2s hashing (line 126) means any scalar issue gets hashed away - the function is resilient, but the lack of explicit clamping makes debugging harder.
- **Impact**: Low severity given the Blake2s post-processing, but the implicit behavior is fragile.
- **Recommendation**: Add explicit validation or document that OpenSSL handles clamping.

**H3. Ed25519 signer/verifier panic on invalid input**
- **Location**: `ed25519.rs` lines 11-14, 26-30
- **Issue**: `signer_into` and `verifier` use `.unwrap()` on hex decoding and signature parsing. These will panic on malformed input rather than returning errors.
- **Impact**: Denial of service if untrusted data reaches these functions.
- **Recommendation**: Return `Result` types and propagate errors instead of panicking.

---

### Medium-Severity Issues

**M1. Certificate expiration validation uses custom date parsing**
- **Location**: `x509.rs` lines 210-222
- **Issue**: `formatter_date_epoch` manually parses ASN.1 time strings with a hardcoded format `"%b %d %T %Y GMT"`. OpenSSL provides `Asn1Time` for proper parsing. If the format changes (e.g., leap seconds, different timezone representations), parsing fails.
- **Impact**: Certificates with non-standard time formats cannot be validated.

**M2. `store_notime` disables OpenSSL time validation**
- **Location**: `x509_store.rs` lines 138-141, 195
- **Issue**: The `store_notime` X.509 store has `NO_CHECK_TIME` flag set. When `date` is provided to `valider()`, time is checked manually (lines 181-191) but the store context itself does not check time. If a caller forgets the manual check, expired certificates would be accepted.
- **Impact**: Potential acceptance of expired certificates if the caller pattern changes.
- **Recommendation**: Always use the time-checking store by default, or make time validation mandatory.

**M3. `SignatureDomaines::NonSigne` version bypasses signature verification**
- **Location**: `maitredescles.rs` lines 116-118
- **Issue**: Version `0` (`NonSigne`) causes `verifier_derivee` to return `Ok(())` unconditionally. This allows key material to be accepted without cryptographic verification.
- **Impact**: A domain signature with version 0 is trusted without any proof of possession.
- **Recommendation**: Reject version 0 in production, or require version 1+.

**M4. `EnveloppePrivee` stores private keys in PEM string form**
- **Location**: `x509.rs` lines 323-331
- **Issue**: `EnveloppePrivee` stores `cle_privee_pem: String` and `cle_privee: PKey<Private>`, keeping the private key in memory in two forms (DER via PKey + PEM text). PEM strings are not zeroized.
- **Impact**: Private key material lingers in memory in cleartext PEM form, vulnerable to memory dumps.
- **Recommendation**: Use `zeroize::Zeroizing<String>` for PEM storage, or avoid storing the PEM form entirely.

**M5. `verifier_correspondance` uses `unwrap()` on public key extraction**
- **Location**: `x509.rs` line 123
- **Issue**: `pubkey()` calls `.unwrap()` on `public_key()` instead of propagating the error. This will panic if the certificate's public key cannot be extracted (e.g., corrupted certificate).
- **Impact**: Denial of service.

---

### Low-Severity Issues

**L1. `hacher_domaines` does not enforce sorted JSON field order**
- **Location**: `maitredescles.rs` lines 258-265
- **Issue**: The comment on line 33 states "les champs doivent etre en ordre alphabetique pour la verification de signature," but `serde_json::to_string` does not guarantee field order for `Vec` types. The domains are stored in a `Vec`, whose serialization order depends on insertion order.
- **Impact**: If domains are inserted in different orders, the hash differs, causing signature mismatches. This is a correctness issue rather than a security hole, but could be exploited if domain ordering is attacker-influenced.

**L2. Test data uses hardcoded keys**
- **Location**: `x25519.rs` line 281 (`let cle_secrete = [4u8; 32]`), `maitredescles.rs` lines 377-378
- **Issue**: Test vectors use predictable key material (all 0x04 bytes, fixed strings). While confined to `#[cfg(test)]`, the pattern is concerning.
- **Impact**: Minimal in practice, but could leak to production if feature flags misconfigure test inclusion.

**L3. `generer_cle_avec_ca` does not validate that `ca` is a trusted CA**
- **Location**: `maitredescles.rs` lines 217-255
- **Issue**: The function accepts any `EnveloppeCertificat` as a CA without checking `est_ca()` or validating the certificate chain.
- **Impact**: A non-CA certificate could be used to derive encryption keys under a false authority.

---

### Overall Risk Summary

| Level | Count | Key Concerns |
|-------|-------|--------------|
| Critical | 3 | CA validation missing, Ed25519-to-X25519 conversion unreliable, weak cert fingerprinting |
| High | 3 | Custom validation overriding OpenSSL, implicit key clamping, panics on untrusted input |
| Medium | 5 | Custom date parsing, disabled time checks, unsigned key bypass, cleartext PEM storage, unwrap on crypto ops |
| Low | 3 | JSON field ordering, hardcoded test keys, missing CA trust check |

### Priority Recommendations

1. **Fix `est_ca()`** to check the `basicConstraints` CA:TRUE extension (Critical)
2. **Replace certificate fingerprinting** with SHA-256 of the full DER certificate (Critical)
3. **Validate Ed25519-to-X25519 conversion** with keys from OpenSSL, or switch to a well-tested conversion (Critical)
4. **Replace `.unwrap()` calls** in crypto paths with proper `Result` propagation (High)
5. **Enforce `SignatureDomainesVersion::Version1`** in production (Medium)
6. **Zeroize PEM private key strings** (Medium)

---

