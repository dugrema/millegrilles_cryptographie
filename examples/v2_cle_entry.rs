//! Generate a V2 key-entry command (`commande.MaitreDesCles.ajouterCleDomainesV2`)
//! as JSON for integration testing. Run:
//!
//! ```sh
//! cargo run --example v2_cle_entry --features chiffrage -- \
//!     --sender-pem ../integration_dev1/secrets/manager.pem \
//!     --recipient-xkey-pem ../integration_dev1/secrets/maitredescles.xkey.pem \
//!     --domaines MonDomaine
//! ```
//!
//! The sender Ed25519 key MUST match the certificate used to sign the MQ
//! message (the CA verifies the keyId signature against the sender
//! certificate, D-001) — for the harness, that is `manager.pem` (combined
//! key+cert; only the first PEM block is read). The recipient X25519 key is
//! the KeyMaster's classical encryption key (`X25519KEYFILE`).
//!
//! Prints the JSON payload to stdout; pipe it to the harness:
//!
//! ```sh
//! ./integration_dev1/venv/bin/python3 integration_harness/harness.py \
//!     --command MaitreDesCles ajouterCleDomainesV2 "$(cargo run ... )" \
//!     --exchange 1.public
//! ```

use millegrilles_cryptographie::cle_entree::*;
use millegrilles_cryptographie::ed25519_dalek::SigningKey;
use openssl::pkey::PKey;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sender_pem = arg_value(&args, "--sender-pem").expect("--sender-pem requis");
    let recipient_xkey_pem = arg_value(&args, "--recipient-xkey-pem").expect("--recipient-xkey-pem requis");
    let domaines_str = arg_value(&args, "--domaines").expect("--domaines requis");
    let secret_hex = arg_value(&args, "--secret-hex");

    let domaines: Vec<String> = domaines_str.split(',').map(|s| s.trim().to_string()).collect();

    // Sender Ed25519 (PKCS#8 PEM, non chiffré). Le fichier peut combiner
    // cle + certificats (ex. manager.pem) — on ne garde que le premier bloc.
    let sender_pem_bytes = premier_bloc_pem(&std::fs::read(&sender_pem).expect("lecture sender PEM"));
    let sender_priv = PKey::private_key_from_pem(&sender_pem_bytes).expect("parse sender PEM");
    let seed = sender_priv.raw_private_key().expect("raw_private_key Ed25519");
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(seed.as_slice());
    let sender_sk = SigningKey::from_bytes(&seed_arr);

    // Recipient X25519 public key (PKCS#8 PEM privée KeyMaster).
    let recipient_pem_bytes = std::fs::read(&recipient_xkey_pem).expect("lecture recipient PEM");
    let recipient_priv = PKey::private_key_from_pem(&recipient_pem_bytes).expect("parse recipient PEM");
    let recipient_pub = {
        let id = recipient_priv.id();
        let raw = recipient_priv.raw_public_key().expect("raw_public_key X25519");
        PKey::public_key_from_raw_bytes(&raw, id).expect("PKey::public_key_from_raw_bytes")
    };

    // Secret aléatoire ou fourni (pour vérifications hors-ligne).
    let cle_secrete: [u8; TAILLE_CLE_SECRETE] = match &secret_hex {
        Some(hex) => {
            let bytes = hex::decode(hex).expect("--secret-hex invalide");
            bytes.try_into().expect("--secret-hex doit faire 32 octets (64 chars hex)")
        },
        None => {
            let mut buf = [0u8; TAILLE_CLE_SECRETE];
            openssl::rand::rand_bytes(&mut buf).expect("rand_bytes");
            buf
        },
    };

    let entry = chiffrer_cle_secrete_v2(&cle_secrete, &recipient_pub, &sender_sk, &domaines)
        .expect("chiffrer_cle_secrete_v2");

    let json = serde_json::json!({
        "version": entry.version,
        "keyId": entry.keyId,
        "domaines": entry.domaines,
        "ephPub": entry.encPub,
        "ephAlgo": entry.encAlgo,
        "nonce": entry.nonce,
        "ct": entry.ct,
    });
    println!("{}", serde_json::to_string(&json).unwrap());

    // Info debug sur stderr (pas dans le JSON).
    eprintln!("keyId   = {}", entry.keyId);
    eprintln!("secret  = {}", hex::encode(cle_secrete));
    eprintln!("domaines = {:?}", domaines);
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

/// Retourne le premier bloc PEM (jusqu'à la première ligne END incluse),
/// pour ignorer d'éventuels certificats joints dans le même fichier.
fn premier_bloc_pem(data: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(data);
    if let Some(pos) = text.find("-----END ") {
        if let Some(nl) = text[pos..].find('\n') {
            return data[..pos + nl + 1].to_vec();
        }
    }
    data.to_vec()
}