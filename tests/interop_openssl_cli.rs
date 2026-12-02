//! Wire-format interop with the OpenSSL CLI used by `bin/backup/generate_key.sh`.
//!
//! Proves that ML-KEM keys generated as PEM by the CLI (the backup service's
//! key-generation path, docs/pqc_design.md §11.1) load in this crate and that
//! encapsulation against the CLI's public key is decapsulated by the CLI's
//! private key — i.e. the runtime and the backup tooling speak the same encoding.
//!
//! Skips gracefully if the `openssl` CLI is not on PATH or lacks ML-KEM support.

use std::process::Command;

use millegrilles_cryptographie::kem::{self, MlkemParam};
use millegrilles_cryptographie::openssl::pkey::{PKey, Private};

fn openssl(args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("openssl").args(args).output().ok()?;
    if !output.status.success() {
        eprintln!(
            "openssl {:?} echoue: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        None
    } else {
        Some(output.stdout)
    }
}

fn cli_a_mlkem() -> bool {
    openssl(&[
        "genpkey",
        "-algorithm",
        "ML-KEM-768",
        "-out",
        "/dev/null",
    ])
    .is_some()
}

#[test]
fn interop_pem_backup_generer_par_cli() {
    if !cli_a_mlkem() {
        eprintln!("openssl CLI sans ML-KEM — test ignore");
        return;
    }
    let tmpdir = std::env::temp_dir().join("mg_kem_interop_test");
    std::fs::create_dir_all(&tmpdir).unwrap();

    for (param, algo_cli) in [
        (MlkemParam::Mlkem512, "ML-KEM-512"),
        (MlkemParam::Mlkem768, "ML-KEM-768"),
        (MlkemParam::Mlkem1024, "ML-KEM-1024"),
    ] {
        let priv_pem_path = tmpdir.join(format!("priv_{}.pem", algo_cli));
        let pub_pem_path = tmpdir.join(format!("pub_{}.pem", algo_cli));

        // CLI keygen, mirroring bin/backup/generate_key.sh.
        assert!(openssl(&[
            "genpkey",
            "-algorithm",
            algo_cli,
            "-out",
            priv_pem_path.to_str().unwrap(),
        ])
        .is_some());
        assert!(openssl(&[
            "pkey",
            "-in",
            priv_pem_path.to_str().unwrap(),
            "-pubout",
            "-out",
            pub_pem_path.to_str().unwrap(),
        ])
        .is_some());

        // Load the CLI PEM private key in Rust.
        let priv_pem = std::fs::read(&priv_pem_path).unwrap();
        let cle_privee: PKey<Private> = PKey::private_key_from_pem(&priv_pem).unwrap();

        // CLI public PEM -> DER -> our raw view, size must match the param set.
        let pub_der_cli = openssl(&[
            "pkey",
            "-pubin",
            "-in",
            pub_pem_path.to_str().unwrap(),
            "-pubout",
            "-outform",
            "DER",
        ])
        .unwrap();
        let identifie = MlkemParam::depuis_spki_der(&pub_der_cli).unwrap();
        assert_eq!(identifie, param, "OID detecte incorrect pour {}", algo_cli);

        // Same public key via Rust (private -> SPKI DER -> raw) must equal the CLI's.
        let pub_der_rust = cle_privee.public_key_to_der().unwrap();
        assert_eq!(pub_der_cli, pub_der_rust, "SPKI CLI != SPKI Rust pour {}", algo_cli);

        // Encapsulate to the raw public key (what the cert extension 1.2.3.4.7
        // carries, §7.2), decapsulate with the CLI's private key.
        let raw_pub = param.raw_depuis_spki_der(&pub_der_cli).unwrap();
        assert_eq!(raw_pub.len(), param.raw_pub_len());
        let (ct, ss) = kem::encapsuler_raw(param, &raw_pub).unwrap();
        assert_eq!(ct.len(), param.ct_len());
        let ss2 = kem::decapsuler_pkey(cle_privee.as_ref(), &ct).unwrap();
        assert_eq!(ss, ss2, "shared secret CLI->Rust pour {}", algo_cli);
    }
}
