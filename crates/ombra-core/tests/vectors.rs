//! Ouvre les vecteurs publiés uniquement via l'API publique, comme le ferait
//! une implémentation indépendante.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use ombra_core::{Identity, KeyFile, RecoverySecret, open};
use sha2::{Digest, Sha256};

#[test]
fn tous_les_vecteurs_s_ouvrent() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors");
    let manifest = std::fs::read_to_string(dir.join("manifest.txt")).unwrap();
    let mut count = 0;
    for line in manifest
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let parts: Vec<&str> = line.split('|').collect();
        let [name, kind, secret, sum] = parts.as_slice() else {
            panic!("ligne invalide : {line}")
        };
        let sealed = std::fs::read(dir.join(format!("{name}.ombra"))).unwrap();
        let rec;
        let kf;
        let address;
        let id = match *kind {
            "password" => Identity::Password(secret.as_bytes()),
            "recovery" => {
                rec = RecoverySecret::from_encoded(secret).unwrap();
                Identity::Recovery(&rec)
            }
            "keyfile" => {
                kf = KeyFile::from_encoded(secret).unwrap();
                Identity::KeyFile(&kf)
            }
            "address" => {
                address = KeyFile::from_encoded(secret)
                    .unwrap()
                    .address_secret()
                    .unwrap();
                Identity::Address(&address)
            }
            other => panic!("méthode inconnue {other}"),
        };
        let mut out = Vec::new();
        let (_, payload) = open(&[id], &mut sealed.as_slice(), &mut out, &mut |_| {}).unwrap();
        assert_eq!(
            payload.sender.map(|s| s.fingerprint()).as_deref(),
            (*name == "v1-signed").then_some("ZKZV-NXPD-YFTY-JZUT-6CQS-ERVA")
        );
        assert_eq!(hex::encode(Sha256::digest(&out)), *sum, "{name}/{kind}");
        count += 1;
    }
    assert_eq!(count, 8);
}
