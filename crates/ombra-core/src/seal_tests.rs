//! Tests du scellement : aller-retour, falsifications, troncatures, vecteurs publiés.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::format_push_string
)]

use std::path::PathBuf;

use proptest::prelude::*;

use super::*;
use crate::header::MAGIC;
use crate::rand::TestRandom;
use crate::stream::{FOOTER_LEN, TAG_LEN};

const CHUNK: usize = 1 << DEFAULT_CHUNK_LOG2;
const PW: &[u8] = b"correct horse battery staple";

fn data(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 31 + 7) % 256).unwrap())
        .collect()
}

fn seal_kf(kf: &KeyFile, plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    seal(
        SealOptions::default(),
        &[Recipient::KeyFile(kf)],
        &mut &plain[..],
        &mut out,
        &mut |_| {},
    )
    .unwrap();
    out
}

fn open_kf(kf: &KeyFile, sealed: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    open(
        &[Identity::KeyFile(kf)],
        &mut &sealed[..],
        &mut out,
        &mut |_| {},
    )?;
    Ok(out)
}

fn header_len(sealed: &[u8]) -> usize {
    Header::read(&mut &sealed[..]).unwrap().encoded_len()
}

#[test]
fn aller_retour_tailles_limites() {
    let kf = KeyFile::generate().unwrap();
    for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 17] {
        let plain = data(len);
        let sealed = seal_kf(&kf, &plain);
        let chunks = if len == 0 { 1 } else { len.div_ceil(CHUNK) };
        assert_eq!(
            sealed.len(),
            header_len(&sealed) + len + chunks * TAG_LEN + FOOTER_LEN,
            "len {len}"
        );
        assert_eq!(open_kf(&kf, &sealed).unwrap(), plain, "len {len}");
    }
}

#[test]
fn trois_methodes_d_acces() {
    let kf = KeyFile::generate().unwrap();
    let rec = RecoverySecret::generate().unwrap();
    let plain = data(100_000);
    let mut sealed = Vec::new();
    let recipients = [
        Recipient::Password {
            password: PW,
            params: Argon2Params::MINIMUM,
        },
        Recipient::Recovery(&rec.public_key()),
        Recipient::KeyFile(&kf),
    ];
    let summary = seal(
        SealOptions::default(),
        &recipients,
        &mut plain.as_slice(),
        &mut sealed,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(summary.plaintext_len, 100_000);
    assert_eq!(summary.sealed_len, u64::try_from(sealed.len()).unwrap());
    for id in [
        Identity::Password(PW),
        Identity::Recovery(&rec),
        Identity::KeyFile(&kf),
    ] {
        let mut out = Vec::new();
        open(&[id], &mut sealed.as_slice(), &mut out, &mut |_| {}).unwrap();
        assert_eq!(out, plain);
    }
}

#[test]
fn mauvaises_cles_refusees() {
    let kf = KeyFile::generate().unwrap();
    let rec = RecoverySecret::generate().unwrap();
    let mut sealed = Vec::new();
    let recipients = [
        Recipient::Password {
            password: PW,
            params: Argon2Params::MINIMUM,
        },
        Recipient::Recovery(&rec.public_key()),
        Recipient::KeyFile(&kf),
    ];
    seal(
        SealOptions::default(),
        &recipients,
        &mut &b"secret"[..],
        &mut sealed,
        &mut |_| {},
    )
    .unwrap();
    let other_kf = KeyFile::generate().unwrap();
    let other_rec = RecoverySecret::generate().unwrap();
    for id in [
        Identity::Password(b"mauvais"),
        Identity::Recovery(&other_rec),
        Identity::KeyFile(&other_kf),
    ] {
        let err = open(&[id], &mut sealed.as_slice(), &mut Vec::new(), &mut |_| {}).unwrap_err();
        assert!(matches!(err, Error::NoMatchingKey), "{err:?}");
    }
}

#[test]
fn falsification_de_l_en_tete() {
    let kf = KeyFile::generate().unwrap();
    let sealed = seal_kf(&kf, &data(1000));
    let hlen = header_len(&sealed);
    // Octets de taille de bloc, sel, préfixe de nonce et MAC : l'en-tête doit être rejeté.
    for pos in [12, hlen - 32 - 19 - 16, hlen - 32 - 1, hlen - 1] {
        let mut bad = sealed.clone();
        bad[pos] ^= 0x01;
        let err = open_kf(&kf, &bad).unwrap_err();
        assert!(
            matches!(err, Error::HeaderAuthFailed | Error::MalformedHeader(_)),
            "pos {pos}: {err:?}"
        );
    }
    // Paramètres de l'emplacement (sel HKDF) : la clé ne s'ouvre plus.
    let mut bad = sealed.clone();
    bad[15 + 3] ^= 0x01;
    assert!(matches!(
        open_kf(&kf, &bad).unwrap_err(),
        Error::NoMatchingKey
    ));
}

#[test]
fn falsification_des_donnees_et_de_la_somme() {
    let kf = KeyFile::generate().unwrap();
    let sealed = seal_kf(&kf, &data(3 * CHUNK));
    let hlen = header_len(&sealed);
    let mut bad = sealed.clone();
    bad[hlen + CHUNK + TAG_LEN + 5] ^= 0x80;
    assert!(matches!(
        open_kf(&kf, &bad).unwrap_err(),
        Error::PayloadAuthFailed { chunk: 1 }
    ));
    let mut bad = sealed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(matches!(
        open_kf(&kf, &bad).unwrap_err(),
        Error::ChecksumMismatch
    ));
}

#[test]
fn blocs_permutes_refuses() {
    let kf = KeyFile::generate().unwrap();
    let sealed = seal_kf(&kf, &data(3 * CHUNK + 10));
    let hlen = header_len(&sealed);
    let c = CHUNK + TAG_LEN;
    let mut bad = sealed.clone();
    let (a, b) = (
        sealed[hlen..hlen + c].to_vec(),
        sealed[hlen + c..hlen + 2 * c].to_vec(),
    );
    bad[hlen..hlen + c].copy_from_slice(&b);
    bad[hlen + c..hlen + 2 * c].copy_from_slice(&a);
    assert!(matches!(
        open_kf(&kf, &bad).unwrap_err(),
        Error::PayloadAuthFailed { chunk: 0 }
    ));
}

#[test]
fn troncatures_detectees() {
    let kf = KeyFile::generate().unwrap();
    let sealed = seal_kf(&kf, &data(2 * CHUNK + 100));
    let hlen = header_len(&sealed);
    let c = CHUNK + TAG_LEN;
    // Coupé pile après deux blocs : somme finale et dernier bloc absents.
    let cut = &sealed[..hlen + 2 * c];
    assert!(matches!(open_kf(&kf, cut).unwrap_err(), Error::Truncated));
    // Toutes les autres coupures doivent échouer, quelle que soit la raison.
    for end in [
        hlen,
        hlen + 10,
        hlen + c,
        hlen + c + 1,
        sealed.len() - 1,
        sealed.len() - FOOTER_LEN,
    ] {
        assert!(open_kf(&kf, &sealed[..end]).is_err(), "coupure à {end}");
    }
    // Données ajoutées à la fin.
    let mut longer = sealed.clone();
    longer.push(0);
    assert!(open_kf(&kf, &longer).is_err());
}

#[test]
fn melange_d_en_tete_et_de_donnees_refuse() {
    let kf = KeyFile::generate().unwrap();
    let a = seal_kf(&kf, &data(500));
    let b = seal_kf(&kf, &data(500));
    let hlen = header_len(&a);
    let mut mixed = a[..hlen].to_vec();
    mixed.extend_from_slice(&b[hlen..]);
    assert!(matches!(
        open_kf(&kf, &mixed).unwrap_err(),
        Error::PayloadAuthFailed { chunk: 0 }
    ));
}

#[test]
fn verification_structurelle_sans_cle() {
    let kf = KeyFile::generate().unwrap();
    let sealed = seal_kf(&kf, &data(CHUNK + 5));
    let mut r = sealed.as_slice();
    let h = Header::read(&mut r).unwrap();
    let rep = h.verify_structure(&mut r).unwrap();
    assert_eq!(
        rep,
        StructureReport {
            chunks: 2,
            plaintext_len: u64::try_from(CHUNK + 5).unwrap()
        }
    );
    let mut bad = sealed.clone();
    bad[sealed.len() - 40] ^= 1;
    let mut r = bad.as_slice();
    let h = Header::read(&mut r).unwrap();
    assert!(matches!(
        h.verify_structure(&mut r).unwrap_err(),
        Error::ChecksumMismatch
    ));
}

#[test]
fn options_invalides() {
    let kf = KeyFile::generate().unwrap();
    let mut out = Vec::new();
    assert!(
        seal(
            SealOptions::default(),
            &[],
            &mut &b""[..],
            &mut out,
            &mut |_| {}
        )
        .is_err()
    );
    let many: Vec<_> = (0..9).map(|_| Recipient::KeyFile(&kf)).collect();
    assert!(
        seal(
            SealOptions::default(),
            &many,
            &mut &b""[..],
            &mut out,
            &mut |_| {}
        )
        .is_err()
    );
    let opts = SealOptions {
        chunk_log2: 12,
        ..SealOptions::default()
    };
    assert!(
        seal(
            opts,
            &[Recipient::KeyFile(&kf)],
            &mut &b""[..],
            &mut out,
            &mut |_| {}
        )
        .is_err()
    );
    let weak = Recipient::Password {
        password: b"",
        params: Argon2Params::MINIMUM,
    };
    assert!(
        seal(
            SealOptions::default(),
            &[weak],
            &mut &b""[..],
            &mut out,
            &mut |_| {}
        )
        .is_err()
    );
}

#[test]
fn rien_de_secret_dans_debug() {
    let r = Recipient::Password {
        password: b"motdepasse-tres-secret",
        params: Argon2Params::MINIMUM,
    };
    let i = Identity::Password(b"motdepasse-tres-secret");
    assert!(!format!("{r:?}{i:?}").contains("secret"));
}

#[test]
fn rejet_des_versions_et_suites_inconnues() {
    let kf = KeyFile::generate().unwrap();
    let sealed = seal_kf(&kf, b"x");
    let mut v2 = sealed.clone();
    v2[9] = 2;
    assert!(matches!(
        Header::read(&mut v2.as_slice()).unwrap_err(),
        Error::UnsupportedVersion(2)
    ));
    let mut s2 = sealed.clone();
    s2[11] = 9;
    assert!(matches!(
        Header::read(&mut s2.as_slice()).unwrap_err(),
        Error::UnsupportedSuite(9)
    ));
    assert!(matches!(
        Header::read(&mut &b"PK\x03\x04 pas un ombra"[..]).unwrap_err(),
        Error::NotOmbra
    ));
}

#[test]
fn rekey_change_les_acces_sans_toucher_au_contenu() {
    let rec = RecoverySecret::generate().unwrap();
    let plain = data(CHUNK * 2 + 3);
    let mut sealed = Vec::new();
    let recipients = [
        Recipient::Password {
            password: PW,
            params: Argon2Params::MINIMUM,
        },
        Recipient::Recovery(&rec.public_key()),
    ];
    seal(
        SealOptions::default(),
        &recipients,
        &mut plain.as_slice(),
        &mut sealed,
        &mut |_| {},
    )
    .unwrap();
    let new_pw: &[u8] = b"nouveau mot de passe tres long";
    let mut rekeyed = Vec::new();
    let new_recipients = [
        Recipient::Password {
            password: new_pw,
            params: Argon2Params::MINIMUM,
        },
        Recipient::Recovery(&rec.public_key()),
    ];
    rekey(
        &[Identity::Recovery(&rec)],
        &new_recipients,
        &mut sealed.as_slice(),
        &mut rekeyed,
        &mut |_| {},
    )
    .unwrap();
    let mut out = Vec::new();
    open(
        &[Identity::Password(new_pw)],
        &mut rekeyed.as_slice(),
        &mut out,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(out, plain);
    let err = open(
        &[Identity::Password(PW)],
        &mut rekeyed.as_slice(),
        &mut Vec::new(),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, Error::NoMatchingKey));
    // Un contenu falsifié n'est pas recopié.
    let mut bad = sealed.clone();
    let i = header_len(&bad) + 10;
    bad[i] ^= 1;
    assert!(
        rekey(
            &[Identity::Recovery(&rec)],
            &new_recipients,
            &mut bad.as_slice(),
            &mut Vec::new(),
            &mut |_| {}
        )
        .is_err()
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn prop_aller_retour(plain in proptest::collection::vec(any::<u8>(), 0..(3 * CHUNK + 50))) {
        let kf = KeyFile::from_encoded(&KeyFile::generate().unwrap().to_encoded()).unwrap();
        let sealed = seal_kf(&kf, &plain);
        prop_assert_eq!(open_kf(&kf, &sealed).unwrap(), plain);
    }

    #[test]
    fn prop_tout_octet_modifie_est_detecte(len in 0usize..2000, pick in any::<prop::sample::Index>(), bit in 0u8..8) {
        let kf = KeyFile::generate().unwrap();
        let mut sealed = seal_kf(&kf, &data(len));
        let i = pick.index(sealed.len());
        sealed[i] ^= 1 << bit;
        prop_assert!(open_kf(&kf, &sealed).is_err());
    }

    #[test]
    fn prop_parseur_ne_panique_jamais(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut input = MAGIC.to_vec();
        input.extend_from_slice(&bytes);
        let _ = Header::read(&mut input.as_slice());
        let _ = Header::read(&mut bytes.as_slice());
    }
}

// --- Vecteurs de test publiés -------------------------------------------------------------

struct Vector {
    name: &'static str,
    plaintext: Vec<u8>,
    password: bool,
    recovery: bool,
    keyfile: bool,
}

fn vectors() -> Vec<Vector> {
    vec![
        Vector {
            name: "v1-password-empty",
            plaintext: Vec::new(),
            password: true,
            recovery: false,
            keyfile: false,
        },
        Vector {
            name: "v1-password-multichunk",
            plaintext: data(150_000),
            password: true,
            recovery: false,
            keyfile: false,
        },
        Vector {
            name: "v1-keyfile-exact-multiple",
            plaintext: data(2 * CHUNK),
            password: false,
            recovery: false,
            keyfile: true,
        },
        Vector {
            name: "v1-all-slots",
            plaintext: "Bonjour ! Données de test ombra.".as_bytes().to_vec(),
            password: true,
            recovery: true,
            keyfile: true,
        },
    ]
}

pub(super) const VECTOR_PASSWORD: &str = "ombra-vecteur-de-test";

fn vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
}

/// Régénère avec `OMBRA_REGEN_VECTORS=1 cargo test`, sinon vérifie octet par octet.
#[test]
fn vecteurs_publies_identiques() {
    use sha2::{Digest, Sha256};
    let regen = std::env::var_os("OMBRA_REGEN_VECTORS").is_some();
    let rec =
        RecoverySecret::generate_with(&mut TestRandom::new("ombra/vectors/recovery")).unwrap();
    let kf = KeyFile::generate_with(&mut TestRandom::new("ombra/vectors/keyfile")).unwrap();
    let mut manifest = String::from(
        "# Vecteurs de test ombra v1. Format : nom|methode|secret|sha256 du contenu\n\
         # Générés de façon déterministe par seal_tests.rs ; ne pas modifier à la main.\n",
    );
    for v in vectors() {
        let public = rec.public_key();
        let mut recipients = Vec::new();
        if v.password {
            recipients.push(Recipient::Password {
                password: VECTOR_PASSWORD.as_bytes(),
                params: Argon2Params::MINIMUM,
            });
        }
        if v.recovery {
            recipients.push(Recipient::Recovery(&public));
        }
        if v.keyfile {
            recipients.push(Recipient::KeyFile(&kf));
        }
        let mut out = Vec::new();
        seal_with_rng(
            SealOptions::default(),
            &recipients,
            &mut v.plaintext.as_slice(),
            &mut out,
            &mut |_| {},
            &mut TestRandom::new(v.name),
        )
        .unwrap();
        let path = vector_dir().join(format!("{}.ombra", v.name));
        if regen {
            std::fs::create_dir_all(vector_dir()).unwrap();
            std::fs::write(&path, &out).unwrap();
        } else {
            let published =
                std::fs::read(&path).expect("vecteur manquant : lancer avec OMBRA_REGEN_VECTORS=1");
            assert_eq!(
                published, out,
                "le vecteur {} a changé : le format n'est plus compatible",
                v.name
            );
        }
        let sum = hex::encode(Sha256::digest(&v.plaintext));
        if v.password {
            manifest.push_str(&format!(
                "{}|password|{}|{}\n",
                v.name, VECTOR_PASSWORD, sum
            ));
        }
        if v.recovery {
            manifest.push_str(&format!(
                "{}|recovery|{}|{}\n",
                v.name,
                rec.to_encoded().as_str(),
                sum
            ));
        }
        if v.keyfile {
            manifest.push_str(&format!(
                "{}|keyfile|{}|{}\n",
                v.name,
                kf.to_encoded().as_str(),
                sum
            ));
        }
    }
    let mpath = vector_dir().join("manifest.txt");
    if regen {
        std::fs::write(&mpath, manifest).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(&mpath)
                .unwrap()
                .replace("\r\n", "\n"),
            manifest
        );
    }
}
