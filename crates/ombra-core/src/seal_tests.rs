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
use crate::sender::SENDER_LEN;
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

#[allow(clippy::struct_excessive_bools)]
struct Vector {
    name: &'static str,
    plaintext: Vec<u8>,
    password: bool,
    recovery: bool,
    keyfile: bool,
    address: bool,
    signed: bool,
}

fn vectors() -> Vec<Vector> {
    vec![
        Vector {
            name: "v1-password-empty",
            plaintext: Vec::new(),
            password: true,
            recovery: false,
            keyfile: false,
            address: false,
            signed: false,
        },
        Vector {
            name: "v1-password-multichunk",
            plaintext: data(150_000),
            password: true,
            recovery: false,
            keyfile: false,
            address: false,
            signed: false,
        },
        Vector {
            name: "v1-keyfile-exact-multiple",
            plaintext: data(2 * CHUNK),
            password: false,
            recovery: false,
            keyfile: true,
            address: false,
            signed: false,
        },
        Vector {
            name: "v1-all-slots",
            plaintext: "Bonjour ! Données de test ombra.".as_bytes().to_vec(),
            password: true,
            recovery: true,
            keyfile: true,
            address: false,
            signed: false,
        },
        Vector {
            name: "v1-address",
            plaintext: "Bonjour ! Données de test ombra.".as_bytes().to_vec(),
            password: false,
            recovery: false,
            keyfile: false,
            address: true,
            signed: false,
        },
        Vector {
            name: "v1-signed",
            plaintext: data(CHUNK + 1),
            password: false,
            recovery: false,
            keyfile: false,
            address: true,
            signed: true,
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
        let address = kf.address_secret().unwrap().address();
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
        if v.address {
            recipients.push(Recipient::Address(&address));
        }
        // Expéditeur des vecteurs signés : l'adresse dérivée de cette clé personnelle.
        let sender = KeyFile::generate_with(&mut TestRandom::new("ombra/vectors/sender"))
            .unwrap()
            .address_secret()
            .unwrap();
        let mut out = Vec::new();
        seal_with_rng(
            SealOptions::default(),
            v.signed.then_some(&sender),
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
        if v.address {
            // Secret indiqué : la clé personnelle dont l'adresse est dérivée.
            manifest.push_str(&format!(
                "{}|address|{}|{}\n",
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

#[test]
fn adresse_hybride() {
    let bob = KeyFile::generate().unwrap().address_secret().unwrap();
    let eve = KeyFile::generate().unwrap().address_secret().unwrap();
    let address = bob.address();
    let plain = data(CHUNK + 5);
    let sealed = |recipients: &[Recipient<'_>]| {
        let mut out = Vec::new();
        seal(
            SealOptions::default(),
            recipients,
            &mut plain.as_slice(),
            &mut out,
            &mut |_| {},
        )
        .map(|_| out)
    };
    let file = sealed(&[Recipient::Address(&address)]).unwrap();
    let open_with = |id: &AddressSecret, bytes: &[u8]| {
        let mut out = Vec::new();
        open(
            &[Identity::Address(id)],
            &mut &bytes[..],
            &mut out,
            &mut |_| {},
        )
        .map(|_| out)
    };
    assert_eq!(open_with(&bob, &file).unwrap(), plain);
    assert!(matches!(open_with(&eve, &file), Err(Error::NoMatchingKey)));
    // Chaque moitié du chiffré hybride compte : ML-KEM (début) et X25519 (fin).
    for i in [18, 18 + 1087, 18 + 1088, 18 + 1119] {
        let mut altered = file.clone();
        altered[i] ^= 1;
        assert!(open_with(&bob, &altered).is_err(), "octet {i}");
    }
    // Point X25519 nul : refusé, pas de repli sur une seule moitié.
    let mut altered = file.clone();
    altered[18 + 1088..18 + 1120].fill(0);
    assert!(open_with(&bob, &altered).is_err());
    // Une clé X25519 seule annulerait la résistance au quantique.
    let classic = RecoverySecret::generate().unwrap().public_key();
    assert!(matches!(
        sealed(&[Recipient::Address(&address), Recipient::Recovery(&classic)]),
        Err(Error::InvalidParams(_))
    ));
}

/// Vecteurs officiels du brouillon X-Wing (draft-connolly-cfrg-xwing-kem) : la dépendance et
/// notre façon de l'appeler donnent les valeurs attendues. `pk` et `ct` : condensés SHA-256.
#[test]
fn xwing_vecteurs_officiels() {
    use sha2::{Digest, Sha256};
    use x_wing::{
        Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator, KeyExport, TryDecapsulate,
    };
    for (sk, eseed, pk, ct, ss) in [
        (
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
            "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb",
            "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33",
            "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
        ),
        (
            "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
            "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
            "c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916",
            "1661ea86d608a1924ba30840cb0a65f13ae051e3aec9cf0f064efc0bc92f2154",
            "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
        ),
        (
            "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
            "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
            "6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95",
            "d3ca5578500344b5896cffc4fd740c9311946b82951df155e6fd86a7966b43c6",
            "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
        ),
    ] {
        let sk: [u8; 32] = hex::decode(sk).unwrap().try_into().unwrap();
        let eseed: [u8; 64] = hex::decode(eseed).unwrap().try_into().unwrap();
        let secret = DecapsulationKeyRejectNonContrib::from(sk);
        let public = secret.encapsulation_key();
        assert_eq!(hex::encode(Sha256::digest(public.to_bytes())), pk);
        let (c, shared) = public.encapsulate_deterministic((&eseed).into());
        assert_eq!(hex::encode(Sha256::digest(c)), ct);
        assert_eq!(hex::encode(shared), ss);
        let c: Ciphertext = c;
        assert_eq!(hex::encode(secret.try_decapsulate(&c).unwrap()), ss);
    }
}

/// Remplace la fin d'un fichier (après l'en-tête) et recalcule la somme publique, comme le ferait
/// un attaquant.
fn forge(header: &Header, blocks: &[u8], sender: &[u8]) -> Vec<u8> {
    let mut out = HashingWriter::new(Vec::new());
    out.write_all(&header.to_bytes()).unwrap();
    out.write_all(blocks).unwrap();
    out.write_all(sender).unwrap();
    out.finish().unwrap().0
}

#[test]
#[allow(clippy::too_many_lines)]
fn expediteur_signe() {
    let secret = || KeyFile::generate().unwrap().address_secret().unwrap();
    let (alice, bob, carol) = (secret(), secret(), secret());
    let open_as = |id: &AddressSecret, bytes: &[u8]| {
        let mut out = Vec::new();
        open(
            &[Identity::Address(id)],
            &mut &bytes[..],
            &mut out,
            &mut |_| {},
        )
        .map(|(_, p)| (out, p.sender))
    };
    let signed_for = |to: &AddressSecret, plain: &[u8]| {
        let mut out = Vec::new();
        seal_signed(
            SealOptions::default(),
            &alice,
            &[Recipient::Address(&to.address())],
            &mut &plain[..],
            &mut out,
            &mut |_| {},
        )
        .unwrap();
        out
    };
    for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK] {
        let (out, sender) = open_as(&bob, &signed_for(&bob, &data(len))).unwrap();
        assert_eq!(out, data(len));
        assert_eq!(sender, Some(alice.address().sender()));
    }

    let plain = data(2 * CHUNK);
    let file = signed_for(&bob, &plain);
    let (start, end) = (header_len(&file), file.len() - FOOTER_LEN - SENDER_LEN);
    let (blocks, sender) = (&file[start..end], &file[end..file.len() - FOOTER_LEN]);
    let header = Header::read(&mut file.as_slice()).unwrap();
    header.verify_structure(&mut &file[start..]).unwrap();
    // L'expéditeur n'est pas lisible sans la clé du fichier.
    let public = alice.address().sender().signing;
    assert!(!file.windows(32).any(|w| w == public));
    // Coupé entre deux blocs : le diagnostic reste juste.
    let cut = &file[..start + CHUNK + TAG_LEN];
    assert!(matches!(open_as(&bob, cut), Err(Error::Truncated)));

    // Bob, qui a la clé du fichier, le transmet à Carol au nom d'Alice : refusé.
    let fk = header.unlock(&[Identity::Address(&bob)]).unwrap();
    let mac = |mut h: Header| {
        let tag = fk.header_mac(&h.authenticated_bytes()).unwrap().finalize();
        h.mac.copy_from_slice(tag.into_bytes().as_slice());
        h
    };
    let to_carol = mac(Header {
        slots: vec![make_slot(&Recipient::Address(&carol.address()), &fk, &mut OsRandom).unwrap()],
        ..header.clone()
    });
    let forwarded = forge(&to_carol, blocks, sender);
    assert!(matches!(
        open_as(&carol, &forwarded),
        Err(Error::SenderAuthFailed)
    ));
    // Il change le contenu en gardant la signature d'Alice : refusé.
    let mut altered = Vec::new();
    let key = fk.payload_key(&header.payload_salt).unwrap();
    let stream = stream::make_stream(&key, &header.nonce_prefix).unwrap();
    stream::encrypt_payload(&stream, CHUNK, &mut &b"faux"[..], &mut altered, &mut |_| {}).unwrap();
    let forged = forge(&header, &altered, sender);
    assert!(matches!(
        open_as(&bob, &forged),
        Err(Error::SenderAuthFailed)
    ));
    // Il retire la signature : le fichier s'ouvre, mais sans expéditeur.
    let unsigned = mac(Header {
        flags: Flags::default(),
        ..header.clone()
    });
    assert_eq!(
        open_as(&bob, &forge(&unsigned, blocks, &[])).unwrap().1,
        None
    );

    // Clé faible (point neutre) et signature nulle : vérifie tout avec une règle laxiste.
    let sender_box = fk.sender_box(&header).unwrap().unwrap();
    let mut weak = [0u8; 128];
    weak[0] = 1;
    weak[64] = 1;
    let sealed = sender_box.encrypt_for_test(&weak);
    let forged = forge(&header, blocks, &sealed);
    assert!(matches!(
        open_as(&bob, &forged),
        Err(Error::SenderAuthFailed)
    ));
    // Chaque octet de l'expéditeur compte, même avec une somme publique recalculée.
    for i in 0..SENDER_LEN {
        let mut bad = sender.to_vec();
        bad[i] ^= 1;
        let forged = forge(&header, blocks, &bad);
        assert!(matches!(
            open_as(&bob, &forged),
            Err(Error::SenderAuthFailed)
        ));
    }

    // Changer les accès retire la signature, après l'avoir vérifiée.
    let kf = KeyFile::generate().unwrap();
    let rekeyed = |bytes: &[u8]| {
        let mut out = Vec::new();
        rekey(
            &[Identity::Address(&bob)],
            &[Recipient::KeyFile(&kf)],
            &mut &bytes[..],
            &mut out,
            &mut |_| {},
        )
        .map(|_| out)
    };
    assert_eq!(open_kf(&kf, &rekeyed(&file).unwrap()).unwrap(), plain);
    assert!(rekeyed(&forged).is_err());
}
