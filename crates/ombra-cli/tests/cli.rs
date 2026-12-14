//! Tests de bout en bout du binaire `ombra` (mode non interactif).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::type_complexity
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use ombra_core::{Flags, KeyFile, Recipient, RecoverySecret, SealOptions};
use predicates::prelude::*;
use tempfile::TempDir;

const PASSWORD: &str = "lampe-orbite-sentier-pivoine-glacier-mardi";

struct Env {
    dir: TempDir,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("config")).unwrap();
        fs::write(dir.path().join("mdp.txt"), format!("{PASSWORD}\n")).unwrap();
        Self { dir }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn cmd(&self) -> Command {
        let mut c = Command::cargo_bin("ombra").unwrap();
        c.current_dir(self.dir.path())
            .env("OMBRA_CONFIG_DIR", self.p("config"))
            .env("NO_COLOR", "1")
            .env_remove("OMBRA_PASSWORD");
        c
    }

    fn sample_tree(&self) -> PathBuf {
        let root = self.p("Projets");
        fs::create_dir_all(root.join("sous dossier/été")).unwrap();
        fs::create_dir_all(root.join("vide")).unwrap();
        fs::write(root.join("notes.txt"), "Bonjour ombra").unwrap();
        fs::write(root.join("vide.bin"), b"").unwrap();
        fs::write(
            root.join("sous dossier/été/données.bin"),
            (0..300_000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
        )
        .unwrap();
        root
    }
}

fn same_tree(a: &Path, b: &Path) {
    let list = |root: &Path| {
        let mut v: Vec<(PathBuf, Option<Vec<u8>>)> = walkdir::WalkDir::new(root)
            .into_iter()
            .map(|e| e.unwrap())
            .map(|e| {
                let rel = e.path().strip_prefix(root).unwrap().to_path_buf();
                let content = e.file_type().is_file().then(|| fs::read(e.path()).unwrap());
                (rel, content)
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(list(a), list(b));
}

fn no_leftovers(dir: &Path) {
    for e in fs::read_dir(dir).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".ombra-"),
            "fichier temporaire oublié : {name}"
        );
    }
}

#[test]
fn dossier_aller_retour_mot_de_passe() {
    let env = Env::new();
    let src = env.sample_tree();
    env.cmd()
        .args([
            "seal",
            "Projets",
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("Chiffré"));
    assert!(env.p("Projets.ombra").is_file());
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "restauration",
            "--password-file",
            "mdp.txt",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("Déchiffré et vérifié"));
    same_tree(&src, &env.p("restauration/Projets"));
    no_leftovers(&env.p("restauration"));
}

#[test]
fn compression_et_json() {
    let env = Env::new();
    env.sample_tree();
    let out = env
        .cmd()
        .args([
            "--json",
            "seal",
            "Projets",
            "--compress",
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["files"], 3);
    let info = env
        .cmd()
        .args(["--json", "info", "Projets.ombra"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&info).unwrap();
    assert_eq!(v["compressed"], true);
    assert_eq!(v["slots"][0]["type"], "password");
    assert!(
        !String::from_utf8_lossy(&info).contains("notes.txt"),
        "info ne doit révéler aucun nom"
    );
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r",
            "--password-file",
            "mdp.txt",
        ])
        .assert()
        .success();
    same_tree(&env.p("Projets"), &env.p("r/Projets"));
}

#[test]
fn mot_de_passe_faible_refuse() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "x").unwrap();
    fs::write(env.p("faible.txt"), "motdepasse").unwrap();
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "--password-file",
            "faible.txt",
            "--no-recovery",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("refusé"));
    assert!(!env.p("a.txt.ombra").exists());
}

#[test]
fn mauvais_mot_de_passe_code_3_et_rien_ecrit() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "secret").unwrap();
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success();
    fs::write(env.p("faux.txt"), "un-autre-mot-de-passe-assez-long").unwrap();
    env.cmd()
        .args([
            "open",
            "a.txt.ombra",
            "-o",
            "sortie",
            "--password-file",
            "faux.txt",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("Solution"));
    assert!(!env.p("sortie").exists() || fs::read_dir(env.p("sortie")).unwrap().next().is_none());
}

#[test]
fn fichier_altere_code_4_et_rien_ecrit() {
    let env = Env::new();
    env.sample_tree();
    env.cmd()
        .args([
            "seal",
            "Projets",
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success();
    let mut bytes = fs::read(env.p("Projets.ombra")).unwrap();
    let i = bytes.len() - 5000;
    bytes[i] ^= 0x40;
    fs::write(env.p("Projets.ombra"), &bytes).unwrap();
    fs::create_dir(env.p("dest")).unwrap();
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "dest",
            "--password-file",
            "mdp.txt",
        ])
        .assert()
        .code(4);
    assert!(
        fs::read_dir(env.p("dest")).unwrap().next().is_none(),
        "aucune donnée partielle ne doit rester"
    );
    env.cmd()
        .args(["verify", "Projets.ombra", "--quick"])
        .assert()
        .code(4);
    env.cmd()
        .args(["verify", "Projets.ombra", "--password-file", "mdp.txt"])
        .assert()
        .code(4);
}

#[test]
fn verification_rapide_et_complete() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "contenu").unwrap();
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success();
    env.cmd()
        .args(["verify", "a.txt.ombra", "--quick"])
        .assert()
        .success();
    env.cmd()
        .args(["verify", "a.txt.ombra", "--password-file", "mdp.txt"])
        .assert()
        .success()
        .stderr(predicate::str::contains("Intégrité vérifiée"));
}

#[test]
fn fichier_cle_sans_mot_de_passe() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "contenu clé").unwrap();
    env.cmd()
        .args(["key", "new", "-o", "perso.key"])
        .assert()
        .success();
    env.cmd()
        .args(["key", "new", "-o", "perso.key"])
        .assert()
        .failure(); // jamais d'écrasement
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "-k",
            "perso.key",
            "--no-password",
            "--no-recovery",
        ])
        .assert()
        .success();
    env.cmd()
        .args(["open", "a.txt.ombra", "-o", "out", "-k", "perso.key"])
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(env.p("out/a.txt")).unwrap(),
        "contenu clé"
    );
    env.cmd()
        .args(["open", "a.txt.ombra", "-o", "out2"])
        .assert()
        .code(2); // aucune clé fournie
}

#[test]
fn sortie_existante_protegee_et_simulation() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "x").unwrap();
    fs::write(env.p("a.txt.ombra"), "déjà là").unwrap();
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "--password-file",
            "mdp.txt",
            "--no-recovery",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("existe déjà"));
    assert_eq!(fs::read_to_string(env.p("a.txt.ombra")).unwrap(), "déjà là");
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "-o",
            "b.ombra",
            "--dry-run",
            "--delete-original",
            "--password-file",
            "mdp.txt",
        ])
        .assert()
        .success();
    assert!(!env.p("b.ombra").exists());
    assert!(env.p("a.txt").exists());
}

#[test]
fn suppression_de_l_original_apres_verification() {
    let env = Env::new();
    env.sample_tree();
    // Sans --yes et sans terminal : la confirmation est impossible, l'original reste.
    env.cmd()
        .args([
            "seal",
            "Projets",
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
            "--delete-original",
        ])
        .assert()
        .code(2);
    assert!(env.p("Projets").exists());
    fs::remove_file(env.p("Projets.ombra")).unwrap();
    env.cmd()
        .args([
            "-y",
            "seal",
            "Projets",
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
            "--delete-original",
        ])
        .assert()
        .success();
    assert!(!env.p("Projets").exists());
    env.cmd()
        .args(["open", "Projets.ombra", "--password-file", "mdp.txt"])
        .assert()
        .success();
    assert!(env.p("Projets/notes.txt").exists());
}

#[test]
fn flux_brut_par_les_tubes() {
    let env = Env::new();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 256) as u8).collect();
    let sealed = env
        .cmd()
        .args([
            "seal",
            "-",
            "-o",
            "-",
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .write_stdin(data.clone())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let opened = env
        .cmd()
        .args(["open", "-", "-o", "-", "--password-file", "mdp.txt"])
        .write_stdin(sealed)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(opened, data);
}

#[test]
fn non_interactif_sans_mot_de_passe() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "x").unwrap();
    env.cmd()
        .args(["seal", "a.txt", "--no-recovery"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--password-file"));
}

#[test]
fn json_en_cas_d_erreur() {
    let env = Env::new();
    fs::write(env.p("pas-un-ombra.txt"), "bonjour").unwrap();
    let out = env
        .cmd()
        .args(["--json", "info", "pas-un-ombra.txt"])
        .assert()
        .code(5)
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["code"], "format");
}

fn malicious_archive(
    env: &Env,
    name: &str,
    build: impl FnOnce(&mut tar::Builder<Vec<u8>>),
) -> PathBuf {
    let mut b = tar::Builder::new(Vec::new());
    build(&mut b);
    let tar_bytes = b.into_inner().unwrap();
    let kf = KeyFile::from_file_contents(&fs::read_to_string(env.p("k.key")).unwrap()).unwrap();
    let mut out = Vec::new();
    let opts = SealOptions {
        flags: Flags {
            archive: true,
            compressed: false,
        },
        ..SealOptions::default()
    };
    ombra_core::seal(
        opts,
        &[Recipient::KeyFile(&kf)],
        &mut tar_bytes.as_slice(),
        &mut out,
        &mut |_| {},
    )
    .unwrap();
    let path = env.p(name);
    fs::File::create(&path).unwrap().write_all(&out).unwrap();
    path
}

fn raw_entry(
    b: &mut tar::Builder<Vec<u8>>,
    path: &[u8],
    kind: tar::EntryType,
    data: &[u8],
    link: Option<&[u8]>,
) {
    let mut h = tar::Header::new_old();
    h.as_old_mut().name[..path.len()].copy_from_slice(path);
    if let Some(l) = link {
        h.as_old_mut().linkname[..l.len()].copy_from_slice(l);
    }
    h.set_entry_type(kind);
    h.set_size(data.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    b.append(&h, data).unwrap();
}

#[test]
fn archives_piegees_refusees() {
    let env = Env::new();
    env.cmd()
        .args(["key", "new", "-o", "k.key"])
        .assert()
        .success();
    let cases: [(&str, Box<dyn FnOnce(&mut tar::Builder<Vec<u8>>)>); 4] = [
        (
            "remontee.ombra",
            Box::new(|b| raw_entry(b, b"../evade.txt", tar::EntryType::Regular, b"x", None)),
        ),
        (
            "absolu.ombra",
            Box::new(|b| raw_entry(b, b"/tmp/evade.txt", tar::EntryType::Regular, b"x", None)),
        ),
        (
            "lien.ombra",
            Box::new(|b| raw_entry(b, b"lien", tar::EntryType::Symlink, b"", Some(b"/etc"))),
        ),
        (
            "double.ombra",
            Box::new(|b| {
                raw_entry(b, b"a.txt", tar::EntryType::Regular, b"1", None);
                raw_entry(b, b"a.txt", tar::EntryType::Regular, b"2", None);
            }),
        ),
    ];
    for (name, build) in cases {
        malicious_archive(&env, name, build);
        let dest = env.p(&format!("dest-{name}"));
        fs::create_dir(&dest).unwrap();
        env.cmd()
            .args(["open", name, "-o", dest.to_str().unwrap(), "-k", "k.key"])
            .assert()
            .code(4)
            .stderr(predicate::str::contains("archive refusée"));
        assert!(
            fs::read_dir(&dest).unwrap().next().is_none(),
            "{name} : rien ne doit être écrit"
        );
        assert!(!env.p("evade.txt").exists());
    }
}

#[test]
fn cle_de_recuperation_et_changement_de_mot_de_passe() {
    let env = Env::new();
    let secret = RecoverySecret::generate().unwrap();
    fs::write(
        env.p("config/config.toml"),
        format!(
            "recovery_public_key = \"{}\"\n",
            secret.public_key().to_encoded()
        ),
    )
    .unwrap();
    fs::write(
        env.p("recup.txt"),
        format!("{}\n", secret.to_encoded().as_str()),
    )
    .unwrap();
    env.cmd()
        .args(["key", "recovery-show"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("OMP1-"));
    fs::write(env.p("a.txt"), "à récupérer").unwrap();
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "--password-file",
            "mdp.txt",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success();
    // Ouverture avec la seule clé de récupération.
    env.cmd()
        .args([
            "open",
            "a.txt.ombra",
            "-o",
            "r1",
            "--recovery-file",
            "recup.txt",
        ])
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(env.p("r1/a.txt")).unwrap(),
        "à récupérer"
    );
    // Nouveau mot de passe grâce à la clé de récupération.
    fs::write(
        env.p("nouveau.txt"),
        "nouvelle-phrase-de-passe-tres-solide-2026\n",
    )
    .unwrap();
    env.cmd()
        .args([
            "-y",
            "key",
            "recover",
            "a.txt.ombra",
            "--recovery-file",
            "recup.txt",
            "--password-file",
            "nouveau.txt",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success();
    env.cmd()
        .args([
            "open",
            "a.txt.ombra",
            "-o",
            "r2",
            "--password-file",
            "nouveau.txt",
        ])
        .assert()
        .success();
    env.cmd()
        .args([
            "open",
            "a.txt.ombra",
            "-o",
            "r3",
            "--password-file",
            "mdp.txt",
        ])
        .assert()
        .code(3);
    // La clé de récupération n'est jamais écrite dans la configuration.
    let conf = fs::read_to_string(env.p("config/config.toml")).unwrap();
    assert!(!conf.contains("OMR1"));
}

#[test]
fn phrase_de_passe_jamais_sur_stdout() {
    let env = Env::new();
    env.cmd()
        .args(["key", "passphrase"])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty());
    env.cmd()
        .args(["key", "passphrase", "--words", "8", "-o", "phrase.txt"])
        .assert()
        .success();
    let phrase = fs::read_to_string(env.p("phrase.txt")).unwrap();
    assert_eq!(phrase.trim().split('-').count(), 8);
}

#[test]
fn aide_en_francais() {
    let env = Env::new();
    env.cmd()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Chiffre un fichier ou un dossier"));
    env.cmd()
        .args(["help", "seal"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Exemples"));
    env.cmd()
        .assert()
        .success()
        .stdout(predicate::str::contains("Utilisation : ombra")); // sans terminal : aide
}

#[test]
fn argon2_demesure_demande_confirmation() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "x").unwrap();
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success();
    // Mémoire Argon2 du premier emplacement (octets 18..22) portée à 4 Gio.
    let mut bytes = fs::read(env.p("a.txt.ombra")).unwrap();
    bytes[18..22].copy_from_slice(&(4u32 * 1024 * 1024).to_be_bytes());
    fs::write(env.p("piege.ombra"), &bytes).unwrap();
    env.cmd()
        .args([
            "open",
            "piege.ombra",
            "-o",
            "sortie",
            "--password-file",
            "mdp.txt",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("inhabituellement coûteuse"));
    assert!(!env.p("sortie").exists());
}

#[test]
fn fichier_mot_de_passe_avec_bom() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "x").unwrap();
    fs::write(env.p("bom.txt"), format!("\u{feff}{PASSWORD}\r\n")).unwrap();
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "--password-file",
            "bom.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success();
    env.cmd()
        .args([
            "open",
            "a.txt.ombra",
            "-o",
            "r",
            "--password-file",
            "mdp.txt",
        ])
        .assert()
        .success();
}

#[test]
fn fichier_secret_trop_gros_refuse() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "x").unwrap();
    fs::write(env.p("gros.key"), vec![b'A'; 100_000]).unwrap();
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "-k",
            "gros.key",
            "--no-password",
            "--no-recovery",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("trop volumineux"));
}
