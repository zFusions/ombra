//! Tests de bout en bout du binaire `ombra` (mode non interactif).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::type_complexity,
    clippy::too_many_lines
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
            signed: false,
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
    let cases: [(&str, Box<dyn FnOnce(&mut tar::Builder<Vec<u8>>)>); 7] = [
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
        (
            "racines.ombra",
            Box::new(|b| {
                raw_entry(b, b"photo.jpg", tar::EntryType::Regular, b"1", None);
                raw_entry(b, b"version.dll", tar::EntryType::Regular, b"2", None);
            }),
        ),
        (
            "terminal.ombra",
            Box::new(|b| raw_entry(b, b"\x1b[2Jfaux", tar::EntryType::Regular, b"x", None)),
        ),
        (
            "nom-geant.ombra",
            Box::new(|b| {
                let name = vec![b'a'; 1 << 20];
                let mut h = tar::Header::new_gnu();
                h.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
                h.set_entry_type(tar::EntryType::GNULongName);
                h.set_size(name.len() as u64);
                h.set_cksum();
                b.append(&h, name.as_slice()).unwrap();
                raw_entry(b, b"a", tar::EntryType::Regular, b"x", None);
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
            .stderr(predicate::str::contains("archive refusée"))
            .stderr(predicate::function(|s: &str| {
                !s.contains('\x1b') && s.len() < 2000
            }));
        // `verify` refuse tout ce que `open` refuserait.
        env.cmd()
            .args(["verify", name, "-k", "k.key"])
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

/// Argon2id 1 Gio par ouverture de coffre : ces tests passent un par un.
static VAULT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn vault_guard() -> std::sync::MutexGuard<'static, ()> {
    VAULT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Installe un coffre à partir de 12 mots générés ; renvoie la phrase.
fn install_vault(env: &Env) -> String {
    let phrase = ombra_core::RecoveryPhrase::generate().unwrap();
    let text = phrase.to_text().to_string();
    // Numérotation et majuscules tolérées, comme sur une feuille recopiée.
    let numbered: Vec<String> = text
        .split(' ')
        .enumerate()
        .map(|(i, w)| format!("{}. {}", i + 1, w.to_uppercase()))
        .collect();
    fs::write(
        env.p("mots.txt"),
        format!("# mes 12 mots\n{}\n", numbered.join("\n")),
    )
    .unwrap();
    env.cmd()
        .args([
            "vault",
            "restore",
            "--phrase-file",
            "mots.txt",
            "--password-file",
            "mdp.txt",
            "--no-device-binding",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("Coffre restauré"));
    assert!(env.p("config/coffre.ombra").is_file());
    let coffre = fs::read(env.p("config/coffre.ombra")).unwrap();
    assert!(!String::from_utf8_lossy(&coffre).contains("OMK1"));
    text
}

#[test]
fn coffre_chiffre_et_dechiffre_sans_mot_de_passe_par_fichier() {
    let env = Env::new();
    let _g = vault_guard();
    let src = env.sample_tree();
    install_vault(&env);
    env.cmd()
        .args([
            "seal",
            "Projets",
            "--vault-password-file",
            "mdp.txt",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""methods":["vault"]"#));
    // Ni mot de passe propre au fichier, ni secret lisible.
    let info = env
        .cmd()
        .args(["info", "Projets.ombra", "--json"])
        .assert()
        .success();
    let out = String::from_utf8(info.get_output().stdout.clone()).unwrap();
    assert!(!out.contains("password"), "{out}");
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "restauration",
            "--vault-password-file",
            "mdp.txt",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("Déchiffré et vérifié"));
    same_tree(&src, &env.p("restauration/Projets"));
}

#[test]
fn coffre_mauvais_mot_de_passe_code_3() {
    let env = Env::new();
    let _g = vault_guard();
    env.sample_tree();
    install_vault(&env);
    env.cmd()
        .args(["seal", "Projets", "--vault-password-file", "mdp.txt"])
        .assert()
        .success();
    fs::write(env.p("faux.txt"), "pas-le-bon-mot-de-passe-du-tout\n").unwrap();
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r",
            "--vault-password-file",
            "faux.txt",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("mot de passe du coffre incorrect"));
    assert!(!env.p("r").exists());
    // Sans terminal ni fichier : erreur claire, pas de blocage.
    env.cmd()
        .args(["seal", "Projets", "-o", "x.ombra"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--vault-password-file"));
}

#[test]
fn coffre_douze_mots_ouvrent_tout_et_changement_de_mot_de_passe() {
    let env = Env::new();
    let _g = vault_guard();
    env.sample_tree();
    let words = install_vault(&env);
    env.cmd()
        .args(["seal", "Projets", "--vault-password-file", "mdp.txt"])
        .assert()
        .success();
    // Mot de passe oublié : les 12 mots ouvrent directement le fichier.
    fs::write(env.p("secours.txt"), format!("{words}\n")).unwrap();
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r1",
            "--recovery-file",
            "secours.txt",
        ])
        .assert()
        .success();
    // Un mot faux est détecté par le contrôle, pas transformé en autre clé.
    let mut bad: Vec<&str> = words.split(' ').collect();
    bad.swap(0, 1);
    fs::write(env.p("faux-mots.txt"), bad.join(" ")).unwrap();
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r2",
            "--recovery-file",
            "faux-mots.txt",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("phrase de secours invalide"));

    // Changement de mot de passe : l'ancien ne marche plus, le nouveau oui, le fichier est intact.
    fs::write(
        env.p("neuf.txt"),
        "comete-rivage-falaise-orchidee-tunnel-jeudi\n",
    )
    .unwrap();
    env.cmd()
        .args([
            "vault",
            "password",
            "--vault-password-file",
            "mdp.txt",
            "--password-file",
            "neuf.txt",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("Mot de passe changé"));
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r3",
            "--vault-password-file",
            "mdp.txt",
        ])
        .assert()
        .code(3);
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r4",
            "--vault-password-file",
            "neuf.txt",
        ])
        .assert()
        .success();
}

#[test]
fn coffre_restaure_sur_un_autre_ordinateur() {
    let env = Env::new();
    let _g = vault_guard();
    env.sample_tree();
    install_vault(&env);
    env.cmd()
        .args(["seal", "Projets", "--vault-password-file", "mdp.txt"])
        .assert()
        .success();
    // « Nouvel ordinateur » : configuration vide, mêmes 12 mots, autre mot de passe.
    fs::remove_dir_all(env.p("config")).unwrap();
    fs::create_dir(env.p("config")).unwrap();
    fs::write(
        env.p("autre.txt"),
        "girafe-lanterne-boussole-verger-nuage-samedi\n",
    )
    .unwrap();
    env.cmd()
        .args([
            "vault",
            "restore",
            "--phrase-file",
            "mots.txt",
            "--password-file",
            "autre.txt",
            "--no-device-binding",
        ])
        .assert()
        .success();
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r",
            "--vault-password-file",
            "autre.txt",
        ])
        .assert()
        .success();
    // D'autres 12 mots ne remplacent pas le coffre sans confirmation.
    let other = ombra_core::RecoveryPhrase::generate().unwrap();
    fs::write(env.p("autres-mots.txt"), other.to_text().as_str()).unwrap();
    env.cmd()
        .args([
            "vault",
            "restore",
            "--phrase-file",
            "autres-mots.txt",
            "--password-file",
            "autre.txt",
            "--no-device-binding",
        ])
        .assert()
        .failure();
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r2",
            "--vault-password-file",
            "autre.txt",
        ])
        .assert()
        .success();
}

#[test]
fn coffre_mot_de_passe_dedie_pour_partager() {
    let env = Env::new();
    let _g = vault_guard();
    env.sample_tree();
    install_vault(&env);
    env.cmd()
        .args([
            "seal",
            "Projets",
            "--no-vault",
            "--no-recovery",
            "--password-file",
            "mdp.txt",
            "--kdf",
            "moderate",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""methods":["password"]"#));
    env.cmd()
        .args(["vault", "status", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""configured":true"#));
}

#[test]
fn coffre_config_falsifiee_n_ajoute_aucun_acces() {
    let env = Env::new();
    let _g = vault_guard();
    env.sample_tree();
    install_vault(&env);
    // Un programme malveillant remplace la clé de récupération de config.toml par la sienne.
    let attacker = RecoverySecret::generate().unwrap();
    let cfg = env.p("config/config.toml");
    let text = fs::read_to_string(&cfg).unwrap();
    fs::write(
        &cfg,
        format!(
            "recovery_public_key = \"{}\"\n{text}",
            attacker.public_key().to_encoded()
        ),
    )
    .unwrap();
    env.cmd()
        .args(["seal", "Projets", "--vault-password-file", "mdp.txt"])
        .assert()
        .success();
    fs::write(env.p("pirate.txt"), attacker.to_encoded().as_str()).unwrap();
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r",
            "--recovery-file",
            "pirate.txt",
        ])
        .assert()
        .code(3);
    assert!(!env.p("r").exists());
}

/// Liaison à l'appareil, avec le vrai Gestionnaire d'identification de Windows.
/// (Le trousseau macOS des machines de CI n'est pas utilisable sans session ouverte.)
#[cfg(windows)]
#[test]
fn coffre_lie_a_l_appareil_inutilisable_ailleurs() {
    let env = Env::new();
    let _g = vault_guard();
    env.sample_tree();
    let phrase = ombra_core::RecoveryPhrase::generate().unwrap();
    fs::write(env.p("mots.txt"), phrase.to_text().as_str()).unwrap();
    env.cmd()
        .args([
            "vault",
            "restore",
            "--phrase-file",
            "mots.txt",
            "--password-file",
            "mdp.txt",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""device_bound":true"#));
    let cfg = fs::read_to_string(env.p("config/config.toml")).unwrap();
    let fp = cfg
        .lines()
        .find_map(|l| l.strip_prefix("vault_fingerprint = "))
        .unwrap()
        .trim_matches('"')
        .to_string();
    let store: std::sync::Arc<keyring_core::CredentialStore> =
        windows_native_keyring_store::Store::new().unwrap();
    let entry =
        keyring_core::Entry::new_in_store(&store, "ombra", &format!("coffre-{fp}")).unwrap();

    env.cmd()
        .args(["seal", "Projets", "--vault-password-file", "mdp.txt"])
        .assert()
        .success();
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r1",
            "--vault-password-file",
            "mdp.txt",
        ])
        .assert()
        .success();
    // « Autre appareil » : le coffre et le bon mot de passe, mais pas le secret d'appareil.
    entry.delete_credential().unwrap();
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r2",
            "--vault-password-file",
            "mdp.txt",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("secret d'appareil"));
    assert!(!env.p("r2").exists());
    // Les 12 mots restent le secours.
    env.cmd()
        .args([
            "open",
            "Projets.ombra",
            "-o",
            "r3",
            "--recovery-file",
            "mots.txt",
        ])
        .assert()
        .success();
}

#[test]
fn nom_masque_restaure_au_dechiffrement() {
    let env = Env::new();
    fs::write(env.p("Contrat-ClientX.pdf"), b"contenu confidentiel").unwrap();
    env.cmd()
        .args(["seal", "Contrat-ClientX.pdf", "--hide-name"])
        .args([
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success();
    let sealed: Vec<PathBuf> = fs::read_dir(env.dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "ombra"))
        .collect();
    assert_eq!(sealed.len(), 1);
    let name = sealed[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(!name.contains("Contrat"), "nom révélé : {name}");
    assert_eq!(name.len(), 16 + ".ombra".len());
    fs::create_dir(env.p("sortie")).unwrap();
    env.cmd()
        .arg("open")
        .arg(&sealed[0])
        .args(["-o", "sortie", "--password-file", "mdp.txt"])
        .assert()
        .success();
    assert_eq!(
        fs::read(env.p("sortie/Contrat-ClientX.pdf")).unwrap(),
        b"contenu confidentiel"
    );
}

#[test]
fn partage_refuse_un_mot_de_passe_humain() {
    let env = Env::new();
    fs::write(env.p("a.txt"), b"x").unwrap();
    fs::write(env.p("faible.txt"), "Marseille2024!\n").unwrap();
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
        .stderr(predicate::str::contains("fichier partagé"));
    assert!(!env.p("a.txt.ombra").exists());
}

#[test]
fn mot_de_passe_normalise_nfc() {
    let env = Env::new();
    fs::write(env.p("a.txt"), b"accent").unwrap();
    // « é » décomposé (e + accent combinant) au chiffrement, composé à l'ouverture.
    let decomposed = "cle\u{301}-orbite-sentier-pivoine-glacier-mardi-lampe";
    let composed = "cl\u{e9}-orbite-sentier-pivoine-glacier-mardi-lampe";
    fs::write(env.p("d.txt"), format!("{decomposed}\n")).unwrap();
    fs::write(env.p("c.txt"), format!("{composed}\n")).unwrap();
    env.cmd()
        .args([
            "seal",
            "a.txt",
            "--password-file",
            "d.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success();
    fs::create_dir(env.p("sortie")).unwrap();
    env.cmd()
        .args([
            "open",
            "a.txt.ombra",
            "-o",
            "sortie",
            "--password-file",
            "c.txt",
        ])
        .assert()
        .success();
    assert_eq!(fs::read(env.p("sortie/a.txt")).unwrap(), b"accent");
}

#[test]
fn coffre_substitue_refuse_avant_argon2() {
    let _g = vault_guard();
    let env = Env::new();
    install_vault(&env);
    // Un « coffre » chiffré par l'attaquant avec d'autres paramètres Argon2 est rejeté d'emblée.
    let fake = env.p("faux.txt");
    fs::write(&fake, b"# Coffre ombra v1. SECRET.\n").unwrap();
    env.cmd()
        .args([
            "seal",
            "faux.txt",
            "-o",
            "config/coffre.ombra",
            "--force",
            "-y",
            "--no-vault",
        ])
        .args([
            "--password-file",
            "mdp.txt",
            "--no-recovery",
            "--kdf",
            "moderate",
        ])
        .assert()
        .success();
    fs::write(env.p("a.txt"), b"x").unwrap();
    env.cmd()
        .args(["seal", "a.txt", "--vault-password-file", "mdp.txt"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("contenu du coffre invalide"));
}

/// Chiffre avec le mot de passe de test, sans récupération.
fn seal_cmd(env: &Env, path: &str) -> Command {
    let mut c = env.cmd();
    c.args(["seal", path, "--password-file", "mdp.txt"]).args([
        "--no-recovery",
        "--kdf",
        "moderate",
    ]);
    c
}

fn open_cmd(env: &Env, file: &str, dest: &str) -> Command {
    let mut c = env.cmd();
    c.args(["open", file, "-o", dest, "--password-file", "mdp.txt"]);
    c
}

#[test]
fn ouverture_n_ecrase_jamais() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "ancien").unwrap();
    seal_cmd(&env, "a.txt").assert().success();
    fs::write(env.p("a.txt"), "récent").unwrap();
    open_cmd(&env, "a.txt.ombra", ".")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("déjà présent"));
    assert_eq!(fs::read_to_string(env.p("a.txt")).unwrap(), "récent");
}

#[test]
fn date_absurde_sans_plantage() {
    let env = Env::new();
    env.cmd()
        .args(["key", "new", "-o", "k.key"])
        .assert()
        .success();
    malicious_archive(&env, "date.ombra", |b| {
        let mut h = tar::Header::new_gnu();
        h.set_path("a.txt").unwrap();
        h.set_size(1);
        h.set_mtime(1 << 62);
        h.set_cksum();
        b.append(&h, &b"x"[..]).unwrap();
    });
    env.cmd()
        .args(["open", "date.ombra", "-o", "r", "-k", "k.key"])
        .assert()
        .success();
    assert!(env.p("r/a.txt").is_file());
    no_leftovers(&env.p("r"));
}

#[test]
fn restes_d_une_ouverture_interrompue_signales() {
    let env = Env::new();
    fs::write(env.p("a.txt"), "x").unwrap();
    seal_cmd(&env, "a.txt").assert().success();
    fs::create_dir_all(env.p("r/.ombra-Ab12Cd")).unwrap();
    open_cmd(&env, "a.txt.ombra", "r")
        .assert()
        .success()
        .stderr(predicate::str::contains(".ombra-Ab12Cd"));
    assert!(
        env.p("r/.ombra-Ab12Cd").exists(),
        "jamais supprimé d'office"
    );
}

/// Un nom valide ici est toujours restaurable ; un nom refusé l'est avant de chiffrer.
#[test]
fn nom_reserve_par_windows() {
    let env = Env::new();
    fs::create_dir(env.p("projet")).unwrap();
    // Chemin canonique (`\\\\?\\`) : Windows y accepte la création de `aux.c`.
    let dir = env.p("projet").canonicalize().unwrap();
    fs::write(dir.join("ok.txt"), "ok").unwrap();
    fs::write(dir.join("aux.c"), "x").unwrap();
    fs::write(dir.join("con.txt"), "x").unwrap();
    let res = seal_cmd(&env, "projet").assert();
    if cfg!(windows) {
        res.failure()
            .stderr(predicate::str::contains("aux.c"))
            .stderr(predicate::str::contains("con.txt"));
        assert!(!env.p("projet.ombra").exists());
    } else {
        res.success()
            .stderr(predicate::str::contains("sous Windows"));
        open_cmd(&env, "projet.ombra", "r").assert().success();
        assert!(env.p("r/projet/aux.c").is_file());
    }
    // `Drop` du dossier temporaire ne sait pas toujours effacer ces noms sous Windows.
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn suppression_refusee_si_un_lien_n_est_pas_chiffre() {
    let env = Env::new();
    env.sample_tree();
    std::os::unix::fs::symlink("/etc/hosts", env.p("Projets/lien")).unwrap();
    seal_cmd(&env, "Projets")
        .args(["--delete-original", "-y"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("n'a PAS été supprimé"));
    assert!(env.p("Projets/notes.txt").exists());
}

#[cfg(windows)]
#[test]
fn fichier_verrouille_nomme_dans_l_erreur() {
    use std::os::windows::fs::OpenOptionsExt;
    let env = Env::new();
    env.sample_tree();
    let _lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(env.p("Projets/notes.txt"))
        .unwrap();
    seal_cmd(&env, "Projets")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("notes.txt"));
    assert!(!env.p("Projets.ombra").exists());
}

#[cfg(windows)]
#[test]
fn marque_internet_reportee_sur_les_fichiers_ouverts() {
    let env = Env::new();
    let zone = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://exemple.test/secret\r\n";
    let read_zone = |f: &str| fs::read_to_string(env.p(&format!("{f}:Zone.Identifier")));
    fs::write(env.p("facture.docm"), "x").unwrap();
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    fs::File::options()
        .write(true)
        .open(env.p("facture.docm"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    seal_cmd(&env, "facture.docm").assert().success();
    // Fichier créé ici : aucune marque inventée.
    open_cmd(&env, "facture.docm.ombra", "local")
        .assert()
        .success();
    assert!(read_zone("local/facture.docm").is_err());

    fs::write(env.p("facture.docm.ombra:Zone.Identifier"), zone).unwrap();
    open_cmd(&env, "facture.docm.ombra", "recu")
        .assert()
        .success();
    let mark = read_zone("recu/facture.docm").unwrap();
    assert!(
        mark.contains("ZoneId=3") && !mark.contains("HostUrl"),
        "{mark}"
    );
    let date = fs::metadata(env.p("recu/facture.docm")).unwrap().modified();
    assert_eq!(date.unwrap(), old, "la date d'origine est gardée");

    // Flux brut.
    seal_cmd(&env, "-")
        .args(["-o", "flux.ombra"])
        .write_stdin("x")
        .assert()
        .success();
    fs::write(env.p("flux.ombra:Zone.Identifier"), zone).unwrap();
    open_cmd(&env, "flux.ombra", "flux.exe").assert().success();
    assert!(read_zone("flux.exe").unwrap().contains("ZoneId=3"));
}

#[test]
fn coffre_et_fichier_cle_s_ajoutent() {
    let env = Env::new();
    let _g = vault_guard();
    fs::write(env.p("a.txt"), "x").unwrap();
    install_vault(&env);
    env.cmd()
        .args(["key", "new", "-o", "k.key"])
        .assert()
        .success();
    env.cmd()
        .args(["seal", "a.txt", "-k", "k.key", "--json"])
        .args(["--vault-password-file", "mdp.txt"])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""methods":["keyfile","vault"]"#));
    for (dest, option, file) in [
        ("r1", "-k", "k.key"),
        ("r2", "--recovery-file", "mots.txt"),
        ("r3", "--vault-password-file", "mdp.txt"),
    ] {
        env.cmd()
            .args(["open", "a.txt.ombra", "-o", dest, option, file])
            .assert()
            .success();
    }
    // Accès du coffre écarté par un mot de passe dédié : dit clairement.
    seal_cmd(&env, "a.txt")
        .args(["-o", "b.ombra"])
        .assert()
        .success();
    env.cmd()
        .args(["seal", "a.txt", "-o", "c.ombra", "--kdf", "moderate"])
        .args(["--password-file", "mdp.txt"])
        .assert()
        .success()
        .stderr(predicate::str::contains("ni avec vos 12 mots"));
}

#[test]
fn coffre_jamais_remplace_sans_question_si_config_absente() {
    let env = Env::new();
    let _g = vault_guard();
    install_vault(&env);
    let before = fs::read(env.p("config/coffre.ombra")).unwrap();
    fs::remove_file(env.p("config/config.toml")).unwrap();
    let other = ombra_core::RecoveryPhrase::generate().unwrap();
    fs::write(env.p("autres.txt"), other.to_text().as_str()).unwrap();
    let restore = || {
        let mut c = env.cmd();
        c.args(["vault", "restore", "--phrase-file", "autres.txt"])
            .args(["--password-file", "mdp.txt", "--no-device-binding"]);
        c
    };
    restore().assert().code(2);
    assert_eq!(fs::read(env.p("config/coffre.ombra")).unwrap(), before);
    restore().arg("-y").assert().success();
    assert_ne!(fs::read(env.p("config/coffre.ombra")).unwrap(), before);
}

#[test]
fn coffre_disparu_sans_repli_sur_config() {
    let env = Env::new();
    let _g = vault_guard();
    fs::write(env.p("a.txt"), "x").unwrap();
    install_vault(&env);
    // Le coffre est effacé et config.toml reçoit la clé d'un pirate.
    fs::remove_file(env.p("config/coffre.ombra")).unwrap();
    let attacker = RecoverySecret::generate().unwrap();
    let cfg = env.p("config/config.toml");
    let text = fs::read_to_string(&cfg).unwrap();
    let key = attacker.public_key().to_encoded();
    fs::write(&cfg, format!("recovery_public_key = \"{key}\"\n{text}")).unwrap();
    env.cmd()
        .args(["seal", "a.txt", "--vault-password-file", "mdp.txt"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("a disparu"));
    env.cmd()
        .args(["seal", "a.txt", "--password-file", "mdp.txt", "--json"])
        .args(["--kdf", "moderate"])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""methods":["password"]"#));
}

/// Adresse du coffre de `env`, lue sur la sortie standard.
fn address_of(env: &Env) -> String {
    let out = env
        .cmd()
        .args(["address", "--vault-password-file", "mdp.txt"])
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn coffre_partage_par_adresse() {
    let (alice, bob) = (Env::new(), Env::new());
    let _g = vault_guard();
    install_vault(&bob);
    let address = address_of(&bob);
    assert!(address.starts_with("OMA1-"));

    fs::write(alice.p("a.txt"), "secret").unwrap();
    // Alice n'a pas de coffre et ne tape aucun mot de passe.
    alice
        .cmd()
        .args(["seal", "a.txt", "--to", &address, "--no-recovery", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""methods":["address"]"#));
    // Elle ne pourrait plus rouvrir le fichier : l'original n'est jamais supprimé.
    alice
        .cmd()
        .args(["seal", "a.txt", "--to", &address, "--no-recovery", "-y"])
        .args(["-o", "b.ombra", "--delete-original"])
        .assert()
        .code(2);
    assert!(alice.p("a.txt").exists() && !alice.p("b.ombra").exists());
    // Faute de frappe dans l'adresse.
    alice
        .cmd()
        .args(["seal", "a.txt", "-o", "c.ombra", "--no-recovery"])
        .args(["--to", &address.replace("OMA1-", "OMA1-A")])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("adresse ombra invalide"));

    fs::copy(alice.p("a.txt.ombra"), bob.p("a.txt.ombra")).unwrap();
    for (dest, option, file) in [
        ("r1", "--vault-password-file", "mdp.txt"),
        ("r2", "--recovery-file", "mots.txt"),
    ] {
        bob.cmd()
            .args(["open", "a.txt.ombra", "-o", dest, option, file])
            .assert()
            .success();
        assert_eq!(
            fs::read_to_string(bob.p(&format!("{dest}/a.txt"))).unwrap(),
            "secret"
        );
    }
    // Un autre coffre ne l'ouvre pas.
    let eve = Env::new();
    install_vault(&eve);
    fs::copy(alice.p("a.txt.ombra"), eve.p("a.txt.ombra")).unwrap();
    eve.cmd()
        .args(["open", "a.txt.ombra", "-o", "r"])
        .args(["--vault-password-file", "mdp.txt"])
        .assert()
        .failure();
    assert!(!eve.p("r").exists());
}

#[test]
fn coffre_mise_a_jour_des_anciens_fichiers() {
    use ombra_core::{Argon2Params, Recipient, SealOptions};
    let env = Env::new();
    let _g = vault_guard();
    let old = install_vault(&env);
    let old_address = address_of(&env);
    fs::create_dir(env.p("d")).unwrap();
    env.cmd()
        .args(["key", "new", "-o", "k.key"])
        .assert()
        .success();
    fs::write(env.p("d/a.txt"), "ancien").unwrap();
    fs::write(env.p("d/b.txt"), "partagé").unwrap();
    for (file, extra) in [("d/a.txt", None), ("d/b.txt", Some("k.key"))] {
        let mut c = env.cmd();
        c.args(["seal", file, "--vault-password-file", "mdp.txt"]);
        if let Some(k) = extra {
            c.args(["-k", k]);
        }
        c.assert().success();
    }
    let shared = fs::read(env.p("d/b.txt.ombra")).unwrap();
    env.cmd()
        .args(["seal", "d/a.txt", "--to", &old_address, "-o", "recu.ombra"])
        .args(["--no-vault", "--anonymous", "--no-recovery"])
        .assert()
        .success();

    // Coffre après « Nouveaux 12 mots » : clé actuelle, puis ancienne clé.
    let new = ombra_core::RecoveryPhrase::generate().unwrap();
    let old = ombra_core::RecoveryPhrase::from_text(&old).unwrap();
    fs::write(env.p("neufs.txt"), new.to_text().as_str()).unwrap();
    let vault = format!(
        "# Coffre ombra v1. SECRET.\n{}\n{}\n{}\n",
        new.profile_key().unwrap().to_encoded().as_str(),
        old.profile_key().unwrap().to_encoded().as_str(),
        new.recovery_secret().unwrap().public_key().to_encoded(),
    );
    let password = fs::read_to_string(env.p("mdp.txt")).unwrap();
    let mut out = Vec::new();
    ombra_core::seal(
        SealOptions::default(),
        &[Recipient::Password {
            password: password.trim().as_bytes(),
            params: Argon2Params::PARANOID,
        }],
        &mut vault.as_bytes(),
        &mut out,
        &mut |_| {},
    )
    .unwrap();
    fs::write(env.p("config/coffre.ombra"), out).unwrap();

    let open_new = |file: &str, dest: &str| {
        let mut c = env.cmd();
        c.args(["open", file, "-o", dest, "--recovery-file", "neufs.txt"]);
        c
    };
    open_new("d/a.txt.ombra", "avant").assert().code(3);
    let update = |extra: &[&str]| {
        let mut c = env.cmd();
        c.args(["vault", "update", "d", "--vault-password-file", "mdp.txt"])
            .args(extra);
        c
    };
    let before = fs::read(env.p("d/a.txt.ombra")).unwrap();
    update(&["--dry-run"]).assert().success();
    assert_eq!(fs::read(env.p("d/a.txt.ombra")).unwrap(), before);
    update(&["-y"])
        .assert()
        .success()
        .stderr(predicate::str::contains("laissé tel quel"));
    open_new("d/a.txt.ombra", "apres").assert().success();
    assert_eq!(fs::read_to_string(env.p("apres/a.txt")).unwrap(), "ancien");
    // Fichier d'une ancienne version, avec son accès X25519 : retiré, contenu intact.
    let current = new.profile_key().unwrap();
    let legacy_public = new.recovery_secret().unwrap().public_key();
    let source = fs::read(env.p("d/a.txt.ombra")).unwrap();
    let mut legacy = Vec::new();
    ombra_core::rekey(
        &[ombra_core::Identity::KeyFile(&current)],
        &[
            Recipient::KeyFile(&current),
            Recipient::Recovery(&legacy_public),
        ],
        &mut source.as_slice(),
        &mut legacy,
        &mut |_| {},
    )
    .unwrap();
    fs::write(env.p("d/a.txt.ombra"), legacy).unwrap();
    let post_quantum = |expected: &str| {
        env.cmd()
            .args(["info", "d/a.txt.ombra", "--json"])
            .assert()
            .success()
            .stdout(predicate::str::contains(expected));
    };
    post_quantum(r#""post_quantum":false"#);
    update(&["-y"]).assert().success();
    post_quantum(r#""post_quantum":true"#);
    open_new("d/a.txt.ombra", "pq").assert().success();
    assert_eq!(fs::read_to_string(env.p("pq/a.txt")).unwrap(), "ancien");
    // Le fichier partagé avec un autre accès n'a pas bougé.
    assert_eq!(fs::read(env.p("d/b.txt.ombra")).unwrap(), shared);
    no_leftovers(&env.p("d"));
    // L'ancienne adresse fonctionne encore.
    env.cmd()
        .args(["open", "recu.ombra", "-o", "recu"])
        .args(["--vault-password-file", "mdp.txt"])
        .assert()
        .success();
}

#[test]
fn coffre_contacts() {
    let env = Env::new();
    let _g = vault_guard();
    install_vault(&env);
    let vault = |args: &[&str]| {
        let mut c = env.cmd();
        c.args(args)
            .args(["--vault-password-file", "mdp.txt", "--json"]);
        c
    };
    let person = |file: &str| {
        let secret = KeyFile::generate().unwrap().address_secret().unwrap();
        fs::write(env.p(file), secret.address().to_file_contents()).unwrap();
        secret
    };
    let (leo, _eve) = (person("leo.txt"), person("eve.txt"));
    vault(&["contact", "add", "Léo", "leo.txt", "-y"])
        .assert()
        .success()
        .stdout(predicate::str::contains(leo.address().fingerprint()));
    // Une autre adresse sous le même nom : jamais remplacée, même avec -y.
    vault(&["contact", "add", "LÉO", "eve.txt", "-y"])
        .assert()
        .failure();
    // Le carnet n'apparaît pas en clair sur le disque.
    let raw = fs::read(env.p("config/coffre.ombra")).unwrap();
    assert!(!raw.windows(4).any(|w| w == "Léo".as_bytes()));

    fs::write(env.p("a.txt"), "pour Léo").unwrap();
    vault(&["seal", "a.txt", "--to", "léo"])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""methods":["vault","address"]"#));
    let sealed = fs::read(env.p("a.txt.ombra")).unwrap();
    // L'expéditeur garde son accès, Léo a le sien, et rien n'est en X25519 seul.
    vault(&["open", "a.txt.ombra", "-o", "moi"])
        .assert()
        .success();
    ombra_core::open(
        &[ombra_core::Identity::Address(&leo)],
        &mut sealed.as_slice(),
        &mut std::io::sink(),
        &mut |_| {},
    )
    .unwrap();
    vault(&["seal", "a.txt", "--to", "Inconnu", "-o", "x.ombra"])
        .assert()
        .code(2);
    assert!(!env.p("x.ombra").exists());

    // Le carnet survit à un changement de mot de passe.
    fs::write(
        env.p("mdp2.txt"),
        "caverne-tulipe-moulin-orage-pinceau-lundi",
    )
    .unwrap();
    vault(&["vault", "password", "--password-file", "mdp2.txt"])
        .assert()
        .success();
    fs::copy(env.p("mdp2.txt"), env.p("mdp.txt")).unwrap();
    vault(&["contact", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Léo"));
    vault(&["contact", "remove", "Léo", "-y"])
        .assert()
        .success();
    vault(&["seal", "a.txt", "--to", "Léo", "-o", "y.ombra"])
        .assert()
        .code(2);
}

#[test]
fn adresse_et_ancienne_cle_de_recuperation() {
    let env = Env::new();
    let classic = RecoverySecret::generate().unwrap();
    fs::write(
        env.p("config/config.toml"),
        format!(
            "recovery_public_key = \"{}\"\n",
            classic.public_key().to_encoded()
        ),
    )
    .unwrap();
    let bob = KeyFile::generate().unwrap().address_secret().unwrap();
    fs::write(env.p("bob.txt"), bob.address().to_file_contents()).unwrap();
    fs::write(env.p("a.txt"), "x").unwrap();
    // La clé X25519 configurée n'est pas ajoutée, et c'est dit.
    env.cmd()
        .args(["seal", "a.txt", "--to-file", "bob.txt"])
        .assert()
        .success()
        .stderr(predicate::str::contains("n'est pas ajoutée"));
    env.cmd()
        .args(["info", "a.txt.ombra", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""post_quantum":true"#))
        .stdout(predicate::str::contains("recovery").not());
}

/// Deux personnes avec chacune un coffre : le destinataire sait qui envoie.
#[test]
fn expediteur_verifie() {
    let (alice, bob) = (Env::new(), Env::new());
    let _g = vault_guard();
    install_vault(&alice);
    install_vault(&bob);
    let vault = |env: &Env, args: &[&str]| {
        let mut c = env.cmd();
        c.args(args)
            .args(["--vault-password-file", "mdp.txt", "--json"]);
        c
    };
    fs::write(bob.p("alice.txt"), address_of(&alice)).unwrap();
    fs::write(alice.p("bob.txt"), address_of(&bob)).unwrap();
    fs::write(alice.p("a.txt"), "secret").unwrap();
    let seal = |out: &str, extra: &[&str]| {
        let mut args = vec!["seal", "a.txt", "--to-file", "bob.txt", "-o", out];
        args.extend(extra);
        vault(&alice, &args)
            .assert()
            .success()
            .stdout(predicate::str::contains(format!(
                r#""signed":{}"#,
                extra.is_empty()
            )));
        fs::copy(alice.p(out), bob.p(out)).unwrap();
    };
    seal("signe.ombra", &[]);
    seal("anonyme.ombra", &["--anonymous"]);
    let verify = |env: &Env, file: &str, expected: &str| {
        vault(env, &["verify", file])
            .assert()
            .success()
            .stdout(predicate::str::contains(expected));
    };
    verify(&alice, "signe.ombra", r#""status":"self""#);
    verify(&bob, "signe.ombra", r#""status":"unknown""#);
    verify(&bob, "anonyme.ombra", r#""status":"unsigned""#);
    vault(&bob, &["contact", "add", "Alice", "alice.txt", "-y"])
        .assert()
        .success();
    vault(&bob, &["open", "signe.ombra", "-o", "r"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            r#""name":"Alice","status":"contact""#,
        ));
    assert_eq!(fs::read_to_string(bob.p("r/a.txt")).unwrap(), "secret");

    // Fin du fichier (expéditeur) changée, somme publique recalculée : rien n'est écrit.
    let mut bytes = fs::read(bob.p("signe.ombra")).unwrap();
    let end = bytes.len() - 32;
    bytes[end - 1] ^= 1;
    let sum = <sha2::Sha256 as sha2::Digest>::digest(&bytes[..end]);
    bytes[end..].copy_from_slice(&sum);
    fs::write(bob.p("faux.ombra"), bytes).unwrap();
    vault(&bob, &["open", "faux.ombra", "-o", "f"])
        .assert()
        .code(4)
        .stdout(predicate::str::contains(
            "signature de l'expéditeur invalide",
        ));
    assert!(!bob.p("f/a.txt").exists());

    // Sans mot de passe du coffre : refus explicite, jamais un envoi non signé en silence.
    alice
        .cmd()
        .args(["seal", "a.txt", "--to-file", "bob.txt", "--no-vault"])
        .args(["-o", "muet.ombra"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--anonymous"));
    assert!(!alice.p("muet.ombra").exists());
}
