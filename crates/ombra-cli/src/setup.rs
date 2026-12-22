//! Assistant de première utilisation (`ombra setup`) et commandes `ombra vault`.

use std::fs::File;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};

use crate::fsops::{AtomicFile, Busy, Interruptible};
use ombra_core::{Header, Identity, KeyFile, PHRASE_WORDS, Recipient, RecoveryPhrase, SlotKind};
use serde_json::json;
use zeroize::Zeroizing;

use crate::cli::VaultCommand;
use crate::config::Config;
use crate::errors::CliError;
use crate::render::{Row, Tone};
use crate::secrets::{self, Secret};
use crate::ui::Ui;
use crate::vault::{self, Contact};

const STEPS: [&str; 3] = ["12 mots de secours", "Vérification", "Mot de passe"];
/// Mots demandés pour vérifier la copie papier.
const CHECKS: usize = 3;
const TRIES_PER_WORD: u32 = 3;

fn require_terminal(ui: &Ui) -> Result<(), CliError> {
    if ui.interactive() {
        Ok(())
    } else {
        Err(CliError::usage(
            "l'assistant affiche vos 12 mots une seule fois : un terminal est nécessaire",
            "lancez ombra setup dans un terminal (sans --json ni redirection)",
        ))
    }
}

fn cancelled() -> CliError {
    CliError::with_hint(
        "création du coffre annulée",
        "rien n'a été enregistré. Relancez ombra setup quand vous serez prêt",
    )
}

/// `ombra setup`.
pub fn run(ui: &Ui) -> Result<(), CliError> {
    ui.set_guided(true);
    let res = welcome(ui);
    ui.set_guided(false);
    res
}

/// Accueil : créer le coffre, le restaurer avec les 12 mots, ou reporter. Avec un coffre déjà
/// en place, propose de nouveaux 12 mots.
pub fn welcome(ui: &Ui) -> Result<(), CliError> {
    require_terminal(ui)?;
    if vault::exists() {
        ui.screen("Nouveaux 12 mots");
        return new_words(ui);
    }
    ui.screen("Bienvenue");
    if vault::configured() {
        ui.warn("Un coffre existait sur cet ordinateur, mais coffre.ombra a disparu.");
        ui.detail("Restaurez-le avec vos 12 mots : un nouveau coffre n'ouvrirait pas vos anciens fichiers.");
    }
    ui.card(
        "Votre coffre",
        Tone::Accent,
        &[
            Row::text("Il protège tous vos fichiers. À créer une seule fois :"),
            Row::Blank,
            Row::kv("1", "12 mots de secours, sur papier"),
            Row::kv("2", "vérification de votre copie"),
            Row::kv("3", "votre mot de passe"),
        ],
    );
    eprintln!();
    let choice = ui.select(
        "Commencer",
        &[
            "Créer mon coffre",
            "Restaurer avec mes 12 mots",
            "Plus tard",
        ],
        0,
    )?;
    match choice {
        Some(0) => create(ui, Vec::new(), Vec::new()),
        Some(1) => restore(ui, None, None, false),
        _ => Ok(()),
    }
}

/// Feuille perdue ou vue par quelqu'un : nouveaux 12 mots, sans perdre l'accès aux anciens
/// fichiers (leur clé reste dans le coffre).
pub fn new_words(ui: &Ui) -> Result<(), CliError> {
    require_terminal(ui)?;
    ui.card(
        "Créer de nouveaux 12 mots",
        Tone::Warn,
        &[
            Row::text("À faire si votre feuille est perdue ou si quelqu'un l'a vue."),
            Row::Blank,
            Row::bullet("Vos prochains fichiers s'ouvriront avec les nouveaux mots."),
            Row::bullet(
                "Vos fichiers actuels ne s'ouvriront plus qu'avec le mot de passe de ce coffre, ou les anciens mots.",
            ),
            Row::bullet(
                "Mettez-les à jour juste après (Plus d'options) : si vous oubliez ce mot de passe avant, les nouveaux mots ne les récupéreront pas.",
            ),
        ],
    );
    eprintln!();
    if !ui.confirm("Créer de nouveaux 12 mots ?", false)? {
        ui.info("Rien n'a changé.");
        return Ok(());
    }
    let opened = vault::unlock(ui, None)?;
    create(ui, opened.to_previous(), opened.contacts.clone())
}

/// Avertit si une ancienne clé de récupération (sans coffre) va être remplacée.
fn confirm_replace_legacy(ui: &Ui) -> Result<(), CliError> {
    if Config::load()?.recovery_public_key.is_none() {
        return Ok(());
    }
    ui.warn("Une clé de récupération (OMR1-...) est déjà configurée : le coffre va la remplacer.");
    ui.detail("Vos anciens fichiers s'ouvrent toujours avec leur mot de passe ou cette ancienne clé : gardez-la.");
    if ui.confirm("Continuer ?", true)? {
        Ok(())
    } else {
        Err(cancelled())
    }
}

/// Grille numérotée des 12 mots, lue colonne par colonne.
fn word_grid(words: &[&str]) -> Vec<String> {
    let narrow = console::Term::stderr().size().1 < 64;
    let cols = if narrow { 2 } else { 3 };
    let rows = PHRASE_WORDS.div_ceil(cols);
    (0..rows)
        .map(|r| {
            (0..cols)
                .filter_map(|c| {
                    let i = c * rows + r;
                    words.get(i).map(|w| format!("{:>2}. {w:<11}", i + 1))
                })
                .collect::<Vec<_>>()
                .join("  ")
                .trim_end()
                .to_string()
        })
        .collect()
}

/// Positions (distinctes, triées) des mots à faire recopier.
fn pick_positions() -> Result<Vec<usize>, CliError> {
    let mut picked: Vec<usize> = Vec::with_capacity(CHECKS);
    while picked.len() < CHECKS {
        let v = getrandom::u32().map_err(|_| {
            CliError::with_hint("aléa système indisponible", "relancez ombra doctor")
        })?;
        let pos = (v % 12) as usize;
        if !picked.contains(&pos) {
            picked.push(pos);
        }
    }
    picked.sort_unstable();
    Ok(picked)
}

fn create(ui: &Ui, previous: Vec<KeyFile>, contacts: Vec<Contact>) -> Result<(), CliError> {
    if previous.is_empty() {
        confirm_replace_legacy(ui)?;
    }
    let phrase = RecoveryPhrase::generate()?;
    let words = phrase.words();
    loop {
        ui.screen_steps("Création du coffre", &STEPS, 0);
        let mut rows: Vec<Row> = word_grid(&words)
            .into_iter()
            .map(|l| Row::Strong(l, Tone::Accent))
            .collect();
        rows.extend([
            Row::Blank,
            Row::note("Sur papier, dans l'ordre. Jamais en photo ni dans un fichier."),
        ]);
        ui.show_secret("Vos 12 mots de secours", &rows);
        let noted = ui.pause("Notez-les, puis")?;
        // Écran et historique effacés : les mots ne restent nulle part.
        ui.clear();
        if !noted {
            return Err(cancelled());
        }
        ui.screen_steps("Création du coffre", &STEPS, 1);
        eprintln!();
        if verify_copy(ui, &words)? {
            break;
        }
        ui.warn("Trop d'erreurs. Les mots vont être réaffichés.");
        if !ui.pause("Corrigez votre feuille :")? {
            ui.clear();
            return Err(cancelled());
        }
    }
    ui.clear();
    ui.screen_steps("Création du coffre", &STEPS, 2);
    eprintln!();
    let password = secrets::prompt_new_password(ui, secrets::PasswordFor::Vault)?;
    let renewed = !previous.is_empty();
    // Coffre volontairement non lié (copié entre plusieurs machines) : ce choix est conservé.
    let binding = if renewed && vault::binding()? == vault::Binding::PasswordOnly {
        vault::Binding::PasswordOnly
    } else {
        vault::choose_binding(ui, false)?
    };
    finish(
        ui,
        &phrase,
        &password,
        binding,
        (previous, contacts),
        if renewed {
            "Nouveaux 12 mots enregistrés"
        } else {
            "Coffre créé"
        },
        "setup",
    )?;
    if renewed {
        ui.warn("Vos anciens fichiers ne s'ouvrent pas encore avec ces mots : Plus d'options, « Mettre à jour mes fichiers » (ou ombra vault update DOSSIER).");
    }
    Ok(())
}

/// Demande quelques mots ; `false` après trop d'erreurs sur un mot.
fn verify_copy(ui: &Ui, words: &[&str]) -> Result<bool, CliError> {
    for pos in pick_positions()? {
        let Some(expected) = words.get(pos) else {
            continue;
        };
        let mut tries = 0;
        loop {
            let typed = Zeroizing::new(ui.secret(&format!("Mot n°{}", pos + 1), None)?);
            if typed.trim().eq_ignore_ascii_case(expected) {
                break;
            }
            tries += 1;
            if tries >= TRIES_PER_WORD {
                return Ok(false);
            }
            ui.warn(&format!("Incorrect ({tries}/{TRIES_PER_WORD})."));
        }
    }
    Ok(true)
}

/// Restaure (ou remplace) le coffre avec les 12 mots : nouvel ordinateur ou mot de passe oublié.
fn restore(
    ui: &Ui,
    phrase_file: Option<&Path>,
    password_file: Option<&Path>,
    no_device_binding: bool,
) -> Result<(), CliError> {
    let existed = vault::exists();
    let phrase = match phrase_file {
        Some(p) => vault::load_phrase_file(p)?,
        None => {
            require_terminal(ui)?;
            vault::prompt_phrase(ui)?
        }
    };
    let same = vault::matches_config(&phrase)?;
    if vault::configured() && same != Some(true) {
        ui.warn(if same.is_some() {
            "Ces 12 mots ne correspondent pas au coffre de cet ordinateur."
        } else {
            "Impossible de vérifier que ces 12 mots sont ceux du coffre actuel (config.toml manque)."
        });
        ui.detail("S'ils sont différents, les fichiers du coffre actuel ne s'ouvriront plus qu'avec SES 12 mots.");
        if !ui.confirm("Remplacer le coffre par celui de ces 12 mots ?", false)? {
            return Err(CliError::with_hint(
                "restauration annulée",
                "le coffre actuel est conservé. Vérifiez vos 12 mots",
            ));
        }
    } else if same == Some(false) {
        confirm_replace_legacy(ui)?;
    }
    ui.success("12 mots reconnus.");
    let password = vault::new_password(ui, password_file)?;
    let binding = vault::choose_binding(ui, no_device_binding)?;
    finish(
        ui,
        &phrase,
        &password,
        binding,
        (Vec::new(), Vec::new()),
        if existed {
            "Nouveau mot de passe enregistré"
        } else {
            "Coffre restauré"
        },
        "vault restore",
    )?;
    if existed {
        ui.detail("Vos contacts, protégés par l'ancien mot de passe, sont à ajouter de nouveau.");
    }
    Ok(())
}

fn finish(
    ui: &Ui,
    phrase: &RecoveryPhrase,
    password: &Secret,
    binding: vault::Binding,
    kept: (Vec<KeyFile>, Vec<Contact>),
    title: &str,
    command: &str,
) -> Result<(), CliError> {
    let spinner = ui.spinner("Enregistrement du coffre…");
    let res = vault::install(phrase, password, binding, kept.0, kept.1);
    spinner.finish_and_clear();
    let path = res?;
    ui.screen(title);
    ui.card(
        title,
        Tone::Success,
        &[
            Row::kv("Coffre", path.display().to_string()),
            Row::kv("Protection", protection_label(binding)),
            Row::kv("Secours", "vos 12 mots (jamais enregistrés)"),
            Row::Blank,
            Row::note("Désormais, seul votre mot de passe vous sera demandé."),
        ],
    );
    ui.emit_json(&json!({
        "ok": true,
        "command": command,
        "vault": path.display().to_string(),
        "device_bound": binding == vault::Binding::Device,
    }));
    Ok(())
}

fn protection_label(binding: vault::Binding) -> &'static str {
    match binding {
        vault::Binding::Device => "mot de passe + cet appareil (trousseau) · Argon2id 1 Gio",
        vault::Binding::PasswordOnly => "mot de passe seul · Argon2id 1 Gio",
    }
}

/// `ombra vault ...`.
pub fn vault(ui: &Ui, cmd: &VaultCommand) -> Result<(), CliError> {
    match cmd {
        VaultCommand::Status => status(ui),
        VaultCommand::Password {
            vault_password_file,
            password_file,
        } => change_password(ui, vault_password_file.as_deref(), password_file.as_deref()),
        VaultCommand::Update {
            folder,
            vault_password_file,
            dry_run,
        } => update(ui, folder, vault_password_file.as_deref(), *dry_run),
        VaultCommand::Restore {
            phrase_file,
            password_file,
            no_device_binding,
        } => {
            ui.header("Restauration du coffre");
            restore(
                ui,
                phrase_file.as_deref(),
                password_file.as_deref(),
                *no_device_binding,
            )
        }
    }
}

fn status(ui: &Ui) -> Result<(), CliError> {
    ui.header("Coffre");
    let path = vault::path()?;
    let configured = vault::exists();
    if configured {
        ui.card(
            "Coffre prêt",
            Tone::Success,
            &[
                Row::kv("Emplacement", path.display().to_string()),
                Row::kv("Protection", protection_label(vault::binding()?)),
                Row::kv("Secours", "vos 12 mots (ombra vault restore)"),
            ],
        );
    } else {
        ui.card(
            "Aucun coffre",
            Tone::Warn,
            &[
                Row::text(if vault::configured() {
                    "coffre.ombra a disparu : restaurez-le avec vos 12 mots (ombra vault restore)"
                } else {
                    "Créez-le en 2 minutes : ombra setup"
                }),
                Row::text("Vous avez déjà vos 12 mots ? ombra vault restore"),
            ],
        );
    }
    ui.emit_json(&json!({
        "ok": true,
        "command": "vault status",
        "configured": configured,
        "path": path.display().to_string(),
    }));
    Ok(())
}

/// Affiche l'adresse de partage, ou l'écrit dans un fichier. Elle vient toujours du coffre
/// chiffré : une copie en clair pourrait être remplacée par celle d'un autre.
pub fn address(
    ui: &Ui,
    output: Option<&Path>,
    password_file: Option<&Path>,
) -> Result<(), CliError> {
    ui.header("Mon adresse");
    let opened = vault::unlock(ui, password_file)?;
    let address = opened.profile.address_secret()?.address();
    let fingerprint = address.fingerprint();
    if let Some(path) = output {
        crate::keycmd::write_new_file(path, &address.to_file_contents())?;
        ui.card(
            "Adresse prête",
            Tone::Success,
            &[
                Row::kv("Fichier", std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()).display().to_string()),
                Row::kv_tone("Empreinte", fingerprint.clone(), Tone::Accent),
                Row::Blank,
                Row::text("Envoyez ce fichier à qui veut vous écrire. Il n'est pas secret."),
                Row::text("Au téléphone, lisez-lui l'empreinte : elle prouve que l'adresse n'a pas été remplacée en route."),
                Row::note("De nouveaux 12 mots changent l'adresse : donnez alors la nouvelle."),
            ],
        );
    } else if !ui.json {
        println!("{}", address.to_encoded());
        ui.detail(&format!("Empreinte à lire au téléphone : {fingerprint}"));
        ui.detail("L'adresse n'est pas secrète. Plus simple à envoyer : ombra address -o FICHIER");
    }
    ui.emit_json(&json!({
        "ok": true, "command": "address", "address": address.to_encoded(), "fingerprint": fingerprint,
        "output": output.map(|p| p.display().to_string()),
    }));
    Ok(())
}

/// Donne aux anciens fichiers du coffre l'accès par les clés actuelles. Le contenu est
/// authentifié puis recopié à l'identique, chaque fichier étant remplacé d'un bloc.
fn update(
    ui: &Ui,
    folder: &Path,
    password_file: Option<&Path>,
    dry_run: bool,
) -> Result<(), CliError> {
    ui.header("Mise à jour des anciens fichiers");
    if !folder.is_dir() {
        return Err(CliError::usage(
            format!("{} n'est pas un dossier", folder.display()),
            "indiquez le dossier qui contient vos fichiers .ombra",
        ));
    }
    let opened = vault::unlock(ui, password_file)?;
    let current = [Identity::KeyFile(&opened.profile)];
    let ours = opened.identities();
    let mut todo: Vec<PathBuf> = Vec::new();
    let mut other_access: Vec<PathBuf> = Vec::new();
    let mut failed = 0u32;
    for entry in walkdir::WalkDir::new(folder).follow_links(false) {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                ui.warn(&format!("Dossier ignoré : {e}"));
                failed += 1;
                continue;
            }
        };
        let path = entry.path();
        if !entry.file_type().is_file() || path.extension().is_none_or(|e| e != "ombra") {
            continue;
        }
        let Ok(header) = File::open(path)
            .map_err(ombra_core::Error::Io)
            .and_then(|f| Header::read(&mut BufReader::new(f)))
        else {
            ui.warn(&format!("Illisible, ignoré : {}", path.display()));
            failed += 1;
            continue;
        };
        let count = |k: SlotKind| header.slots().iter().filter(|s| s.kind() == k).count();
        // Déjà à jour (clé actuelle, sans l'accès X25519 des anciennes versions), ou pas à nous.
        if header.unlock(&current).is_ok() && count(SlotKind::Recovery) == 0
            || header.unlock(&ours).is_err()
        {
            continue;
        }
        // Un accès de plus (mot de passe, autre clé, adresse) serait perdu : à traiter à la main.
        if count(SlotKind::Password) > 0
            || count(SlotKind::Address) > 0
            || count(SlotKind::KeyFile) > 1
            || count(SlotKind::Recovery) > 1
        {
            other_access.push(path.to_path_buf());
        } else {
            todo.push(path.to_path_buf());
        }
    }
    for p in &other_access {
        ui.warn(&format!(
            "Partagé avec d'autres accès, laissé tel quel : {}",
            p.display()
        ));
    }
    for p in &todo {
        ui.info(&p.display().to_string());
    }
    let mut updated = 0u32;
    if !dry_run
        && !todo.is_empty()
        && ui.confirm(
            &format!(
                "Mettre à jour ces {} fichier(s) ? (le contenu ne change pas)",
                todo.len()
            ),
            true,
        )?
    {
        let _busy = Busy::start();
        for path in &todo {
            match rekey_file(path, &ours, &opened) {
                Ok(()) => updated += 1,
                Err(e) if e.code == CliError::interrupted().code => return Err(e),
                Err(e) => {
                    ui.warn(&format!(
                        "{} : {} (fichier inchangé)",
                        path.display(),
                        e.message
                    ));
                    failed += 1;
                }
            }
        }
    }
    ui.success(&format!(
        "{} fichier(s) à mettre à jour, {updated} mis à jour, {} laissé(s) tel(s) quel(s).",
        todo.len(),
        other_access.len()
    ));
    ui.emit_json(&json!({
        "ok": failed == 0, "command": "vault update", "dry_run": dry_run,
        "found": todo.len(), "updated": updated, "skipped": other_access.len(), "failed": failed,
    }));
    if failed > 0 {
        return Err(CliError::with_hint(
            format!("{failed} élément(s) n'ont pas pu être traités"),
            "voir les avertissements ci-dessus ; les autres fichiers sont à jour",
        ));
    }
    Ok(())
}

fn rekey_file(path: &Path, ours: &[Identity<'_>], opened: &vault::Opened) -> Result<(), CliError> {
    // Les 12 mots redonnent cette clé : l'ancien accès X25519 est inutile, et seul vulnérable au
    // quantique.
    let to = [Recipient::KeyFile(&opened.profile)];
    let out = AtomicFile::create(path)?;
    let f = File::open(path)
        .map_err(|e| CliError::io(&format!("ouverture de {}", path.display()), &e))?;
    let mut input = Interruptible(BufReader::with_capacity(1 << 16, f));
    {
        let mut w = out.writer();
        ombra_core::rekey(ours, &to, &mut input, &mut w, &mut |_| {})?;
        w.flush().map_err(|e| CliError::io("écriture", &e))?;
    }
    // Windows refuse de remplacer un fichier encore ouvert.
    drop(input);
    out.commit(true)
}

fn change_password(
    ui: &Ui,
    current_file: Option<&Path>,
    new_file: Option<&Path>,
) -> Result<(), CliError> {
    ui.header("Mot de passe du coffre");
    let opened = vault::unlock(ui, current_file)?;
    ui.success("Coffre ouvert. Choisissez le nouveau mot de passe.");
    let password = vault::new_password(ui, new_file)?;
    let spinner = ui.spinner("Enregistrement du coffre…");
    let res = vault::change_password(&opened, &password);
    spinner.finish_and_clear();
    res?;
    ui.card(
        "Mot de passe changé",
        Tone::Success,
        &[Row::text(
            "Vos fichiers ne changent pas : ils s'ouvrent désormais avec le nouveau mot de passe.",
        )],
    );
    ui.emit_json(&json!({"ok": true, "command": "vault password"}));
    Ok(())
}
