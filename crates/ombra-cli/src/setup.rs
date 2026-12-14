//! Assistant de première utilisation (`ombra setup`) et commandes `ombra vault`.

use std::path::Path;

use ombra_core::{PHRASE_WORDS, RecoveryPhrase};
use serde_json::json;
use zeroize::Zeroizing;

use crate::cli::VaultCommand;
use crate::config::Config;
use crate::errors::CliError;
use crate::render::{Row, Tone};
use crate::secrets::{self, Secret};
use crate::ui::Ui;
use crate::vault;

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

/// Accueil : créer le coffre, le restaurer avec les 12 mots, ou reporter.
pub fn welcome(ui: &Ui) -> Result<(), CliError> {
    require_terminal(ui)?;
    if vault::exists() {
        return Err(CliError::with_hint(
            "votre coffre est déjà configuré sur cet ordinateur",
            "mot de passe : ombra vault password · oubli ou autres 12 mots : ombra vault restore",
        ));
    }
    ui.screen("Bienvenue");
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
        Some(0) => create(ui),
        Some(1) => restore(ui, None, None, false),
        _ => Ok(()),
    }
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

fn create(ui: &Ui) -> Result<(), CliError> {
    confirm_replace_legacy(ui)?;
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
    let binding = vault::choose_binding(ui, false)?;
    finish(ui, &phrase, &password, binding, "Coffre créé", "setup")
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
    if vault::matches_config(&phrase)? == Some(false) {
        if existed {
            ui.warn("Ces 12 mots ne correspondent pas au coffre de cet ordinateur.");
            ui.detail("Les fichiers chiffrés avec le coffre actuel ne s'ouvriront plus qu'avec SES 12 mots.");
            if !ui.confirm("Remplacer le coffre par celui de ces 12 mots ?", false)? {
                return Err(CliError::with_hint(
                    "restauration annulée",
                    "le coffre actuel est conservé. Vérifiez vos 12 mots",
                ));
            }
        } else {
            confirm_replace_legacy(ui)?;
        }
    }
    ui.success("12 mots reconnus.");
    let password = vault::new_password(ui, password_file)?;
    let binding = vault::choose_binding(ui, no_device_binding)?;
    finish(
        ui,
        &phrase,
        &password,
        binding,
        if existed {
            "Nouveau mot de passe enregistré"
        } else {
            "Coffre restauré"
        },
        "vault restore",
    )
}

fn finish(
    ui: &Ui,
    phrase: &RecoveryPhrase,
    password: &Secret,
    binding: vault::Binding,
    title: &str,
    command: &str,
) -> Result<(), CliError> {
    let spinner = ui.spinner("Enregistrement du coffre…");
    let res = vault::install(phrase, password, binding);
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
                Row::text("Créez-le en 2 minutes : ombra setup"),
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
