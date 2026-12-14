//! Saisie et contrôle des secrets : mots de passe, phrases de passe, fichiers clés.

use std::path::Path;

use console::style;
use diceware_wordlists::Wordlist;
use ombra_core::{KeyFile, RecoverySecret};
use zeroize::Zeroizing;

use crate::errors::CliError;
use crate::render::{Row, Tone};
use crate::ui::Ui;

pub type Secret = Zeroizing<String>;

/// Longueur minimale, en plus du score zxcvbn.
const MIN_LEN: usize = 12;

/// Lit la première ligne d'un fichier secret.
pub fn read_secret_file(path: &Path) -> Result<Secret, CliError> {
    let text = read_whole(path)?;
    let line = text
        .trim_start_matches('\u{feff}')
        .lines()
        .next()
        .unwrap_or("")
        .trim_end_matches(['\r', '\n']);
    if line.is_empty() {
        return Err(CliError::usage(
            format!("{} est vide", path.display()),
            "la première ligne du fichier doit contenir le secret",
        ));
    }
    Ok(Zeroizing::new(line.to_string()))
}

pub fn load_key_file(path: &Path) -> Result<KeyFile, CliError> {
    let text = read_whole(path)?;
    KeyFile::from_file_contents(&text).map_err(CliError::core)
}

pub fn load_recovery_file(path: &Path) -> Result<RecoverySecret, CliError> {
    let text = read_whole(path)?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or("");
    RecoverySecret::from_encoded(line).map_err(CliError::core)
}

/// Taille maximale d'un fichier secret : un secret ombra tient en quelques centaines d'octets.
const MAX_SECRET_FILE: u64 = 64 * 1024;

fn read_whole(path: &Path) -> Result<Secret, CliError> {
    use std::io::Read;
    let io_err = |e: &std::io::Error| CliError::io(&format!("lecture de {}", path.display()), e);
    let file = std::fs::File::open(path).map_err(|e| io_err(&e))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_SECRET_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(&e))?;
    if bytes.len() as u64 > MAX_SECRET_FILE {
        return Err(CliError::usage(
            format!(
                "{} est trop volumineux pour un fichier secret",
                path.display()
            ),
            "indiquez le fichier qui contient uniquement le secret",
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        CliError::usage(
            format!("{} n'est pas un fichier texte UTF-8", path.display()),
            "enregistrez le secret en UTF-8",
        )
    })?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Évaluation de la force d'un mot de passe.
pub struct Strength {
    pub score: u8,
    pub reason: Option<&'static str>,
}

pub fn strength(password: &str) -> Strength {
    let score = zxcvbn::zxcvbn(password, &["ombra"]).score() as u8;
    let long_enough = password.chars().count() >= MIN_LEN;
    let reason = if !long_enough {
        Some("au moins 12 caractères sont requis")
    } else if score < 3 {
        Some("trop prévisible (mot courant, suite, date, répétition...)")
    } else {
        None
    };
    Strength { score, reason }
}

fn strength_bar(score: u8) -> String {
    let filled = (usize::from(score) + 1) * 4;
    let bar = format!("{}{}", "━".repeat(filled), "─".repeat(20 - filled));
    let (label, styled) = match score {
        0 | 1 => ("très faible", style(bar).red()),
        2 => ("faible", style(bar).yellow()),
        3 => ("bonne", style(bar).green()),
        _ => ("excellente", style(bar).green().bold()),
    };
    format!("Force : {styled} {label}")
}

/// Vérifie un mot de passe fourni par fichier (mode non interactif).
pub fn ensure_strong(password: &str) -> Result<(), CliError> {
    let s = strength(password);
    match s.reason {
        None => Ok(()),
        Some(reason) => Err(CliError::usage(
            format!("mot de passe refusé : {reason}"),
            "utilisez une phrase de passe générée : ombra key passphrase",
        )),
    }
}

/// Phrase de passe de `words` mots tirés uniformément dans la liste longue de l'EFF (7776 mots).
pub fn generate_passphrase(words: u8) -> Result<Secret, CliError> {
    let list = Wordlist::EffLong.get_list();
    let n = u32::try_from(list.len())
        .map_err(|_| CliError::with_hint("liste de mots invalide", "signalez ce bug"))?;
    // Tirage sans biais : rejet des valeurs au-delà du plus grand multiple de n.
    let zone = u32::MAX - (u32::MAX % n);
    let mut out = Zeroizing::new(String::new());
    for i in 0..words {
        let idx = loop {
            let v = getrandom::u32().map_err(|_| {
                CliError::with_hint("aléa système indisponible", "relancez ombra doctor")
            })?;
            if v < zone {
                break v % n;
            }
        };
        if i > 0 {
            out.push('-');
        }
        out.push_str(list.get(idx as usize).copied().unwrap_or("lune"));
    }
    Ok(out)
}

/// Saisie guidée d'un nouveau mot de passe : phrase générée (recommandé) ou choix personnel.
pub fn prompt_new_password(ui: &Ui) -> Result<Secret, CliError> {
    let choice = ui
        .select(
            "Comment voulez-vous protéger ce fichier ?",
            &[
                "Générer une phrase de passe facile à retenir (recommandé)",
                "Choisir mon propre mot de passe",
            ],
            0,
        )?
        .ok_or_else(CliError::interrupted)?;
    if choice == 0 {
        let phrase = generate_passphrase(7)?;
        let mut shown = ui.show_secret(
            "Votre phrase de passe",
            &[
                Row::Strong(phrase.to_string(), Tone::Accent),
                Row::Blank,
                Row::text("Notez-la sur papier ou dans un gestionnaire de mots de passe."),
                Row::note("Sans elle, et sans clé de récupération, les données seront perdues définitivement."),
            ],
        );
        loop {
            let typed = Zeroizing::new(
                ui.secret("Recopiez-la pour confirmer que vous l'avez notée", None)?,
            );
            shown += 1;
            if typed.trim() == phrase.as_str() {
                clear_screen_lines(shown);
                ui.success("Phrase de passe confirmée (effacée de l'écran).");
                return Ok(phrase);
            }
            ui.warn("Ce n'est pas la même phrase. Vérifiez les tirets entre les mots.");
            shown += 1;
        }
    }
    loop {
        let pw = Zeroizing::new(ui.secret("Mot de passe", Some("Confirmez le mot de passe"))?);
        let s = strength(&pw);
        eprintln!("    {}", strength_bar(s.score));
        match s.reason {
            None => return Ok(pw),
            Some(reason) => {
                ui.warn(&format!("Mot de passe refusé : {reason}."));
                ui.detail("Astuce : une phrase de 5 mots ou plus sans rapport entre eux est à la fois forte et mémorisable.");
            }
        }
    }
}

/// Efface les dernières lignes du terminal (pour ne pas laisser un secret à l'écran).
pub fn clear_screen_lines(n: usize) {
    let term = console::Term::stderr();
    if term.is_term() {
        let _ = term.clear_last_lines(n);
    }
}
