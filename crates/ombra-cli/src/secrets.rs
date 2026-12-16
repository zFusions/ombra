//! Saisie et contrôle des secrets : mots de passe, phrases de passe, fichiers clés.

use std::path::Path;

use console::style;
use diceware_wordlists::Wordlist;
use ombra_core::{KeyFile, RecoveryPhrase, RecoverySecret};
use zeroize::Zeroizing;

use crate::errors::CliError;
use crate::render::{Row, Tone};
use crate::ui::Ui;

pub type Secret = Zeroizing<String>;

/// Longueur minimale, en plus du score zxcvbn.
const MIN_LEN: usize = 12;

/// Mots d'une phrase générée : 7 × log2(7776) ≈ 90 bits.
pub const GENERATED_WORDS: u8 = 7;

/// Forme Unicode canonique (NFC) d'un mot de passe : « é » saisi en un ou deux caractères
/// (selon le clavier ou le système) donne les mêmes octets, donc la même clé.
pub fn nfc(password: &str) -> Secret {
    use unicode_normalization::UnicodeNormalization;
    Zeroizing::new(password.nfc().collect())
}

/// Candidats à essayer à l'ouverture : forme NFC, puis la saisie brute si elle diffère
/// (fichiers chiffrés avant la normalisation).
pub fn variants(password: &str) -> Vec<Secret> {
    let n = nfc(password);
    if n.as_str() == password {
        vec![n]
    } else {
        vec![n, Zeroizing::new(password.to_owned())]
    }
}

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

/// Moyen de récupération : clé `OMR1-...` ou 12 mots de secours.
/// Les 12 mots donnent en plus la clé personnelle du coffre.
pub struct RecoveryInput {
    pub secret: RecoverySecret,
    pub profile: Option<KeyFile>,
}

/// Reconnaît une clé de récupération ou une phrase de 12 mots.
pub fn parse_recovery(text: &str) -> Result<RecoveryInput, CliError> {
    let t = text.trim().trim_start_matches('\u{feff}');
    if t.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("OMR1")) {
        return Ok(RecoveryInput {
            secret: RecoverySecret::from_encoded(t)?,
            profile: None,
        });
    }
    let phrase = RecoveryPhrase::from_text(t)?;
    Ok(RecoveryInput {
        secret: phrase.recovery_secret()?,
        profile: Some(phrase.profile_key()?),
    })
}

/// Lit une clé de récupération ou 12 mots (lignes `#` ignorées).
pub fn load_recovery_file(path: &Path) -> Result<RecoveryInput, CliError> {
    let text = read_secret_file_whole(path)?;
    let kept = Zeroizing::new(
        text.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join(" "),
    );
    parse_recovery(&kept)
}

/// Lit un fichier secret en entier (64 Kio au plus, UTF-8, BOM retiré).
pub fn read_secret_file_whole(path: &Path) -> Result<Secret, CliError> {
    let text = read_whole(path)?;
    Ok(Zeroizing::new(
        text.trim_start_matches('\u{feff}').to_string(),
    ))
}

/// Taille maximale d'un fichier secret : un secret ombra tient en quelques centaines d'octets.
const MAX_SECRET_FILE: u64 = 64 * 1024;

fn read_whole(path: &Path) -> Result<Secret, CliError> {
    use std::io::Read;
    let io_err = |e: &std::io::Error| CliError::io(&format!("lecture de {}", path.display()), e);
    let file = std::fs::File::open(path).map_err(|e| io_err(&e))?;
    // Capacité réservée d'avance : aucune réallocation ne laisse de copie non effacée.
    let cap = usize::try_from(MAX_SECRET_FILE + 1).unwrap_or(usize::MAX);
    let mut bytes = Zeroizing::new(Vec::with_capacity(cap));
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

/// Seuil pour un fichier partagé, exposé à une attaque hors ligne sans limite de temps :
/// ≈ 10^16 essais estimés par zxcvbn (≈ 53 bits), soit des millénaires-CPU avec Argon2id 1 Gio.
const SHARE_MIN_GUESSES_LOG10: f64 = 16.0;
const SHARE_MIN_LEN: usize = 16;

pub fn strength(password: &str, purpose: PasswordFor) -> Strength {
    let est = zxcvbn::zxcvbn(password, &["ombra"]);
    let score = est.score() as u8;
    let len = password.chars().count();
    let reason = if len < MIN_LEN {
        Some("au moins 12 caractères sont requis")
    } else if score < 3 {
        Some("trop prévisible (mot courant, suite, date, répétition...)")
    } else if purpose == PasswordFor::File
        && (len < SHARE_MIN_LEN || est.guesses_log10() < SHARE_MIN_GUESSES_LOG10)
    {
        Some(
            "trop faible pour un fichier partagé (au moins 16 caractères imprévisibles, ou faites-le générer)",
        )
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
pub fn ensure_strong(password: &str, purpose: PasswordFor) -> Result<(), CliError> {
    let s = strength(password, purpose);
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

/// Ce que protège un nouveau mot de passe.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PasswordFor {
    /// Le coffre personnel : tapé à chaque utilisation.
    Vault,
    /// Un fichier à partager : transmis au destinataire.
    File,
}

/// Saisie guidée d'un nouveau mot de passe : généré (recommandé) ou choisi.
pub fn prompt_new_password(ui: &Ui, purpose: PasswordFor) -> Result<Secret, CliError> {
    let (question, title, note) = match purpose {
        PasswordFor::Vault => (
            "Mot de passe du coffre",
            "Votre mot de passe du coffre",
            "C'est lui que vous taperez à chaque utilisation. Notez-le.",
        ),
        PasswordFor::File => (
            "Mot de passe de ce fichier",
            "Mot de passe du fichier",
            "À transmettre au destinataire par un autre moyen (appel, SMS).",
        ),
    };
    let choice = ui
        .select(
            question,
            &["Le générer pour moi (recommandé)", "Le choisir moi-même"],
            0,
        )?
        .ok_or_else(CliError::interrupted)?;
    if choice == 0 {
        let generated = generate_passphrase(GENERATED_WORDS)?;
        let mut shown = ui.show_secret(
            title,
            &[
                Row::Strong(generated.to_string(), Tone::Accent),
                Row::Blank,
                Row::note(note),
            ],
        );
        loop {
            let typed = Zeroizing::new(ui.secret("Retapez-le pour confirmer", None)?);
            shown += 1;
            if typed.trim() == generated.as_str() {
                clear_screen_lines(shown);
                ui.success("Mot de passe confirmé.");
                return Ok(nfc(&generated));
            }
            ui.warn("Différent. Les mots sont séparés par des tirets.");
            shown += 1;
        }
    }
    loop {
        let pw = Zeroizing::new(ui.secret("Mot de passe", Some("Confirmez"))?);
        let s = strength(&pw, purpose);
        eprintln!("    {}", strength_bar(s.score));
        match s.reason {
            None => return Ok(nfc(&pw)),
            Some(reason) => ui.warn(&format!("Refusé : {reason}.")),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn politique_de_partage() -> Result<(), CliError> {
        // Mot de passe « humain » typique : accepté pour le coffre, refusé pour un partage.
        assert!(
            strength("Marseille2024!", PasswordFor::File)
                .reason
                .is_some()
        );
        let phrase = generate_passphrase(GENERATED_WORDS)?;
        assert!(
            strength(&phrase, PasswordFor::File).reason.is_none(),
            "{}",
            phrase.len()
        );
        assert!(strength("azerty", PasswordFor::Vault).reason.is_some());
        Ok(())
    }
}
