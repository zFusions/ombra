//! Mode guidé : `ombra` sans argument.
//!
//! Un menu court : chiffrer, déchiffrer, et le reste regroupé dans « Plus d'options ». Le coffre
//! se crée quand on en a besoin : ouvrir un fichier reçu n'en demande pas.

use std::path::{Path, PathBuf};

use crate::cli::{
    InfoArgs, KdfProfile, KeyCommand, OpenArgs, SealArgs, UnlockArgs, VaultCommand, VerifyArgs,
};
use crate::commands;
use crate::doctor;
use crate::errors::{CliError, exit};
use crate::fsops;
use crate::keycmd;
use crate::render::Tone;
use crate::setup;
use crate::ui::Ui;
use crate::vault;

fn ask_existing_path(ui: &Ui, prompt: &str) -> Result<PathBuf, CliError> {
    loop {
        let raw = ui.input(prompt, None)?;
        // Les terminaux ajoutent souvent des guillemets lors d'un glisser-déposer.
        let cleaned = raw.trim().trim_matches(|c| c == '"' || c == '\'');
        if cleaned.is_empty() {
            continue;
        }
        let p = PathBuf::from(cleaned);
        if fsops::exists(&p) {
            return Ok(p);
        }
        // Terminal du Mac : un fichier glissé arrive avec un antislash devant chaque espace.
        if cfg!(unix) {
            let unescaped = PathBuf::from(unescape(cleaned));
            if fsops::exists(&unescaped) {
                return Ok(unescaped);
            }
        }
        ui.warn(&format!(
            "Introuvable : {}. Astuce : glissez-déposez le fichier dans cette fenêtre.",
            p.display()
        ));
    }
}

/// Retire l'antislash placé devant un caractère (`Mon\\ contrat.pdf`).
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' {
            chars.next().unwrap_or(c)
        } else {
            c
        });
    }
    out
}

fn report(ui: &Ui, result: Result<(), CliError>) {
    if let Err(e) = result {
        ui.error(&e.message, e.hint.as_deref());
    }
}

/// Ce que l'utilisateur peut faire.
#[derive(Clone, Copy)]
enum Action {
    CreateVault,
    Seal,
    Open,
    More,
    Quit,
    Verify,
    Info,
    ChangePassword,
    Restore,
    NewWords,
    Doctor,
    Passphrase,
    KeyFile,
    Back,
}

/// Une entrée de menu : action, libellé, précision.
struct Item(Action, &'static str, &'static str);

fn lines(items: &[Item]) -> Vec<String> {
    let width = items.iter().map(|i| i.1.chars().count()).max().unwrap_or(0);
    items
        .iter()
        .map(|Item(_, label, hint)| {
            let pad = " ".repeat(width - label.chars().count());
            if hint.is_empty() {
                (*label).to_string()
            } else {
                format!("{label}{pad}   {}", console::style(hint).for_stderr().dim())
            }
        })
        .collect()
}

fn choose(ui: &Ui, prompt: &str, items: &[Item]) -> Result<Action, CliError> {
    let text = lines(items);
    let refs: Vec<&str> = text.iter().map(String::as_str).collect();
    let picked = ui.select(prompt, &refs, 0)?;
    Ok(picked
        .and_then(|i| items.get(i))
        .map_or(Action::Quit, |i| i.0))
}

fn main_menu(has_vault: bool) -> Vec<Item> {
    let mut items = vec![
        Item(Action::Seal, "Chiffrer", "un fichier ou un dossier"),
        Item(Action::Open, "Déchiffrer", "un fichier .ombra, même reçu"),
    ];
    if !has_vault {
        items.push(Item(
            Action::CreateVault,
            "Créer mon coffre",
            "pour vos propres fichiers, 2 minutes",
        ));
    }
    items.extend([
        Item(
            Action::More,
            "Plus d'options",
            "vérifier, mot de passe, secours",
        ),
        Item(Action::Quit, "Quitter", ""),
    ]);
    items
}

fn more_menu(has_vault: bool) -> Vec<Item> {
    let mut items = vec![
        Item(
            Action::Verify,
            "Vérifier",
            "qu'un fichier .ombra est intact",
        ),
        Item(
            Action::Info,
            "Informations",
            "ce que révèle un fichier .ombra",
        ),
    ];
    if has_vault {
        items.extend([
            Item(
                Action::ChangePassword,
                "Changer mon mot de passe",
                "celui du coffre",
            ),
            Item(
                Action::Restore,
                "Mot de passe oublié",
                "retrouver l'accès avec mes 12 mots",
            ),
            Item(
                Action::NewWords,
                "Nouveaux 12 mots",
                "feuille perdue ou vue par quelqu'un",
            ),
        ]);
    } else {
        items.push(Item(
            Action::Restore,
            "J'ai déjà mes 12 mots",
            "restaurer mon coffre sur cet ordinateur",
        ));
    }
    items.extend([
        Item(Action::Doctor, "Diagnostic", "vérifier mon environnement"),
        Item(
            Action::Passphrase,
            "Générer un mot de passe",
            "solide et facile à retenir",
        ),
        Item(Action::KeyFile, "Fichier clé", "en créer un (usage avancé)"),
        Item(Action::Back, "Retour", ""),
    ]);
    items
}

fn seal(ui: &Ui, path: PathBuf) -> Result<(), CliError> {
    let mut args = SealArgs::new(path);
    let how = ui.select(
        "Pour qui ?",
        &[
            "Pour moi            protégé par mon coffre",
            "Pour quelqu'un      protégé par un mot de passe à lui transmettre",
        ],
        0,
    )?;
    match how {
        Some(0) => {
            if !vault::exists() {
                setup::welcome(ui)?;
                if !vault::exists() {
                    return Ok(());
                }
            }
            // Déjà chiffré une fois : `seal` demandera avant de remplacer.
            args.force = fsops::exists(&commands::default_sealed_name(&args.path)?);
        }
        Some(_) => {
            // Fichier destiné à circuler : nom d'origine masqué et dérivation maximale.
            args.no_vault = true;
            args.no_recovery = true;
            args.hide_name = true;
            args.kdf = KdfProfile::Paranoid;
        }
        None => return Ok(()),
    }
    commands::seal(ui, &args)
}

/// Dossier proposé : à côté du fichier chiffré, pas dans le dossier d'où ombra a été lancé.
/// Si l'original y est encore, un nouveau dossier : rien n'est jamais écrasé.
fn default_destination(file: &Path) -> PathBuf {
    let beside = fsops::parent_dir(file);
    let Some(stem) = file.file_stem() else {
        return beside;
    };
    if !fsops::exists(&beside.join(stem)) {
        return beside;
    }
    let mut name = stem.to_os_string();
    name.push(" (déchiffré)");
    beside.join(name)
}

fn open(ui: &Ui, file: PathBuf) -> Result<(), CliError> {
    let proposed = default_destination(&file).display().to_string();
    let dest = ui.input("Dossier de destination", Some(&proposed))?;
    commands::open(ui, &OpenArgs::new(file, Some(PathBuf::from(dest.trim()))))
}

/// Fichier ou dossier glissé sur l'icône d'ombra. Retourne le code de sortie.
pub fn dropped(ui: &Ui, paths: &[PathBuf]) -> u8 {
    ui.set_guided(true);
    let result = match paths {
        [path] => {
            let sealed = path.is_file() && path.extension().is_some_and(|e| e == "ombra");
            let action = if sealed { Action::Open } else { Action::Seal };
            ui.screen(title(action));
            ui.info(&path.display().to_string());
            if sealed {
                open(ui, path.clone())
            } else {
                seal(ui, path.clone())
            }
        }
        _ => Err(CliError::usage(
            "un seul fichier ou dossier à la fois",
            "pour en chiffrer plusieurs, mettez-les dans un dossier et glissez ce dossier",
        )),
    };
    let code = result.as_ref().map_or_else(|e| e.exit, |()| 0);
    report(ui, result);
    // La fenêtre se ferme avec ombra : laisser le temps de lire.
    if ui.pause("Fermer").is_err() {
        return exit::GENERIC;
    }
    code
}

fn run_action(ui: &Ui, action: Action) -> Result<(), CliError> {
    match action {
        Action::CreateVault => setup::welcome(ui),
        Action::NewWords => setup::new_words(ui),
        Action::Seal => seal(
            ui,
            ask_existing_path(ui, "Fichier ou dossier (glisser-déposer possible)")?,
        ),
        Action::Open => open(
            ui,
            ask_existing_path(ui, "Fichier .ombra (glisser-déposer possible)")?,
        ),
        Action::Verify => {
            let file = ask_existing_path(ui, "Fichier .ombra à vérifier")?;
            commands::verify(
                ui,
                &VerifyArgs {
                    file,
                    quick: false,
                    unlock: UnlockArgs::default(),
                },
            )
        }
        Action::Info => {
            let file = ask_existing_path(ui, "Fichier .ombra")?;
            commands::info(ui, &InfoArgs { file })
        }
        Action::ChangePassword => setup::vault(
            ui,
            &VaultCommand::Password {
                vault_password_file: None,
                password_file: None,
            },
        ),
        Action::Restore => setup::vault(
            ui,
            &VaultCommand::Restore {
                phrase_file: None,
                password_file: None,
                no_device_binding: false,
            },
        ),
        Action::Doctor => doctor::run(ui),
        Action::Passphrase => keycmd::run(
            ui,
            &KeyCommand::Passphrase {
                words: 7,
                output: None,
            },
        ),
        Action::KeyFile => {
            let out = ui.input("Nom du fichier clé à créer", Some("ombra.key"))?;
            keycmd::run(
                ui,
                &KeyCommand::New {
                    output: Path::new(out.trim()).to_path_buf(),
                },
            )
        }
        Action::More | Action::Quit | Action::Back => Ok(()),
    }
}

/// Titre d'écran de chaque action.
fn title(action: Action) -> &'static str {
    match action {
        Action::CreateVault => "Bienvenue",
        Action::Seal => "Chiffrer",
        Action::Open => "Déchiffrer",
        Action::Verify => "Vérifier",
        Action::Info => "Informations",
        Action::ChangePassword => "Mot de passe du coffre",
        Action::Restore => "Restauration du coffre",
        Action::NewWords => "Nouveaux 12 mots",
        Action::Doctor => "Diagnostic",
        Action::Passphrase => "Générer un mot de passe",
        Action::KeyFile => "Fichier clé",
        Action::More | Action::Quit | Action::Back => "",
    }
}

fn home(ui: &Ui, has_vault: bool) {
    let status = if has_vault {
        (Tone::Success, "Coffre prêt".to_string())
    } else if vault::configured() {
        (
            Tone::Warn,
            "Coffre disparu : Plus d'options, « J'ai déjà mes 12 mots »".to_string(),
        )
    } else {
        (
            Tone::Muted,
            "Pas de coffre (inutile pour ouvrir un fichier reçu)".to_string(),
        )
    };
    ui.banner(&[status]);
}

pub fn run(ui: &Ui) -> Result<(), CliError> {
    ui.set_guided(true);
    let res = menu_loop(ui);
    ui.set_guided(false);
    ui.clear();
    res
}

fn menu_loop(ui: &Ui) -> Result<(), CliError> {
    loop {
        let has_vault = vault::exists();
        home(ui, has_vault);
        let action = match choose(ui, "Menu", &main_menu(has_vault))? {
            Action::Quit => return Ok(()),
            Action::More => {
                home(ui, has_vault);
                match choose(ui, "Plus d'options", &more_menu(has_vault))? {
                    Action::Back | Action::Quit => continue,
                    other => other,
                }
            }
            other => other,
        };
        if !matches!(action, Action::CreateVault) {
            ui.screen(title(action));
        }
        report(ui, run_action(ui, action));
        fsops::clear_interrupt();
        ui.pause("Retour au menu")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chemin_glisse_dans_le_terminal_du_mac() {
        assert_eq!(
            unescape(r"/Users/moi/Mon\ contrat\ \(1\).pdf"),
            "/Users/moi/Mon contrat (1).pdf"
        );
    }

    #[test]
    fn destination_proposee_sans_conflit() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let sealed = dir.path().join("Projets.ombra");
        assert_eq!(default_destination(&sealed), dir.path());
        std::fs::create_dir(dir.path().join("Projets"))?;
        assert_eq!(
            default_destination(&sealed),
            dir.path().join("Projets (déchiffré)")
        );
        Ok(())
    }
}
