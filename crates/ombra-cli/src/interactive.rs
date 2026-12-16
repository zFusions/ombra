//! Mode guidé : `ombra` sans argument.
//!
//! Premier lancement : l'assistant crée le coffre. Ensuite, un menu court : chiffrer,
//! déchiffrer, et le reste regroupé dans « Plus d'options ».

use std::path::{Path, PathBuf};

use crate::cli::{
    InfoArgs, KdfProfile, KeyCommand, OpenArgs, SealArgs, UnlockArgs, VaultCommand, VerifyArgs,
};
use crate::commands;
use crate::doctor;
use crate::errors::CliError;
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
        if p.symlink_metadata().is_ok() {
            return Ok(p);
        }
        ui.warn(&format!(
            "Introuvable : {}. Astuce : glissez-déposez le fichier dans cette fenêtre.",
            p.display()
        ));
    }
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
    let mut items = Vec::new();
    if !has_vault {
        items.push(Item(
            Action::CreateVault,
            "Créer mon coffre",
            "2 minutes, une seule fois",
        ));
    }
    items.extend([
        Item(Action::Seal, "Chiffrer", "un fichier ou un dossier"),
        Item(Action::Open, "Déchiffrer", "un fichier .ombra"),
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

fn seal(ui: &Ui, has_vault: bool) -> Result<(), CliError> {
    let path = ask_existing_path(ui, "Fichier ou dossier (glisser-déposer possible)")?;
    let mut args = SealArgs::new(path);
    if has_vault {
        let how = ui.select(
            "Pour qui ?",
            &[
                "Pour moi            protégé par mon coffre",
                "Pour quelqu'un      protégé par un mot de passe à lui transmettre",
            ],
            0,
        )?;
        let Some(how) = how else {
            return Ok(());
        };
        if how == 1 {
            // Fichier destiné à circuler : nom d'origine masqué et dérivation maximale.
            args.no_vault = true;
            args.hide_name = true;
            args.kdf = KdfProfile::Paranoid;
        }
    }
    commands::seal(ui, &args)
}

fn open(ui: &Ui) -> Result<(), CliError> {
    let file = ask_existing_path(ui, "Fichier .ombra (glisser-déposer possible)")?;
    // Par défaut : à côté du fichier chiffré, pas dans le dossier d'où ombra a été lancé.
    let beside = file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| ".".to_string(), |p| p.display().to_string());
    let dest = ui.input("Dossier de destination", Some(&beside))?;
    commands::open(ui, &OpenArgs::new(file, Some(PathBuf::from(dest.trim()))))
}

fn run_action(ui: &Ui, action: Action, has_vault: bool) -> Result<(), CliError> {
    match action {
        Action::CreateVault => setup::welcome(ui),
        Action::Seal => seal(ui, has_vault),
        Action::Open => open(ui),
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
        Action::Doctor => "Diagnostic",
        Action::Passphrase => "Générer un mot de passe",
        Action::KeyFile => "Fichier clé",
        Action::More | Action::Quit | Action::Back => "",
    }
}

fn home(ui: &Ui, has_vault: bool) {
    let status = if has_vault {
        (Tone::Success, "Coffre prêt".to_string())
    } else {
        (
            Tone::Warn,
            "Aucun coffre : commencez par le créer".to_string(),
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
    if !vault::exists() {
        report(ui, setup::welcome(ui));
        ui.pause("Continuer")?;
    }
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
        report(ui, run_action(ui, action, has_vault));
        ui.pause("Retour au menu")?;
    }
}
