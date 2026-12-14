//! Mode guidé : `ombra` sans argument.
//!
//! Premier lancement : l'assistant crée le coffre. Ensuite, un menu court : chiffrer,
//! déchiffrer, et le reste regroupé dans « Plus d'options ».

use std::path::{Path, PathBuf};

use crate::cli::{InfoArgs, KeyCommand, OpenArgs, SealArgs, UnlockArgs, VaultCommand, VerifyArgs};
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
    eprintln!();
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

/// Une entrée de menu : action, icône, libellé, précision.
struct Item(Action, &'static str, &'static str, &'static str);

fn lines(items: &[Item], emoji: bool) -> Vec<String> {
    let width = items.iter().map(|i| i.2.chars().count()).max().unwrap_or(0);
    items
        .iter()
        .map(|Item(_, icon, label, hint)| {
            let pad = " ".repeat(width - label.chars().count());
            if emoji {
                format!("{icon}  {label}{pad}   {hint}")
            } else {
                format!("{label}{pad}   {hint}")
            }
        })
        .collect()
}

fn choose(ui: &Ui, prompt: &str, items: &[Item]) -> Result<Action, CliError> {
    let text = lines(items, ui.emoji());
    let refs: Vec<&str> = text.iter().map(String::as_str).collect();
    let picked = ui.select(prompt, &refs, 0)?;
    eprintln!();
    Ok(picked
        .and_then(|i| items.get(i))
        .map_or(Action::Quit, |i| i.0))
}

fn main_menu(has_vault: bool) -> Vec<Item> {
    let mut items = Vec::new();
    if !has_vault {
        items.push(Item(
            Action::CreateVault,
            "✨",
            "Créer mon coffre",
            "2 minutes, à faire une seule fois (recommandé)",
        ));
    }
    items.extend([
        Item(Action::Seal, "🔒", "Chiffrer", "un fichier ou un dossier"),
        Item(Action::Open, "🔓", "Déchiffrer", "un fichier .ombra"),
        Item(
            Action::More,
            "🧰",
            "Plus d'options",
            "vérifier, mot de passe, secours, outils",
        ),
        Item(Action::Quit, "👋", "Quitter", ""),
    ]);
    items
}

fn more_menu(has_vault: bool) -> Vec<Item> {
    let mut items = vec![
        Item(
            Action::Verify,
            "🔍",
            "Vérifier",
            "qu'un fichier .ombra est intact",
        ),
        Item(
            Action::Info,
            "📄",
            "Informations",
            "ce que révèle un fichier .ombra",
        ),
    ];
    if has_vault {
        items.extend([
            Item(
                Action::ChangePassword,
                "🔑",
                "Changer mon mot de passe",
                "celui du coffre",
            ),
            Item(
                Action::Restore,
                "🆘",
                "Mot de passe oublié",
                "retrouver l'accès avec mes 12 mots",
            ),
        ]);
    } else {
        items.push(Item(
            Action::Restore,
            "🆘",
            "J'ai déjà mes 12 mots",
            "restaurer mon coffre sur cet ordinateur",
        ));
    }
    items.extend([
        Item(
            Action::Doctor,
            "🩺",
            "Diagnostic",
            "vérifier mon environnement",
        ),
        Item(
            Action::Passphrase,
            "🎲",
            "Phrase de passe",
            "en générer une, solide et mémorisable",
        ),
        Item(
            Action::KeyFile,
            "💾",
            "Fichier clé",
            "en créer un (usage avancé)",
        ),
        Item(Action::Back, "🔙", "Retour", ""),
    ]);
    items
}

fn seal(ui: &Ui, has_vault: bool) -> Result<(), CliError> {
    ui.detail("Exemple : C:\\Users\\vous\\Documents\\Contrats  ou  ~/Documents/photo.jpg");
    let path = ask_existing_path(ui, "Fichier ou dossier à chiffrer")?;
    let mut args = SealArgs::new(path);
    if has_vault {
        let how = ui.select(
            "Comment le protéger ?",
            &[
                "Avec mon coffre (recommandé : rien de plus à retenir)",
                "Avec un mot de passe dédié (pour l'envoyer à quelqu'un)",
            ],
            0,
        )?;
        let Some(how) = how else {
            return Ok(());
        };
        args.no_vault = how == 1;
    }
    commands::seal(ui, &args)
}

fn open(ui: &Ui) -> Result<(), CliError> {
    let file = ask_existing_path(ui, "Fichier .ombra à déchiffrer")?;
    let dest = ui.input("Dossier de destination", Some("."))?;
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

pub fn run(ui: &Ui) -> Result<(), CliError> {
    let mut has_vault = vault::exists();
    let status = if has_vault {
        (
            Tone::Success,
            "Coffre prêt : seul votre mot de passe vous sera demandé".to_string(),
        )
    } else {
        (
            Tone::Accent,
            "Premier lancement : créons votre coffre".to_string(),
        )
    };
    ui.banner(&[status]);
    if !has_vault {
        report(ui, setup::welcome(ui));
    }
    loop {
        has_vault = vault::exists();
        let action = choose(
            ui,
            "Que voulez-vous faire ?  (↑↓ puis Entrée · Échap pour quitter)",
            &main_menu(has_vault),
        )?;
        let action = match action {
            Action::Quit => return Ok(()),
            Action::More => match choose(ui, "Plus d'options", &more_menu(has_vault))? {
                Action::Back | Action::Quit => continue,
                other => other,
            },
            other => other,
        };
        report(ui, run_action(ui, action, has_vault));
    }
}
