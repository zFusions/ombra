//! Mode guidé : `ombra` sans argument.

use std::path::{Path, PathBuf};

use console::style;

use crate::cli::{InfoArgs, OpenArgs, SealArgs, VerifyArgs};
use crate::commands;
use crate::config::Config;
use crate::doctor;
use crate::errors::CliError;
use crate::keycmd;
use crate::ui::Ui;

fn banner() {
    eprintln!();
    eprintln!(
        "  {}  {}",
        style("ombra").bold().cyan(),
        style(env!("CARGO_PKG_VERSION")).dim()
    );
    eprintln!(
        "  {}",
        style("Chiffrez vos fichiers et dossiers, simplement.").dim()
    );
    eprintln!();
}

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

pub fn run(ui: &Ui) -> Result<(), CliError> {
    banner();
    loop {
        let has_recovery = Config::load()
            .ok()
            .and_then(|c| c.recovery_public_key)
            .is_some();
        let recovery_item = if has_recovery {
            "Afficher ma clé publique de récupération"
        } else {
            "Créer ma clé de récupération (recommandé avant tout)"
        };
        let items = [
            "Chiffrer un fichier ou un dossier",
            "Déchiffrer un fichier .ombra",
            "Vérifier qu'un fichier .ombra est intact",
            "Voir les informations d'un fichier .ombra",
            recovery_item,
            "Générer une phrase de passe",
            "Générer un fichier clé (usage avancé)",
            "Vérifier mon environnement",
            "Quitter",
        ];
        let Some(choice) = ui.select(
            "Que voulez-vous faire ? (flèches puis Entrée, Échap pour quitter)",
            &items,
            0,
        )?
        else {
            return Ok(());
        };
        eprintln!();
        match choice {
            0 => {
                ui.detail(
                    "Exemple : C:\\Users\\vous\\Documents\\Contrats  ou  ~/Documents/photo.jpg",
                );
                let path = ask_existing_path(ui, "Fichier ou dossier à chiffrer")?;
                report(ui, commands::seal(ui, &SealArgs::new(path)));
            }
            1 => {
                let file = ask_existing_path(ui, "Fichier .ombra à déchiffrer")?;
                let dest = ui.input("Dossier de destination", Some("."))?;
                let args = OpenArgs::new(file, Some(PathBuf::from(dest.trim())));
                report(ui, commands::open(ui, &args));
            }
            2 => {
                let file = ask_existing_path(ui, "Fichier .ombra à vérifier")?;
                let args = VerifyArgs {
                    file,
                    quick: false,
                    unlock: crate::cli::UnlockArgs::default(),
                };
                report(ui, commands::verify(ui, &args));
            }
            3 => {
                let file = ask_existing_path(ui, "Fichier .ombra")?;
                report(ui, commands::info(ui, &InfoArgs { file }));
            }
            4 => {
                let cmd = if has_recovery {
                    crate::cli::KeyCommand::RecoveryShow
                } else {
                    crate::cli::KeyCommand::RecoveryInit { force: false }
                };
                report(ui, keycmd::run(ui, &cmd));
            }
            5 => report(
                ui,
                keycmd::run(
                    ui,
                    &crate::cli::KeyCommand::Passphrase {
                        words: 7,
                        output: None,
                    },
                ),
            ),
            6 => {
                let out = ui.input("Nom du fichier clé à créer", Some("ombra.key"))?;
                let cmd = crate::cli::KeyCommand::New {
                    output: Path::new(out.trim()).to_path_buf(),
                };
                report(ui, keycmd::run(ui, &cmd));
            }
            7 => report(ui, doctor::run(ui)),
            _ => return Ok(()),
        }
    }
}
