//! Mode guidé : `ombra` sans argument.

use std::path::{Path, PathBuf};

use crate::cli::{InfoArgs, OpenArgs, SealArgs, VerifyArgs};
use crate::commands;
use crate::config::Config;
use crate::doctor;
use crate::errors::CliError;
use crate::keycmd;
use crate::render::Tone;
use crate::ui::Ui;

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

/// Une entrée du menu : icône, action, précision.
struct Item {
    icon: &'static str,
    label: &'static str,
    hint: &'static str,
}

fn menu_lines(items: &[Item], fancy: bool) -> Vec<String> {
    let width = items
        .iter()
        .map(|i| i.label.chars().count())
        .max()
        .unwrap_or(0);
    items
        .iter()
        .map(|i| {
            let pad = " ".repeat(width - i.label.chars().count());
            if fancy {
                format!("{}  {}{pad}   {}", i.icon, i.label, i.hint)
            } else {
                format!("{}{pad}   {}", i.label, i.hint)
            }
        })
        .collect()
}

pub fn run(ui: &Ui) -> Result<(), CliError> {
    let mut first = true;
    loop {
        let has_recovery = Config::load()
            .ok()
            .and_then(|c| c.recovery_public_key)
            .is_some();
        if first {
            let status = if has_recovery {
                (Tone::Success, "Clé de récupération configurée".to_string())
            } else {
                (
                    Tone::Warn,
                    "Aucune clé de récupération : créez-la avant de chiffrer (recommandé)"
                        .to_string(),
                )
            };
            ui.banner(&[status]);
            first = false;
        }
        let recovery_item = if has_recovery {
            Item {
                icon: "🔑",
                label: "Ma clé de secours",
                hint: "afficher la clé publique de récupération",
            }
        } else {
            Item {
                icon: "🔑",
                label: "Clé de secours",
                hint: "créer ma clé de récupération (recommandé)",
            }
        };
        let items = [
            Item {
                icon: "🔒",
                label: "Chiffrer",
                hint: "un fichier ou un dossier",
            },
            Item {
                icon: "🔓",
                label: "Déchiffrer",
                hint: "un fichier .ombra",
            },
            Item {
                icon: "🔍",
                label: "Vérifier",
                hint: "qu'un fichier .ombra est intact",
            },
            Item {
                icon: "📄",
                label: "Informations",
                hint: "ce que révèle un fichier .ombra",
            },
            recovery_item,
            Item {
                icon: "🎲",
                label: "Phrase de passe",
                hint: "en générer une, solide et mémorisable",
            },
            Item {
                icon: "💾",
                label: "Fichier clé",
                hint: "en créer un (usage avancé)",
            },
            Item {
                icon: "🩺",
                label: "Diagnostic",
                hint: "vérifier mon environnement",
            },
            Item {
                icon: "👋",
                label: "Quitter",
                hint: "",
            },
        ];
        let lines = menu_lines(&items, ui.emoji());
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let Some(choice) = ui.select(
            "Que voulez-vous faire ?  (↑↓ puis Entrée · Échap pour quitter)",
            &refs,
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
