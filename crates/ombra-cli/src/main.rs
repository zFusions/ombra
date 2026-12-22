//! ombra : chiffrement de fichiers et dossiers.
//!
//! Codes de sortie : 0 succès, 1 erreur, 2 utilisation, 3 mauvaise clé,
//! 4 intégrité (fichier modifié ou endommagé), 5 format inconnu, 130 interruption.

// Exceptions de style assumées pour une interface en ligne de commande :
// les options clap sont naturellement des booléens, et les commandes se lisent
// mieux d'un seul tenant. Aucune de ces règles ne concerne la sécurité.
#![allow(
    clippy::struct_excessive_bools,
    clippy::fn_params_excessive_bools,
    clippy::too_many_lines,
    clippy::single_match_else,
    clippy::unnecessary_wraps,
    clippy::needless_pass_by_value,
    clippy::unused_self
)]

mod archive;
mod cli;
mod commands;
mod config;
mod contacts;
mod device;
mod doctor;
mod errors;
mod fsops;
mod integrate;
mod interactive;
mod keycmd;
mod render;
mod secrets;
mod setup;
mod ui;
mod unlock;
mod vault;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::FromArgMatches;
use serde_json::json;

use crate::cli::{Cli, Command};
use crate::errors::{CliError, exit};
use crate::ui::Ui;

fn print_help_for(path: &[String]) -> Result<(), CliError> {
    let mut cmd = cli::command();
    cmd.build();
    let mut current = &mut cmd;
    for name in path {
        current = current.find_subcommand_mut(name).ok_or_else(|| {
            CliError::usage(
                format!("commande inconnue : {name}"),
                "ombra help affiche la liste des commandes",
            )
        })?;
    }
    current
        .print_help()
        .map_err(|e| CliError::io("affichage de l'aide", &e))
}

fn dispatch(ui: &Ui, command: Option<Command>) -> Result<(), CliError> {
    match command {
        None if ui.interactive() => interactive::run(ui),
        None => print_help_for(&[]),
        Some(Command::Seal(a)) => commands::seal(ui, &a),
        Some(Command::Open(a)) => commands::open(ui, &a),
        Some(Command::Info(a)) => commands::info(ui, &a),
        Some(Command::Verify(a)) => commands::verify(ui, &a),
        Some(Command::Setup) => setup::run(ui),
        Some(Command::Vault(v)) => setup::vault(ui, &v),
        Some(Command::Address {
            output,
            vault_password_file,
        }) => setup::address(ui, output.as_deref(), vault_password_file.as_deref()),
        Some(Command::Contact(c)) => contacts::run(ui, &c),
        Some(Command::Integrate { remove }) => integrate::run(ui, remove),
        Some(Command::Key(k)) => keycmd::run(ui, &k),
        Some(Command::Doctor) => doctor::run(ui),
        Some(Command::Help { command }) => print_help_for(&command),
    }
}

/// Empêche qu'un plantage écrive la mémoire du processus (clés, mots de passe) sur le disque.
/// Unix : limite de vidage mémoire à 0 ; Linux : processus non « dumpable » (bloque aussi
/// ptrace par un autre processus du même utilisateur). Best effort : un échec ne bloque pas.
/// Windows : WER n'écrit pas de vidage complet local sans configuration explicite.
fn harden_process() {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let _ = setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ =
            rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    }
}

fn main() -> ExitCode {
    harden_process();
    // Fichier glissé sur ombra.exe ou « Ouvrir avec » : Windows passe son chemin complet. Aucune
    // commande n'est un chemin absolu, il n'y a donc pas d'ambiguïté.
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    if let Some(first) = args.first()
        && first.is_absolute()
        && fsops::exists(first)
    {
        let ui = Ui::new(false, false, false, false);
        if ui.interactive() {
            fsops::install_ctrlc_handler();
            return ExitCode::from(interactive::dropped(&ui, &args));
        }
    }
    let matches = match cli::command().try_get_matches() {
        Ok(m) => m,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(u8::try_from(e.exit_code()).unwrap_or(exit::USAGE));
        }
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(exit::USAGE);
        }
    };
    let ui = Ui::new(cli.json, cli.quiet, cli.yes, cli.no_color);
    fsops::install_ctrlc_handler();

    match dispatch(&ui, cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if ui.json {
                println!(
                    "{}",
                    json!({"ok": false, "error": {"code": e.code, "message": e.message, "hint": e.hint}})
                );
            } else {
                ui.error(&e.message, e.hint.as_deref());
            }
            ExitCode::from(e.exit)
        }
    }
}
