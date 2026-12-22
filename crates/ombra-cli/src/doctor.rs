//! `ombra doctor` : vérifie l'environnement et rappelle les limites de l'outil.

use std::io::{self, IsTerminal};
use std::time::Instant;

use ombra_core::{Argon2Params, Recipient, SealOptions};
use serde_json::json;

use crate::config::{self, Config};
use crate::errors::CliError;
use crate::render::{Row, Tone};
use crate::ui::Ui;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Ok,
    Warn,
    Fail,
}

struct Check {
    name: &'static str,
    level: Level,
    detail: String,
}

pub fn run(ui: &Ui) -> Result<(), CliError> {
    ui.header("Diagnostic");
    let mut checks = Vec::new();

    let mut buf = [0u8; 32];
    checks.push(match getrandom::fill(&mut buf) {
        Ok(()) => Check {
            name: "Aléa du système",
            level: Level::Ok,
            detail: "générateur cryptographique disponible".into(),
        },
        Err(e) => Check {
            name: "Aléa du système",
            level: Level::Fail,
            detail: format!("indisponible : {e}"),
        },
    });

    let has_vault = crate::vault::exists();
    checks.push(Check {
        name: "Coffre personnel",
        level: if has_vault { Level::Ok } else { Level::Warn },
        detail: if has_vault {
            "configuré : vos 12 mots en sont le secours".into()
        } else if crate::vault::configured() {
            "coffre.ombra a disparu : ombra vault restore, avec vos 12 mots".into()
        } else {
            "absent : créez-le avec ombra setup".into()
        },
    });

    checks.push(match Config::load().and_then(|c| c.recovery_key()) {
        Ok(_) if has_vault => Check {
            name: "Récupération",
            level: Level::Ok,
            detail: "assurée par vos 12 mots".into(),
        },
        Ok(Some(_)) => Check {
            name: "Clé de récupération",
            level: Level::Ok,
            detail: format!(
                "configurée ({})",
                config::path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            ),
        },
        Ok(None) => Check {
            name: "Clé de récupération",
            level: Level::Warn,
            detail: "non configurée : créez votre coffre (ombra setup)".into(),
        },
        Err(e) => Check {
            name: "Clé de récupération",
            level: Level::Fail,
            detail: e.message,
        },
    });

    let spinner = ui.spinner("Mesure du coût d'Argon2id (profil par défaut, 256 Mio)…");
    let start = Instant::now();
    let bench = ombra_core::seal(
        SealOptions::default(),
        &[Recipient::Password {
            password: b"ombra-doctor-mesure-de-performance",
            params: Argon2Params::DEFAULT,
        }],
        &mut io::empty(),
        io::sink(),
        &mut |_| {},
    );
    let elapsed = start.elapsed().as_secs_f64();
    spinner.finish_and_clear();
    checks.push(match bench {
        Ok(_) if elapsed <= 3.0 => Check {
            name: "Argon2id (256 Mio)",
            level: Level::Ok,
            detail: format!(
                "{} s par tentative",
                format!("{elapsed:.2}").replace('.', ",")
            ),
        },
        Ok(_) => Check {
            name: "Argon2id (256 Mio)",
            level: Level::Warn,
            detail: format!(
                "{} s : machine lente, envisagez --kdf moderate",
                format!("{elapsed:.2}").replace('.', ",")
            ),
        },
        Err(e) => Check {
            name: "Argon2id (256 Mio)",
            level: Level::Fail,
            detail: format!("{e} : utilisez --kdf moderate"),
        },
    });

    let tmp = std::env::temp_dir();
    checks.push(match tempfile::tempfile_in(&tmp) {
        Ok(_) => Check {
            name: "Dossier temporaire",
            level: Level::Ok,
            detail: format!("{} accessible", tmp.display()),
        },
        Err(e) => Check {
            name: "Dossier temporaire",
            level: Level::Warn,
            detail: format!("{} : {e}", tmp.display()),
        },
    });

    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    checks.push(Check {
        name: "Terminal",
        level: Level::Ok,
        detail: format!(
            "{}{}",
            if io::stderr().is_terminal() {
                "interactif"
            } else {
                "non interactif"
            },
            if no_color {
                ", couleurs désactivées (NO_COLOR)"
            } else {
                ""
            }
        ),
    });

    let rows: Vec<Row> = checks
        .iter()
        .map(|c| {
            let (icon, tone) = match (c.level, ui.fancy()) {
                (Level::Ok, true) => ("✔", Tone::Success),
                (Level::Warn, true) => ("▲", Tone::Warn),
                (Level::Fail, true) => ("✖", Tone::Danger),
                (Level::Ok, false) => ("ok", Tone::Success),
                (Level::Warn, false) => ("!", Tone::Warn),
                (Level::Fail, false) => ("X", Tone::Danger),
            };
            Row::kv_tone(c.name, format!("{icon} {}", c.detail), tone)
        })
        .collect();
    let overall = if checks.iter().any(|c| c.level == Level::Fail) {
        Tone::Danger
    } else if checks.iter().any(|c| c.level == Level::Warn) {
        Tone::Warn
    } else {
        Tone::Success
    };
    ui.card(
        &format!("ombra {} · environnement", env!("CARGO_PKG_VERSION")),
        overall,
        &rows,
    );

    let reminders = [
        "ombra ne protège pas un ordinateur déjà compromis (logiciel espion, enregistreur de frappe).",
        "Des secrets peuvent passer dans le fichier d'échange ou d'hibernation : chiffrez le disque (BitLocker, FileVault, LUKS).",
        "Sur SSD et clé USB, supprimer un fichier ne garantit pas son effacement physique.",
        "La taille approximative des données reste visible ; les noms et dates sont chiffrés.",
        "Gardez une sauvegarde de vos fichiers .ombra : un fichier endommagé est refusé, pas réparé.",
    ];
    ui.card(
        "Rappels de sécurité",
        Tone::Muted,
        &reminders
            .iter()
            .map(|r| Row::bullet(*r))
            .collect::<Vec<_>>(),
    );

    let failed = checks.iter().any(|c| c.level == Level::Fail);
    ui.emit_json(&json!({
        "ok": !failed,
        "command": "doctor",
        "checks": checks.iter().map(|c| json!({
            "name": c.name,
            "status": match c.level { Level::Ok => "ok", Level::Warn => "warning", Level::Fail => "error" },
            "detail": c.detail,
        })).collect::<Vec<_>>(),
        "argon2_default_seconds": (elapsed * 100.0).round() / 100.0,
        "reminders": reminders,
    }));
    if failed {
        return Err(CliError::with_hint(
            "le diagnostic a détecté un problème bloquant",
            "voir les lignes marquées ✖ ci-dessus",
        ));
    }
    Ok(())
}
