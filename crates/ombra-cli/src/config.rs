//! Configuration utilisateur : uniquement des informations publiques (clé publique de récupération).

use std::io::Write;
use std::path::PathBuf;

use ombra_core::RecoveryPublicKey;
use serde::{Deserialize, Serialize};

use crate::errors::CliError;
use crate::fsops::AtomicFile;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Config {
    /// Clé publique de récupération (`OMP1-...`). Jamais de secret ici.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_public_key: Option<String>,
    /// Empreinte publique du coffre (nomme son secret dans le trousseau). Jamais de secret ici.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_fingerprint: Option<String>,
    /// Le coffre est-il lié à cet appareil (secret dans le trousseau du système) ?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_device_bound: Option<bool>,
}

/// Emplacement du fichier de configuration (`OMBRA_CONFIG_DIR` pour le remplacer).
pub fn path() -> Result<PathBuf, CliError> {
    if let Some(dir) = std::env::var_os("OMBRA_CONFIG_DIR") {
        return Ok(PathBuf::from(dir).join("config.toml"));
    }
    config_dir()
        .map(|d| d.join("ombra").join("config.toml"))
        .ok_or_else(|| {
            CliError::with_hint(
                "dossier de configuration introuvable",
                "définissez la variable OMBRA_CONFIG_DIR vers un dossier accessible",
            )
        })
}

/// Dossier de configuration de la plateforme, sans dépendance externe.
fn config_dir() -> Option<PathBuf> {
    let from = |var: &str| {
        std::env::var_os(var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        from("APPDATA")
    } else if cfg!(target_os = "macos") {
        from("HOME").map(|h| h.join("Library").join("Application Support"))
    } else {
        from("XDG_CONFIG_HOME").or_else(|| from("HOME").map(|h| h.join(".config")))
    }
}

impl Config {
    pub fn load() -> Result<Self, CliError> {
        let p = path()?;
        match std::fs::read_to_string(&p) {
            Ok(text) => toml::from_str(&text).map_err(|e| {
                CliError::with_hint(
                    format!("configuration illisible ({}) : {e}", p.display()),
                    "corrigez ce fichier. Sinon, supprimez-le puis lancez ombra vault restore avec vos 12 mots",
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(CliError::io(&format!("lecture de {}", p.display()), &e)),
        }
    }

    pub fn save(&self) -> Result<PathBuf, CliError> {
        let p = path()?;
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| CliError::io(&format!("création de {}", dir.display()), &e))?;
        }
        let text = toml::to_string(self).map_err(|e| {
            CliError::with_hint(
                format!("écriture de la configuration : {e}"),
                "signalez ce bug",
            )
        })?;
        let file = AtomicFile::create(&p)?;
        {
            let mut w = file.writer();
            w.write_all(b"# Configuration ombra. Ne contient aucun secret.\n")
                .and_then(|()| w.write_all(text.as_bytes()))
                .and_then(|()| w.flush())
                .map_err(|e| CliError::io("écriture de la configuration", &e))?;
        }
        file.commit(true)?;
        Ok(p)
    }

    pub fn recovery_key(&self) -> Result<Option<RecoveryPublicKey>, CliError> {
        match &self.recovery_public_key {
            None => Ok(None),
            Some(text) => RecoveryPublicKey::from_encoded(text)
                .map(Some)
                .map_err(|_| {
                    CliError::with_hint(
                        "la clé publique de récupération enregistrée est invalide",
                        "relancez ombra key recovery-init --force",
                    )
                }),
        }
    }
}
