//! Erreurs de l'interface : message en français, solution proposée, code de sortie stable.

use std::fmt;

use ombra_core::Error as CoreError;

/// Codes de sortie documentés.
pub mod exit {
    pub const GENERIC: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const WRONG_KEY: u8 = 3;
    pub const INTEGRITY: u8 = 4;
    pub const FORMAT: u8 = 5;
    pub const INTERRUPTED: u8 = 130;
}

/// Erreur prête à afficher.
#[derive(Debug)]
pub struct CliError {
    pub message: String,
    pub hint: Option<String>,
    pub code: &'static str,
    pub exit: u8,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

impl CliError {
    pub fn new(
        code: &'static str,
        exit: u8,
        message: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self {
            message: message.into(),
            hint,
            code,
            exit,
        }
    }

    /// Erreur d'utilisation (option manquante, conflit...).
    pub fn usage(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new("usage", exit::USAGE, message, Some(hint.into()))
    }

    /// Erreur générique avec solution.
    pub fn with_hint(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new("error", exit::GENERIC, message, Some(hint.into()))
    }

    pub fn prompt(err: dialoguer::Error) -> Self {
        if crate::fsops::interrupted() {
            return Self::interrupted();
        }
        Self::new(
            "io",
            exit::GENERIC,
            format!("saisie impossible : {err}"),
            None,
        )
    }

    pub fn interrupted() -> Self {
        Self::new(
            "interrupted",
            exit::INTERRUPTED,
            "opération interrompue (Ctrl+C)",
            Some("aucun fichier partiel n'a été conservé".into()),
        )
    }

    pub fn io(context: &str, err: &std::io::Error) -> Self {
        if crate::fsops::interrupted() {
            return Self::interrupted();
        }
        let hint = match err.kind() {
            std::io::ErrorKind::NotFound => {
                Some("vérifiez le chemin (ombra ne crée pas les dossiers parents)".into())
            }
            std::io::ErrorKind::PermissionDenied => {
                Some("vérifiez vos droits sur ce fichier ou ce dossier".into())
            }
            std::io::ErrorKind::AlreadyExists => {
                Some("choisissez un autre nom avec -o, ou utilisez --force".into())
            }
            std::io::ErrorKind::StorageFull => {
                Some("libérez de l'espace disque puis recommencez".into())
            }
            _ => None,
        };
        Self::new("io", exit::GENERIC, format!("{context} : {err}"), hint)
    }

    /// Traduit une erreur du noyau avec une solution adaptée.
    pub fn core(err: CoreError) -> Self {
        if crate::fsops::interrupted() {
            return Self::interrupted();
        }
        let message = err.to_string();
        let (code, exit, hint): (&str, u8, Option<&str>) = match &err {
            CoreError::NoMatchingKey => (
                "wrong_key",
                exit::WRONG_KEY,
                Some(
                    "vérifiez le mot de passe (majuscules, tirets, disposition du clavier). \
                     Fichier de votre coffre : vos 12 mots l'ouvrent aussi (ombra open FICHIER --recovery)",
                ),
            ),
            CoreError::HeaderAuthFailed
            | CoreError::PayloadAuthFailed { .. }
            | CoreError::Truncated
            | CoreError::ChecksumMismatch
            | CoreError::MalformedPayload(_) => (
                "integrity",
                exit::INTEGRITY,
                Some(
                    "le fichier a été modifié ou endommagé (disque, transfert incomplet). Aucune donnée \
                     n'a été conservée. Utilisez une copie intacte (sauvegarde).",
                ),
            ),
            CoreError::SenderAuthFailed => (
                "sender",
                exit::INTEGRITY,
                Some(
                    "quelqu'un a changé ce fichier ou l'envoie sous un faux nom. Aucune donnée n'a été \
                     conservée. Prévenez la personne qui devait vous l'envoyer.",
                ),
            ),
            CoreError::NotOmbra | CoreError::MalformedHeader(_) => (
                "format",
                exit::FORMAT,
                Some("ce fichier n'a pas été créé par ombra, ou son début est endommagé"),
            ),
            CoreError::UnsupportedVersion(_)
            | CoreError::UnsupportedSuite(_)
            | CoreError::UnsupportedSlot(_) => (
                "format",
                exit::FORMAT,
                Some("installez la dernière version d'ombra"),
            ),
            CoreError::InvalidKeyEncoding(_) => (
                "bad_key",
                exit::USAGE,
                Some(
                    "relisez la clé caractère par caractère ; les tirets et espaces sont facultatifs",
                ),
            ),
            CoreError::InvalidPhrase(_) => (
                "bad_phrase",
                exit::USAGE,
                Some("relisez votre feuille : 12 mots, dans l'ordre, séparés par des espaces"),
            ),
            CoreError::OutOfMemory => (
                "memory",
                exit::GENERIC,
                Some("fermez des programmes pour libérer de la mémoire, puis réessayez"),
            ),
            CoreError::Io(e) => return Self::io("lecture/écriture", e),
            _ => ("error", exit::GENERIC, None),
        };
        Self::new(code, exit, message, hint.map(str::to_string))
    }
}

impl From<CoreError> for CliError {
    fn from(err: CoreError) -> Self {
        Self::core(err)
    }
}
