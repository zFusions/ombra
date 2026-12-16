//! Liaison du coffre à l'appareil.
//!
//! Un secret aléatoire de 256 bits est confié au trousseau du système (Gestionnaire
//! d'identification Windows protégé par DPAPI, Trousseau macOS, Secret Service sous Linux).
//! Le mot de passe du coffre est combiné à ce secret avant Argon2id : une copie de
//! `coffre.ombra` emportée ailleurs ne peut pas être attaquée, même avec un mot de passe faible,
//! sans aussi ouvrir la session de l'utilisateur sur cet appareil.
//!
//! Aucun repli silencieux : si le trousseau est indisponible, l'utilisateur est prévenu et
//! choisit explicitement un coffre non lié (`--no-device-binding`).

use std::sync::{Arc, OnceLock};

use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use keyring_core::{CredentialStore, Entry};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::errors::CliError;

const SERVICE: &str = "ombra";
const LABEL: &[u8] = b"ombra/v1/vault-password";

/// Magasin natif du système, initialisé une seule fois.
fn store() -> Result<Arc<CredentialStore>, CliError> {
    static STORE: OnceLock<Result<Arc<CredentialStore>, String>> = OnceLock::new();
    STORE
        .get_or_init(|| {
            #[cfg(windows)]
            let store = windows_native_keyring_store::Store::new();
            #[cfg(target_os = "macos")]
            let store = apple_native_keyring_store::keychain::Store::new();
            #[cfg(all(unix, not(target_os = "macos")))]
            let store = dbus_secret_service_keyring_store::Store::new();
            store
                .map(|s| -> Arc<CredentialStore> { s })
                .map_err(|e| e.to_string())
        })
        .clone()
        .map_err(|e| {
            CliError::with_hint(
                format!("trousseau du système indisponible : {e}"),
                "déverrouillez votre session ou votre trousseau, puis réessayez",
            )
        })
}

fn entry(fingerprint: &str) -> Result<Entry, CliError> {
    Entry::new_in_store(&store()?, SERVICE, &format!("coffre-{fingerprint}")).map_err(unavailable)
}

fn unavailable(e: keyring_core::Error) -> CliError {
    CliError::with_hint(
        format!("trousseau du système inaccessible : {e}"),
        "déverrouillez votre session ou votre trousseau, puis réessayez",
    )
}

/// Le trousseau du système est-il utilisable ? (essai d'écriture puis d'effacement)
pub fn available() -> bool {
    let Ok(store) = store() else {
        return false;
    };
    let Ok(e) = Entry::new_in_store(&store, SERVICE, "test-disponibilite") else {
        return false;
    };
    let ok = e.set_secret(b"ombra").is_ok();
    let _ = e.delete_credential();
    ok
}

/// Tire un nouveau secret d'appareil (pas encore enregistré).
pub fn generate() -> Result<Zeroizing<[u8; 32]>, CliError> {
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut())
        .map_err(|_| CliError::with_hint("aléa système indisponible", "relancez ombra doctor"))?;
    Ok(secret)
}

/// Enregistre (ou remplace) le secret d'appareil du coffre.
pub fn store_secret(fingerprint: &str, secret: &[u8; 32]) -> Result<(), CliError> {
    entry(fingerprint)?.set_secret(secret).map_err(unavailable)
}

/// Supprime le secret d'un ancien coffre. Absent : rien à faire.
pub fn remove(fingerprint: &str) -> Result<(), CliError> {
    match entry(fingerprint)?.delete_credential() {
        Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
        Err(e) => Err(unavailable(e)),
    }
}

/// Relit le secret d'appareil. Erreur explicite s'il a disparu.
pub fn load(fingerprint: &str) -> Result<Zeroizing<[u8; 32]>, CliError> {
    let raw = Zeroizing::new(entry(fingerprint)?.get_secret().map_err(|e| match e {
        keyring_core::Error::NoEntry => CliError::with_hint(
            "le secret d'appareil du coffre est introuvable (session ou système réinstallé ?)",
            "retrouvez l'accès avec vos 12 mots : ombra vault restore",
        ),
        other => unavailable(other),
    })?);
    let mut out = Zeroizing::new([0u8; 32]);
    if raw.len() != out.len() {
        return Err(CliError::with_hint(
            "secret d'appareil du coffre invalide",
            "retrouvez l'accès avec vos 12 mots : ombra vault restore",
        ));
    }
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Mot de passe effectivement donné à Argon2id : HMAC-SHA256(secret d'appareil, mot de passe).
/// Sans le secret d'appareil, l'espace de recherche est de 2^256, quel que soit le mot de passe.
pub fn combine(device: &[u8; 32], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(device)
        .map_err(|_| CliError::with_hint("échec interne de HMAC", "signalez ce bug"))?;
    mac.update(LABEL);
    mac.update(password);
    Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}
