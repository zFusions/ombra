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

use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::errors::CliError;

const SERVICE: &str = "ombra";
const LABEL: &[u8] = b"ombra/v1/vault-password";

fn entry(fingerprint: &str) -> Result<keyring::Entry, CliError> {
    keyring::Entry::new(SERVICE, &format!("coffre-{fingerprint}")).map_err(unavailable)
}

fn unavailable(e: keyring::Error) -> CliError {
    CliError::with_hint(
        format!("trousseau du système inaccessible : {e}"),
        "déverrouillez votre session ou votre trousseau, puis réessayez",
    )
}

/// Le trousseau du système est-il utilisable ? (essai d'écriture puis d'effacement)
pub fn available() -> bool {
    let Ok(e) = keyring::Entry::new(SERVICE, "test-disponibilite") else {
        return false;
    };
    let ok = e.set_secret(b"ombra").is_ok();
    let _ = e.delete_credential();
    ok
}

/// Crée (ou remplace) le secret d'appareil du coffre.
pub fn create(fingerprint: &str) -> Result<Zeroizing<[u8; 32]>, CliError> {
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut())
        .map_err(|_| CliError::with_hint("aléa système indisponible", "relancez ombra doctor"))?;
    entry(fingerprint)?
        .set_secret(secret.as_ref())
        .map_err(unavailable)?;
    Ok(secret)
}

/// Relit le secret d'appareil. Erreur explicite s'il a disparu.
pub fn load(fingerprint: &str) -> Result<Zeroizing<[u8; 32]>, CliError> {
    let raw = Zeroizing::new(entry(fingerprint)?.get_secret().map_err(|e| match e {
        keyring::Error::NoEntry => CliError::with_hint(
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
