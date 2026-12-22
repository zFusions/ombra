//! Rassemble les secrets de déverrouillage et ouvre un en-tête, avec nouvelles tentatives.

use ombra_core::{
    Argon2Params, Error as CoreError, FileKey, Header, Identity, KeyFile, RecoverySecret, Slot,
    SlotKind,
};
use zeroize::Zeroizing;

use crate::cli::UnlockArgs;
use crate::errors::CliError;
use crate::secrets::{self, RecoveryInput, Secret};
use crate::ui::Ui;
use crate::vault;

const MAX_TRIES: u32 = 3;

#[derive(Default)]
struct Unlockers {
    passwords: Vec<Secret>,
    key_files: Vec<KeyFile>,
    recovery: Vec<RecoverySecret>,
}

impl Unlockers {
    fn identities(&self) -> Vec<Identity<'_>> {
        let mut ids: Vec<Identity<'_>> = self.key_files.iter().map(Identity::KeyFile).collect();
        ids.extend(self.recovery.iter().map(Identity::Recovery));
        ids.extend(
            self.passwords
                .iter()
                .map(|p| Identity::Password(p.as_bytes())),
        );
        ids
    }

    fn is_empty(&self) -> bool {
        self.passwords.is_empty() && self.key_files.is_empty() && self.recovery.is_empty()
    }
}

fn has(header: &Header, kind: SlotKind) -> bool {
    header.slots().iter().any(|s| s.kind() == kind)
}

impl Unlockers {
    fn add_recovery(&mut self, input: RecoveryInput) -> Result<(), CliError> {
        self.recovery.push(input.secret);
        if let Some(profile) = input.profile {
            // Les 12 mots ouvrent aussi les fichiers reçus par adresse.
            self.recovery.push(profile.address_secret()?);
            self.key_files.push(profile);
        }
        Ok(())
    }
}

/// Saisie masquée de vos 12 mots ou d'une clé de récupération, avec nouvelle tentative.
pub fn prompt_recovery(ui: &Ui) -> Result<RecoveryInput, CliError> {
    for attempt in 1..=MAX_TRIES {
        let text =
            Zeroizing::new(ui.secret("Vos 12 mots (ou clé de récupération OMR1-...)", None)?);
        match secrets::parse_recovery(&text) {
            Ok(s) => return Ok(s),
            Err(e) if attempt < MAX_TRIES => {
                ui.warn(&format!(
                    "{}. Réessayez ({attempt}/{MAX_TRIES}).",
                    e.message
                ));
            }
            Err(e) => return Err(e),
        }
    }
    Err(CliError::interrupted())
}

/// Un fichier piégé peut exiger un calcul Argon2 démesuré (jusqu'à 8 emplacements
/// de 4 Gio et 64 passes). Au-delà du profil le plus fort d'ombra, on demande l'accord.
fn check_kdf_cost(ui: &Ui, header: &Header) -> Result<(), CliError> {
    let max = Argon2Params::PARANOID;
    let max_cost = u64::from(max.memory_kib()) * u64::from(max.iterations());
    let mut total: u64 = 0;
    let mut peak_kib: u32 = 0;
    for slot in header.slots() {
        if let Slot::Password { params, .. } = slot {
            total += u64::from(params.memory_kib()) * u64::from(params.iterations());
            peak_kib = peak_kib.max(params.memory_kib());
        }
    }
    if total <= max_cost && peak_kib <= max.memory_kib() {
        return Ok(());
    }
    ui.warn(&format!(
        "Ce fichier demande une vérification du mot de passe inhabituellement coûteuse (jusqu'à {} de mémoire). Il n'a probablement pas été créé par ombra.",
        crate::ui::bytes(u64::from(peak_kib) * 1024)
    ));
    if ui.confirm("Continuer quand même ?", false)? {
        Ok(())
    } else {
        Err(CliError::with_hint(
            "ouverture annulée : paramètres Argon2 excessifs",
            "si vous faites confiance à ce fichier, relancez avec -y",
        ))
    }
}

/// Ouvre l'en-tête avec les moyens fournis, ou en les demandant en mode interactif.
pub fn unlock(ui: &Ui, header: &Header, args: &UnlockArgs) -> Result<FileKey, CliError> {
    let mut u = Unlockers::default();
    for path in &args.key_files {
        u.key_files.push(secrets::load_key_file(path)?);
    }
    if let Some(path) = &args.password_file {
        u.passwords
            .extend(secrets::variants(&secrets::read_secret_file(path)?));
    }
    if let Some(path) = &args.recovery_file {
        u.add_recovery(secrets::load_recovery_file(path)?)?;
    } else if args.recovery {
        u.add_recovery(prompt_recovery(ui)?)?;
    }

    // Votre coffre d'abord : les fichiers chiffrés avec lui s'ouvrent avec son seul mot de passe.
    let vault_usable = ui.interactive() || args.vault_password_file.is_some();
    if u.is_empty()
        && !args.no_vault
        && vault_usable
        && (has(header, SlotKind::KeyFile)
            // Fichier envoyé à une adresse. Avec un mot de passe, l'accès X25519 est une ancienne
            // clé de récupération : demander directement le mot de passe du fichier.
            || has(header, SlotKind::Recovery) && !has(header, SlotKind::Password))
        && vault::exists()
    {
        let opened = vault::unlock(ui, args.vault_password_file.as_deref())?;
        let spinner = ui.spinner("Vérification de la clé…");
        let addresses = opened.address_secrets()?;
        let mut ids = opened.identities();
        ids.extend(addresses.iter().map(Identity::Recovery));
        let result = header.unlock(&ids);
        spinner.finish_and_clear();
        match result {
            Ok(key) => return Ok(key),
            Err(CoreError::NoMatchingKey) => {
                ui.warn("Ce fichier n'a pas été chiffré pour votre coffre.");
            }
            Err(e) => return Err(e.into()),
        }
    }

    let mut prompted = false;
    if u.is_empty() {
        if !ui.interactive() {
            return Err(CliError::usage(
                "aucune clé fournie pour ouvrir ce fichier",
                "utilisez --password-file, -k FICHIER_CLÉ ou --recovery-file",
            ));
        }
        if has(header, SlotKind::Password) {
            let typed = Zeroizing::new(ui.secret("Mot de passe du fichier", None)?);
            u.passwords.extend(secrets::variants(&typed));
            prompted = true;
        } else if has(header, SlotKind::Recovery) {
            ui.info("Ce fichier est réservé à une seule personne : celle qui l'a chiffré, ou celle dont l'adresse ombra a été choisie.");
            ui.detail("C'est vous ? Tapez vos 12 mots de secours.");
            ui.detail("Sinon, demandez à l'expéditeur de le rechiffrer avec « Pour quelqu'un ». Ne lui demandez jamais ses 12 mots.");
            u.add_recovery(prompt_recovery(ui)?)?;
        } else {
            return Err(CliError::usage(
                "ce fichier ne s'ouvre qu'avec un fichier clé",
                "ajoutez -k CHEMIN_DU_FICHIER_CLÉ",
            ));
        }
    }

    if !u.passwords.is_empty() {
        check_kdf_cost(ui, header)?;
    }
    let mut tries = 1;
    loop {
        let spinner = ui.spinner("Vérification de la clé…");
        let result = header.unlock(&u.identities());
        spinner.finish_and_clear();
        match result {
            Ok(key) => return Ok(key),
            Err(CoreError::NoMatchingKey) if prompted && tries < MAX_TRIES => {
                ui.warn(&format!("Mot de passe incorrect ({tries}/{MAX_TRIES})."));
                u.passwords.clear();
                let typed = Zeroizing::new(ui.secret("Mot de passe du fichier", None)?);
                u.passwords.extend(secrets::variants(&typed));
                tries += 1;
            }
            Err(e) => return Err(e.into()),
        }
    }
}
