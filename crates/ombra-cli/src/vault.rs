//! Coffre personnel.
//!
//! Les 12 mots de secours sont la racine de tout : ils donnent la clé personnelle (qui ouvre
//! les fichiers chiffrés avec le coffre) et la clé de récupération. Sur l'ordinateur, seul
//! `coffre.ombra` est conservé : un fichier ombra standard (XChaCha20-Poly1305, authentifié)
//! qui contient la clé personnelle ET la clé publique de récupération. Celle-ci n'est donc plus
//! lue dans `config.toml`, qu'un programme malveillant pourrait modifier pour s'ajouter un accès.
//!
//! Protection du coffre : Argon2id 1 Gio / 4 passes sur HMAC(secret d'appareil, mot de passe).
//! Le secret d'appareil vit dans le trousseau du système (voir `device`). Les 12 mots ne sont
//! jamais enregistrés.

use std::cell::RefCell;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use ombra_core::{
    Address, AddressSecret, Argon2Params, Error as CoreError, Header, Identity, KeyFile, Recipient,
    RecoveryPhrase, RecoveryPublicKey, SealOptions, Slot,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::{self, Config};
use crate::device;
use crate::errors::{CliError, exit};
use crate::fsops::AtomicFile;
use crate::secrets::{self, Secret};
use crate::ui::{Ui, printable};

const FILE_NAME: &str = "coffre.ombra";
const MAX_TRIES: u32 = 3;
/// Au-delà, ce n'est pas un coffre ombra : quelques clés, et 2 Kio par contact.
const MAX_VAULT_SIZE: u64 = 1024 * 1024;
const MAX_CONTACTS: usize = 400;
const CONTACT: &str = "contact ";
const HEADER_LINE: &str = "# Coffre ombra v1. SECRET.";
/// Profil le plus fort d'ombra : 1 Gio, 4 passes.
pub const VAULT_KDF: Argon2Params = Argon2Params::PARANOID;

/// Personne à qui envoyer des fichiers. Gardée dans le coffre chiffré et authentifié : aucun
/// programme ne peut remplacer son adresse sans le mot de passe.
#[derive(Clone)]
pub struct Contact {
    pub name: String,
    pub address: Address,
}

/// Contenu déchiffré du coffre.
#[derive(Clone)]
pub struct Opened {
    /// Clé personnelle : ouvre les fichiers chiffrés avec le coffre.
    pub profile: KeyFile,
    /// Clé publique de récupération (dérivée des 12 mots), authentifiée par le coffre.
    pub recovery: RecoveryPublicKey,
    /// Clés personnelles d'anciens 12 mots : elles ouvrent encore les fichiers d'avant.
    pub previous: Vec<KeyFile>,
    pub contacts: Vec<Contact>,
    /// Contacts dont l'adresse vient d'une version d'essai : illisibles, à ajouter de nouveau.
    lost_contacts: Vec<String>,
    /// Secret donné à Argon2id à l'ouverture : permet d'enregistrer un contact sans redemander
    /// le mot de passe.
    kdf_secret: Zeroizing<Vec<u8>>,
}

impl Opened {
    /// Toutes les clés qui peuvent ouvrir un fichier de ce coffre, l'actuelle d'abord.
    pub fn identities(&self) -> Vec<Identity<'_>> {
        std::iter::once(&self.profile)
            .chain(&self.previous)
            .map(Identity::KeyFile)
            .collect()
    }

    /// Secrets des adresses de partage de ce coffre, l'actuelle d'abord.
    pub fn address_secrets(&self) -> Result<Vec<AddressSecret>, CliError> {
        std::iter::once(&self.profile)
            .chain(&self.previous)
            .map(|k| k.address_secret().map_err(CliError::core))
            .collect()
    }

    /// Contact portant ce nom, sans tenir compte des majuscules.
    pub fn contact(&self, name: &str) -> Option<&Contact> {
        let wanted = secrets::nfc(name.trim()).to_lowercase();
        self.contacts
            .iter()
            .find(|c| c.name.to_lowercase() == wanted)
    }

    /// Clés à garder quand ce coffre passe à de nouveaux 12 mots.
    pub fn to_previous(&self) -> Vec<KeyFile> {
        std::iter::once(&self.profile)
            .chain(&self.previous)
            .cloned()
            .collect()
    }
}

/// Protection du coffre sur cet ordinateur.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// Mot de passe + secret d'appareil dans le trousseau du système.
    Device,
    /// Mot de passe seul (trousseau indisponible, choix explicite).
    PasswordOnly,
}

/// Emplacement du coffre, à côté de la configuration.
pub fn path() -> Result<PathBuf, CliError> {
    Ok(config::path()?.with_file_name(FILE_NAME))
}

/// Un coffre est-il configuré sur cet ordinateur ?
pub fn exists() -> bool {
    path().is_ok_and(|p| p.is_file())
}

/// Un coffre a-t-il été créé ici, même si `coffre.ombra` a disparu depuis ?
pub fn configured() -> bool {
    exists() || Config::load().is_ok_and(|c| c.vault_fingerprint.is_some())
}

/// Empreinte publique d'un coffre (16 octets en hexadécimal), dérivée de sa clé de récupération.
fn fingerprint(recovery: &RecoveryPublicKey) -> String {
    let mut h = Sha256::new();
    h.update(b"ombra/v1/vault-id");
    h.update(recovery.to_encoded().as_bytes());
    let mut out = String::with_capacity(32);
    for b in h.finalize().iter().take(16) {
        for nibble in [b >> 4, b & 0x0f] {
            out.extend(char::from_digit(u32::from(nibble), 16));
        }
    }
    out
}

/// Liaison enregistrée pour le coffre actuel.
pub fn binding() -> Result<Binding, CliError> {
    Ok(if Config::load()?.vault_device_bound == Some(true) {
        Binding::Device
    } else {
        Binding::PasswordOnly
    })
}

/// Secret donné à Argon2id pour le coffre actuel.
fn kdf_input(password: &[u8]) -> Result<Zeroizing<Vec<u8>>, CliError> {
    // Appelée avec un mot de passe déjà normalisé (NFC) ou, à l'ouverture, une variante brute.
    let config = Config::load()?;
    if config.vault_device_bound == Some(true) {
        let fp = config.vault_fingerprint.ok_or_else(|| {
            CliError::with_hint(
                "configuration du coffre incomplète (empreinte absente)",
                "retrouvez l'accès avec vos 12 mots : ombra vault restore",
            )
        })?;
        let secret = device::load(&fp)?;
        device::combine(&secret, password)
    } else {
        Ok(Zeroizing::new(password.to_vec()))
    }
}

fn contents(opened: &Opened) -> Zeroizing<String> {
    // Capacité réservée d'avance : aucune réallocation ne laisse de copie non effacée.
    let mut s = Zeroizing::new(String::with_capacity(
        256 + 96 * opened.previous.len() + 2400 * opened.contacts.len(),
    ));
    s.push_str(HEADER_LINE);
    s.push('\n');
    for key in std::iter::once(&opened.profile).chain(&opened.previous) {
        s.push_str(&key.to_encoded());
        s.push('\n');
    }
    s.push_str(&opened.recovery.to_encoded());
    s.push('\n');
    for c in &opened.contacts {
        s.push_str(CONTACT);
        s.push_str(&c.address.to_encoded());
        s.push(' ');
        s.push_str(&c.name);
        s.push('\n');
    }
    s
}

fn invalid() -> CliError {
    CliError::with_hint(
        "contenu du coffre invalide",
        "retrouvez l'accès avec vos 12 mots : ombra vault restore",
    )
}

fn parse(text: &str) -> Result<Opened, CliError> {
    let mut profile = None;
    let mut previous = Vec::new();
    let mut recovery = None;
    let mut contacts = Vec::new();
    let mut lost_contacts = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("OMK1") {
            let key = KeyFile::from_encoded(line).map_err(|_| invalid())?;
            if profile.is_none() {
                profile = Some(key);
            } else {
                previous.push(key);
            }
        } else if line.starts_with("OMP1") && recovery.is_none() {
            recovery = Some(RecoveryPublicKey::from_encoded(line).map_err(|_| invalid())?);
        } else if let Some((address, name)) = line
            .strip_prefix(CONTACT)
            .and_then(|rest| rest.split_once(' '))
        {
            // Un contact illisible ne doit pas fermer l'accès aux fichiers.
            match Address::from_encoded(address) {
                Ok(address) => contacts.push(Contact {
                    name: name.to_string(),
                    address,
                }),
                Err(_) => lost_contacts.push(name.to_string()),
            }
        } else {
            return Err(invalid());
        }
    }
    match (profile, recovery) {
        (Some(profile), Some(recovery)) => Ok(Opened {
            profile,
            recovery,
            previous,
            contacts,
            lost_contacts,
            kdf_secret: Zeroizing::default(),
        }),
        _ => Err(invalid()),
    }
}

/// Écrit (ou remplace) le coffre, de façon atomique. `before_commit` s'exécute une fois le
/// nouveau coffre entièrement écrit et synchronisé, juste avant qu'il ne remplace l'ancien :
/// s'il échoue, l'ancien coffre reste intact.
fn write(
    opened: &Opened,
    kdf_secret: &[u8],
    before_commit: impl FnOnce() -> Result<(), CliError>,
) -> Result<PathBuf, CliError> {
    let p = path()?;
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| CliError::io(&format!("création de {}", dir.display()), &e))?;
    }
    let text = contents(opened);
    let file = AtomicFile::create(&p)?;
    {
        let mut w = file.writer();
        ombra_core::seal(
            SealOptions::default(),
            &[Recipient::Password {
                password: kdf_secret,
                params: VAULT_KDF,
            }],
            &mut text.as_bytes(),
            &mut w,
            &mut |_| {},
        )?;
        w.flush()
            .map_err(|e| CliError::io("écriture du coffre", &e))?;
    }
    before_commit()?;
    file.commit(true)?;
    Ok(p)
}

/// Déchiffre le coffre. Erreur `wrong_key` si le mot de passe est faux.
fn read(kdf_secret: &[u8]) -> Result<Opened, CliError> {
    let p = path()?;
    let f =
        File::open(&p).map_err(|e| CliError::io(&format!("ouverture de {}", p.display()), &e))?;
    let len = f.metadata().map_or(u64::MAX, |m| m.len());
    if len > MAX_VAULT_SIZE {
        return Err(invalid());
    }
    // Un coffre a exactement la forme écrite par `write` : un seul accès par mot de passe, aux
    // paramètres du coffre. Un fichier substitué n'impose donc jamais un Argon2 démesuré.
    let mut reader = BufReader::new(f);
    let header = Header::read(&mut reader).map_err(|_| invalid())?;
    match header.slots() {
        [Slot::Password { params, .. }] if *params == VAULT_KDF => {}
        _ => return Err(invalid()),
    }
    let mut reader = std::io::Cursor::new(header.to_bytes()).chain(reader);
    // Capacité réservée d'avance : aucune réallocation ne laisse de copie non effacée.
    let mut out = Zeroizing::new(Vec::with_capacity(usize::try_from(len).unwrap_or_default()));
    ombra_core::open(
        &[Identity::Password(kdf_secret)],
        &mut (&mut reader).take(MAX_VAULT_SIZE),
        &mut *out,
        &mut |_| {},
    )?;
    let text = std::str::from_utf8(&out).map_err(|_| invalid())?;
    Ok(Opened {
        kdf_secret: Zeroizing::new(kdf_secret.to_vec()),
        ..parse(text)?
    })
}

fn wrong_password() -> CliError {
    // Sans config.toml, ombra ne sait plus que le coffre est lié à l'appareil : le bon mot de
    // passe est alors refusé.
    let hint = if Config::load().is_ok_and(|c| c.vault_fingerprint.is_none()) {
        "si le mot de passe est bon, c'est que config.toml a disparu : ombra vault restore, avec vos 12 mots"
    } else {
        "vérifiez les majuscules et la disposition du clavier. Oublié ? Menu « Plus d'options », \
         « Mot de passe oublié » (ou ombra vault restore), avec vos 12 mots"
    };
    CliError::new(
        "wrong_key",
        exit::WRONG_KEY,
        "mot de passe du coffre incorrect".to_string(),
        Some(hint.into()),
    )
}

thread_local! {
    /// (lot en cours, coffre gardé une fois ouvert).
    static BATCH: RefCell<(bool, Option<Rc<Opened>>)> = const { RefCell::new((false, None)) };
}

/// Tant que ce garde existe, le mot de passe du coffre n'est demandé qu'une fois. Les clés sont
/// effacées de la mémoire à la fin du lot. Un lot ouvert dans un autre se fond dans le premier.
pub struct Batch {
    outermost: bool,
}

impl Batch {
    pub fn start() -> Self {
        let outermost = BATCH.with_borrow(|b| !b.0);
        if outermost {
            BATCH.set((true, None));
        }
        Self { outermost }
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        if self.outermost {
            BATCH.set((false, None));
        }
    }
}

/// Ouvre le coffre : mot de passe lu dans un fichier, ou demandé (3 essais).
pub fn unlock(ui: &Ui, password_file: Option<&Path>) -> Result<Rc<Opened>, CliError> {
    if let Some(opened) = BATCH.with_borrow(|b| b.1.clone()) {
        return Ok(opened);
    }
    let opened = Rc::new(ask_and_open(ui, password_file)?);
    remember(&opened);
    Ok(opened)
}

/// Pendant un lot, garde le coffre ouvert pour la suite.
fn remember(opened: &Rc<Opened>) {
    BATCH.with_borrow_mut(|b| {
        if b.0 {
            b.1 = Some(Rc::clone(opened));
        }
    });
}

/// Enregistre le carnet de contacts. Le mot de passe et les clés du coffre ne changent pas.
pub fn save_contacts(ui: &Ui, opened: &Opened, contacts: Vec<Contact>) -> Result<(), CliError> {
    if contacts.len() > MAX_CONTACTS {
        return Err(CliError::usage(
            format!("{MAX_CONTACTS} contacts au maximum"),
            "supprimez-en avec ombra contact remove NOM",
        ));
    }
    let updated = Rc::new(Opened {
        contacts,
        ..opened.clone()
    });
    let spinner = ui.spinner("Enregistrement du coffre…");
    let res = write(&updated, &updated.kdf_secret, || Ok(()));
    spinner.finish_and_clear();
    res?;
    remember(&updated);
    Ok(())
}

fn ask_and_open(ui: &Ui, password_file: Option<&Path>) -> Result<Opened, CliError> {
    if !exists() {
        if configured() {
            return Err(CliError::with_hint(
                "le coffre de cet ordinateur a disparu (coffre.ombra introuvable)",
                "restaurez-le avec vos 12 mots : ombra vault restore. Pour vous en passer cette fois : --no-vault (et --anonymous pour un envoi)",
            ));
        }
        return Err(CliError::with_hint(
            "aucun coffre n'est configuré sur cet ordinateur",
            "créez-le avec ombra setup (ou restaurez-le avec vos 12 mots : ombra vault restore)",
        ));
    }
    if let Some(pf) = password_file {
        let pw = secrets::read_secret_file(pf)?;
        return attempt(ui, &pw)?.ok_or_else(wrong_password);
    }
    if !ui.interactive() {
        return Err(CliError::usage(
            "le coffre demande son mot de passe",
            "lancez la commande dans un terminal, ou ajoutez --vault-password-file FICHIER (ou --no-vault, et --anonymous pour un envoi non signé)",
        ));
    }
    for n in 1..=MAX_TRIES {
        let pw = Zeroizing::new(ui.secret("Mot de passe du coffre", None)?);
        if let Some(opened) = attempt(ui, &pw)? {
            return Ok(opened);
        }
        if n < MAX_TRIES {
            ui.warn(&format!(
                "Incorrect ({n}/{MAX_TRIES}). C'est le mot de passe choisi à la création du coffre (avec ses tirets s'il a été généré)."
            ));
        }
    }
    Err(wrong_password())
}

fn attempt(ui: &Ui, password: &str) -> Result<Option<Opened>, CliError> {
    for candidate in secrets::variants(password) {
        if let Some(o) = attempt_one(ui, &candidate)? {
            return Ok(Some(o));
        }
    }
    Ok(None)
}

fn attempt_one(ui: &Ui, password: &str) -> Result<Option<Opened>, CliError> {
    let secret = kdf_input(password.as_bytes())?;
    let spinner = ui.spinner("Ouverture du coffre (Argon2id 1 Gio)…");
    let res = read(&secret);
    spinner.finish_and_clear();
    match res {
        Ok(o) => {
            for name in &o.lost_contacts {
                ui.warn(&format!(
                    "L'adresse de {} vient d'une version d'essai : demandez-lui la nouvelle.",
                    printable(name)
                ));
            }
            Ok(Some(o))
        }
        Err(e) if e.code == "wrong_key" => Ok(None),
        Err(e) => Err(e),
    }
}

/// Installe le coffre à partir des 12 mots. Utilisé à la création, à la restauration et en cas
/// d'oubli du mot de passe. Avec `Binding::Device`, un nouveau secret d'appareil est créé.
/// `previous` et `contacts` : ce qu'on garde de l'ancien coffre, si on a pu l'ouvrir.
pub fn install(
    phrase: &RecoveryPhrase,
    password: &Secret,
    binding: Binding,
    previous: Vec<KeyFile>,
    contacts: Vec<Contact>,
) -> Result<PathBuf, CliError> {
    let opened = Opened {
        profile: phrase.profile_key()?,
        recovery: phrase.recovery_secret()?.public_key(),
        previous,
        contacts,
        lost_contacts: Vec::new(),
        kdf_secret: Zeroizing::default(),
    };
    let fp = fingerprint(&opened.recovery);
    let device_secret = match binding {
        Binding::Device => Some(device::generate()?),
        Binding::PasswordOnly => None,
    };
    let password = secrets::nfc(password);
    let kdf_secret = match &device_secret {
        Some(d) => device::combine(d, password.as_bytes())?,
        None => Zeroizing::new(password.as_bytes().to_vec()),
    };
    // Le secret d'appareil n'est enregistré qu'une fois le nouveau coffre écrit sur disque :
    // une interruption avant ce point laisse l'ancien coffre et son secret intacts.
    let p = write(&opened, &kdf_secret, || match &device_secret {
        Some(d) => device::store_secret(&fp, d),
        None => Ok(()),
    })?;
    let mut config = Config::load()?;
    // Ancien coffre remplacé par d'autres 12 mots : son secret d'appareil ne sert plus.
    if let Some(old) = config.vault_fingerprint.as_ref().filter(|old| **old != fp)
        && config.vault_device_bound == Some(true)
    {
        let _ = device::remove(old);
    }
    config.vault_fingerprint = Some(fp);
    config.vault_device_bound = Some(binding == Binding::Device);
    config.save()?;
    Ok(p)
}

/// Les 12 mots correspondent-ils au coffre (ou à l'ancienne clé de récupération) enregistré ?
/// `None` si rien n'est enregistré. Simple contrôle d'ergonomie : la sécurité ne repose pas dessus.
pub fn matches_config(phrase: &RecoveryPhrase) -> Result<Option<bool>, CliError> {
    let config = Config::load()?;
    let derived = phrase.recovery_secret()?.public_key();
    if let Some(fp) = &config.vault_fingerprint {
        return Ok(Some(*fp == fingerprint(&derived)));
    }
    Ok(config.recovery_key()?.map(|current| current == derived))
}

/// Change le mot de passe du coffre (clé personnelle et liaison à l'appareil inchangées).
pub fn change_password(opened: &Opened, password: &Secret) -> Result<PathBuf, CliError> {
    let secret = kdf_input(secrets::nfc(password).as_bytes())?;
    write(opened, &secret, || Ok(()))
}

/// Lit 12 mots depuis un fichier (lignes `#` ignorées).
pub fn load_phrase_file(path: &Path) -> Result<RecoveryPhrase, CliError> {
    let text = secrets::read_secret_file_whole(path)?;
    let kept: Zeroizing<String> = Zeroizing::new(
        text.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join(" "),
    );
    RecoveryPhrase::from_text(&kept).map_err(CliError::core)
}

/// Saisie masquée des 12 mots. 3 essais.
pub fn prompt_phrase(ui: &Ui) -> Result<RecoveryPhrase, CliError> {
    ui.detail("Saisissez vos 12 mots dans l'ordre, séparés par des espaces (saisie masquée).");
    for n in 1..=MAX_TRIES {
        let typed = Zeroizing::new(ui.secret("Vos 12 mots", None)?);
        match RecoveryPhrase::from_text(&typed) {
            Ok(p) => return Ok(p),
            Err(e) if n < MAX_TRIES => {
                ui.warn(&format!("{}. Réessayez ({n}/{MAX_TRIES}).", capital(&e)));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(CliError::interrupted())
}

fn capital(e: &CoreError) -> String {
    let s = e.to_string();
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

/// Lit le nouveau mot de passe du coffre ou le demande (avec contrôle de force).
pub fn new_password(ui: &Ui, password_file: Option<&Path>) -> Result<Secret, CliError> {
    match password_file {
        Some(p) => {
            let pw = secrets::read_secret_file(p)?;
            secrets::ensure_strong(&pw, secrets::PasswordFor::Vault)?;
            Ok(pw)
        }
        None if ui.interactive() => secrets::prompt_new_password(ui, secrets::PasswordFor::Vault),
        None => Err(CliError::usage(
            "un nouveau mot de passe est requis",
            "lancez la commande dans un terminal, ou ajoutez --password-file FICHIER",
        )),
    }
}

/// Choisit la liaison à l'appareil : jamais de repli silencieux vers le mot de passe seul.
pub fn choose_binding(ui: &Ui, no_device_binding: bool) -> Result<Binding, CliError> {
    if no_device_binding {
        ui.warn("Coffre NON lié à cet appareil : une copie de coffre.ombra ne sera protégée que par votre mot de passe.");
        return Ok(Binding::PasswordOnly);
    }
    if device::available() {
        return Ok(Binding::Device);
    }
    ui.warn(
        "Le trousseau du système est indisponible : impossible de lier le coffre à cet appareil.",
    );
    ui.detail("Le coffre serait alors protégé par votre mot de passe seul (Argon2id 1 Gio).");
    if ui.interactive() && ui.confirm("Continuer sans liaison à l'appareil ?", false)? {
        return Ok(Binding::PasswordOnly);
    }
    Err(CliError::with_hint(
        "trousseau du système indisponible",
        "déverrouillez votre trousseau et réessayez, ou acceptez explicitement --no-device-binding",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anciennes_cles_gardees_avec_de_nouveaux_mots() -> Result<(), CliError> {
        let opened = |previous| -> Result<Opened, CliError> {
            let phrase = RecoveryPhrase::generate()?;
            Ok(Opened {
                profile: phrase.profile_key()?,
                recovery: phrase.recovery_secret()?.public_key(),
                previous,
                contacts: vec![Contact {
                    name: "Léo du 3e".into(),
                    address: phrase.profile_key()?.address_secret()?.address(),
                }],
                lost_contacts: Vec::new(),
                kdf_secret: Zeroizing::default(),
            })
        };
        let encoded = |o: &Opened| o.profile.to_encoded().to_string();
        let first = opened(Vec::new())?;
        let first_key = encoded(&first);
        let second = opened(first.to_previous())?;
        let reread = parse(&contents(&second))?;
        // Les nouveaux fichiers utilisent la nouvelle clé, l'ancienne reste disponible.
        assert_eq!(encoded(&reread), encoded(&second));
        assert_eq!(reread.identities().len(), 2);
        let kept: Vec<String> = reread
            .previous
            .iter()
            .map(|k| k.to_encoded().to_string())
            .collect();
        assert_eq!(kept, [first_key]);
        // Le carnet survit, et se cherche sans tenir compte des majuscules ni des espaces.
        let found = reread.contact(" LÉO DU 3E ").map(|c| &c.address);
        assert!(found.is_some() && found == second.contacts.first().map(|c| &c.address));
        assert!(reread.contact("Léo").is_none());
        // Une adresse illisible n'empêche pas d'ouvrir le coffre.
        let old = parse(&format!("{}contact OMA1-ABCD Zoé\n", *contents(&second)))?;
        assert_eq!(
            (old.contacts.len(), old.lost_contacts),
            (1, vec!["Zoé".to_string()])
        );
        Ok(())
    }
}
