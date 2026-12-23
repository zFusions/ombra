//! Carnet de contacts : à qui envoyer des fichiers, par son nom.
//!
//! Il vit dans le coffre chiffré et authentifié. Remplacer l'adresse d'un contact, l'attaque qui
//! compte ici, demande donc le mot de passe du coffre.

use std::path::Path;

use ombra_core::{Address, Header, Sender, SlotKind};
use serde_json::json;

use crate::cli::ContactCommand;
use crate::errors::CliError;
use crate::interactive::ask_existing_path;
use crate::render::{Row, Tone};
use crate::secrets;
use crate::ui::{Ui, printable};
use crate::vault::{self, Contact, Opened};

const MAX_NAME: usize = 40;
const HINT: &str =
    "elle commence par OMA1- ; la personne l'obtient avec « Mon adresse » (ou ombra address)";

pub fn looks_like_address(text: &str) -> bool {
    text.trim()
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("OMA1"))
}

pub fn parse_address(text: &str) -> Result<Address, CliError> {
    Address::from_encoded(text)
        .map_err(|e| CliError::usage(format!("adresse ombra invalide : {e}"), HINT))
}

/// Lit un fichier adresse reçu.
pub fn read_file(path: &Path) -> Result<Address, CliError> {
    let text = secrets::read_secret_file_whole(path)?;
    Address::from_file_contents(&text).map_err(|e| {
        CliError::usage(
            format!("{} n'est pas une adresse ombra : {e}", path.display()),
            HINT,
        )
    })
}

/// Adresse sans nom connu : désignée par son empreinte.
pub fn labelled(address: Address) -> (String, Address) {
    (format!("adresse {}", address.fingerprint()), address)
}

pub fn find<'a>(opened: &'a Opened, name: &str) -> Result<&'a Contact, CliError> {
    opened.contact(name).ok_or_else(|| {
        CliError::usage(
            format!("aucun contact nommé « {} »", printable(name)),
            "voir ombra contact list, ou ajoutez-le : ombra contact add NOM ADRESSE",
        )
    })
}

fn check_name(name: &str) -> Result<String, CliError> {
    let name = secrets::nfc(name.trim()).to_string();
    if name.is_empty()
        || name.chars().count() > MAX_NAME
        || printable(&name) != name
        || looks_like_address(&name)
    {
        return Err(CliError::usage(
            "nom de contact invalide",
            format!("{MAX_NAME} caractères au plus, sur une seule ligne"),
        ));
    }
    Ok(name)
}

/// Qui a envoyé ce fichier : lignes à afficher, et valeur JSON. Rien pour un fichier qui n'est
/// ni signé ni chiffré pour une adresse. `vault` : le coffre, s'il a servi à ouvrir le fichier.
pub fn describe_sender(
    header: &Header,
    sender: Option<&Sender>,
    vault: Option<&Opened>,
) -> Result<(Vec<Row>, serde_json::Value), CliError> {
    let Some(sender) = sender else {
        if !header.slots().iter().any(|s| s.kind() == SlotKind::Address) {
            return Ok((Vec::new(), serde_json::Value::Null));
        }
        let text = "non prouvé : n'importe qui a pu envoyer ce fichier";
        return Ok((
            vec![Row::kv_tone("Expéditeur", text, Tone::Warn)],
            json!({"status": "unsigned"}),
        ));
    };
    let fingerprint = sender.fingerprint();
    if let Some(vault) = vault {
        // Un contact d'abord : son nom vient du coffre, jamais du fichier reçu.
        let known = vault
            .contacts
            .iter()
            .find(|c| c.address.sender() == *sender);
        if let Some(c) = known {
            return Ok((
                vec![Row::kv_tone(
                    "Expéditeur",
                    format!("{} · signature vérifiée", c.name),
                    Tone::Success,
                )],
                json!({"status": "contact", "name": c.name, "fingerprint": fingerprint}),
            ));
        }
        let ours = vault.address_secrets()?;
        if ours.iter().any(|s| s.address().sender() == *sender) {
            return Ok((
                vec![Row::kv_tone("Expéditeur", "vous", Tone::Success)],
                json!({"status": "self", "fingerprint": fingerprint}),
            ));
        }
    }
    let text = if vault.is_some() {
        "inconnu : pas dans vos contacts"
    } else {
        "signé, mais vos contacts n'ont pas été consultés"
    };
    Ok((
        vec![
            Row::kv_tone("Expéditeur", text, Tone::Warn),
            Row::kv_tone("Empreinte", fingerprint.clone(), Tone::Accent),
            Row::text("Appelez la personne : son « Mon adresse » doit afficher cette empreinte."),
        ],
        json!({"status": "unknown", "fingerprint": fingerprint}),
    ))
}

/// Enregistre un contact. Une adresse déjà connue n'est jamais remplacée en silence.
fn add(ui: &Ui, opened: &Opened, name: &str, address: Address) -> Result<String, CliError> {
    let name = check_name(name)?;
    let fingerprint = address.fingerprint();
    if let Some(known) = opened.contact(&name) {
        if known.address == address {
            ui.success(&format!("{} est déjà dans vos contacts.", known.name));
            return Ok(known.name.clone());
        }
        return Err(CliError::with_hint(
            format!("{} a déjà une autre adresse", known.name),
            "vérifiez avec cette personne, de vive voix, que son adresse a changé ; puis supprimez le contact et ajoutez-le de nouveau",
        ));
    }
    ui.card(
        "Nouveau contact",
        Tone::Accent,
        &[
            Row::kv("Nom", name.clone()),
            Row::kv_tone("Empreinte", fingerprint.clone(), Tone::Accent),
            Row::Blank,
            Row::text(
                "Appelez cette personne : son « Mon adresse » doit afficher la même empreinte.",
            ),
        ],
    );
    if !ui.confirm(&format!("Enregistrer {name} ?"), true)? {
        return Err(CliError::with_hint(
            "contact non enregistré",
            "rien n'a changé",
        ));
    }
    let mut contacts = opened.contacts.clone();
    contacts.push(Contact {
        name: name.clone(),
        address,
    });
    contacts.sort_by_key(|c| c.name.to_lowercase());
    vault::save_contacts(ui, opened, contacts)?;
    ui.success(&format!("{name} est dans vos contacts."));
    Ok(name)
}

fn remove(ui: &Ui, opened: &Opened, name: &str) -> Result<(), CliError> {
    let name = &find(opened, name)?.name;
    if !ui.confirm(&format!("Supprimer {name} de vos contacts ?"), false)? {
        ui.info("Rien n'a changé.");
        return Ok(());
    }
    let mut contacts = opened.contacts.clone();
    contacts.retain(|c| c.name != *name);
    vault::save_contacts(ui, opened, contacts)?;
    ui.success(&format!("{name} supprimé."));
    Ok(())
}

/// `ombra contact ...`.
pub fn run(ui: &Ui, cmd: &ContactCommand) -> Result<(), CliError> {
    match cmd {
        ContactCommand::Add {
            name,
            address,
            vault_password_file,
        } => {
            let address = if looks_like_address(address) {
                parse_address(address)?
            } else {
                read_file(Path::new(address))?
            };
            let fingerprint = address.fingerprint();
            let opened = vault::unlock(ui, vault_password_file.as_deref())?;
            let name = add(ui, &opened, name, address)?;
            ui.emit_json(&json!({"ok": true, "command": "contact add", "name": name, "fingerprint": fingerprint}));
        }
        ContactCommand::List {
            vault_password_file,
        } => {
            let opened = vault::unlock(ui, vault_password_file.as_deref())?;
            let rows: Vec<Row> = opened
                .contacts
                .iter()
                .map(|c| Row::bullet(format!("{}  {}", c.address.fingerprint(), c.name)))
                .collect();
            if rows.is_empty() {
                ui.info("Aucun contact. Ajoutez-en un : ombra contact add NOM ADRESSE");
            } else {
                ui.card("Mes contacts", Tone::Accent, &rows);
            }
            let list: Vec<_> = opened
                .contacts
                .iter()
                .map(|c| json!({"name": c.name, "fingerprint": c.address.fingerprint()}))
                .collect();
            ui.emit_json(&json!({"ok": true, "command": "contact list", "contacts": list}));
        }
        ContactCommand::Remove {
            name,
            vault_password_file,
        } => {
            let opened = vault::unlock(ui, vault_password_file.as_deref())?;
            remove(ui, &opened, name)?;
            ui.emit_json(&json!({"ok": true, "command": "contact remove"}));
        }
    }
    Ok(())
}

/// Demande l'adresse d'une personne : fichier glissé ou texte collé (3 essais). Le texte est
/// masqué : ses 2000 caractères rempliraient l'écran.
fn ask_address(ui: &Ui) -> Result<Address, CliError> {
    let forms = [
        "Un fichier          reçu de cette personne",
        "Un texte à coller   commence par OMA1-",
    ];
    let Some(form) = ui.select("Son adresse", &forms, 0)? else {
        return Err(CliError::interrupted());
    };
    let mut tries = 1;
    loop {
        let result = if form == 0 {
            read_file(&ask_existing_path(
                ui,
                "Son fichier adresse (glissez-le ici)",
            )?)
        } else {
            parse_address(&ui.secret("Collez son adresse (saisie masquée)", None)?)
        };
        match result {
            Err(e) if tries < 3 => ui.warn(&e.message),
            other => return other,
        }
        tries += 1;
    }
}

fn ask_and_add(ui: &Ui, opened: &Opened) -> Result<String, CliError> {
    let address = ask_address(ui)?;
    let name = ui.input("Son nom", None)?;
    add(ui, opened, &name, address)
}

/// Choix du destinataire, pour `--to` : un contact, ou une adresse sans coffre pour la garder.
pub fn pick(ui: &Ui) -> Result<String, CliError> {
    if !vault::exists() {
        let address = ask_address(ui)?;
        ui.info(&format!("Empreinte : {}", address.fingerprint()));
        return Ok(address.to_encoded());
    }
    let opened = vault::unlock(ui, None)?;
    if opened.contacts.is_empty() {
        return ask_and_add(ui, &opened);
    }
    let mut names: Vec<&str> = opened.contacts.iter().map(|c| c.name.as_str()).collect();
    names.push("+ Quelqu'un d'autre");
    match ui.select("À qui ?", &names, 0)? {
        Some(i) => match opened.contacts.get(i) {
            Some(c) => Ok(c.name.clone()),
            None => ask_and_add(ui, &opened),
        },
        None => Err(CliError::interrupted()),
    }
}

/// Menu « Mes contacts ».
pub fn menu(ui: &Ui) -> Result<(), CliError> {
    let opened = vault::unlock(ui, None)?;
    let mut names: Vec<&str> = vec!["+ Ajouter une personne"];
    names.extend(opened.contacts.iter().map(|c| c.name.as_str()));
    match ui.select("Mes contacts", &names, 0)? {
        None => Ok(()),
        Some(0) => ask_and_add(ui, &opened).map(|_| ()),
        Some(i) => {
            let Some(c) = opened.contacts.get(i - 1) else {
                return Ok(());
            };
            ui.info(&format!("Empreinte : {}", c.address.fingerprint()));
            remove(ui, &opened, &c.name)
        }
    }
}
