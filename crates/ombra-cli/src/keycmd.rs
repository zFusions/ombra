//! Commandes `ombra key ...`.

use std::fs::File;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};

use console::{Term, style};
use ombra_core::{
    Header, Identity, KeyFile, Recipient, RecoveryPublicKey, RecoverySecret, SlotKind,
};
use serde_json::json;
use zeroize::Zeroizing;

use crate::cli::{KdfProfile, KeyCommand};
use crate::config::{self, Config};
use crate::errors::CliError;
use crate::fsops::{AtomicFile, Busy, Interruptible, exists};
use crate::render::{Row, Tone};
use crate::secrets;
use crate::ui::Ui;
use crate::unlock;

pub fn run(ui: &Ui, cmd: &KeyCommand) -> Result<(), CliError> {
    match cmd {
        KeyCommand::New { output } => new_key_file(ui, output),
        KeyCommand::RecoveryInit { force } => {
            let public = recovery_init_flow(ui, *force)?;
            ui.emit_json(&json!({"ok": true, "command": "key recovery-init", "recovery_public_key": public.to_encoded()}));
            Ok(())
        }
        KeyCommand::RecoveryShow => recovery_show(ui),
        KeyCommand::Recover {
            file,
            output,
            recovery_file,
            password_file,
            key_files,
            kdf,
            dry_run,
        } => recover(
            ui,
            &RecoverArgs {
                file,
                output: output.as_deref(),
                recovery_file: recovery_file.as_deref(),
                password_file: password_file.as_deref(),
                key_files,
                kdf: *kdf,
                dry_run: *dry_run,
            },
        ),
        KeyCommand::Passphrase { words, output } => passphrase(ui, *words, output.as_deref()),
    }
}

pub fn write_new_file(path: &Path, contents: &str) -> Result<(), CliError> {
    if exists(path) {
        return Err(CliError::with_hint(
            format!("{} existe déjà", path.display()),
            "choisissez un autre nom avec -o ; ombra ne l'écrase pas",
        ));
    }
    let file = AtomicFile::create(path)?;
    {
        let mut w = file.writer();
        w.write_all(contents.as_bytes())
            .and_then(|()| w.flush())
            .map_err(|e| CliError::io(&format!("écriture de {}", path.display()), &e))?;
    }
    file.commit(false)
}

fn new_key_file(ui: &Ui, output: &Path) -> Result<(), CliError> {
    let key = KeyFile::generate()?;
    write_new_file(output, &key.to_file_contents())?;
    ui.card(
        "Fichier clé créé",
        Tone::Success,
        &[
            Row::kv("Fichier", output.display().to_string()),
            Row::kv("Force", "256 bits aléatoires"),
            Row::kv(
                "Utilisation",
                format!("ombra seal DOSSIER -k {}", output.display()),
            ),
            Row::Blank,
            Row::bullet("Quiconque possède ce fichier peut ouvrir les fichiers chiffrés avec lui."),
            Row::bullet(
                "Conservez-le séparément de vos fichiers chiffrés, avec une copie de secours.",
            ),
        ],
    );
    ui.emit_json(
        &json!({"ok": true, "command": "key new", "key_file": output.display().to_string()}),
    );
    Ok(())
}

/// Crée la clé de récupération : affichage unique, confirmation, puis enregistrement de la partie publique.
pub fn recovery_init_flow(ui: &Ui, force: bool) -> Result<RecoveryPublicKey, CliError> {
    if !ui.interactive() {
        return Err(CliError::usage(
            "la clé de récupération s'affiche une seule fois à l'écran : un terminal est nécessaire",
            "lancez ombra key recovery-init dans un terminal (sans --json ni redirection)",
        ));
    }
    if crate::vault::configured() {
        return Err(CliError::with_hint(
            "votre coffre gère déjà la récupération : vos 12 mots ouvrent tous vos fichiers",
            "pour retrouver l'accès : ombra vault restore",
        ));
    }
    let mut config = Config::load()?;
    if config.recovery_public_key.is_some() {
        if !force {
            return Err(CliError::with_hint(
                "une clé de récupération est déjà configurée",
                "elle reste valable. Pour la remplacer : ombra key recovery-init --force",
            ));
        }
        ui.warn("Les fichiers déjà chiffrés resteront liés à l'ANCIENNE clé de récupération : gardez-la.");
        if !ui.confirm(
            "Créer une nouvelle clé de récupération pour les prochains fichiers ?",
            false,
        )? {
            return Err(CliError::with_hint(
                "opération annulée",
                "la clé actuelle est conservée",
            ));
        }
    }
    let secret = RecoverySecret::generate()?;
    let encoded = secret.to_encoded();
    let groups: Vec<&str> = encoded.split('-').collect();
    let tail = groups
        .iter()
        .rev()
        .take(2)
        .rev()
        .copied()
        .collect::<Vec<_>>()
        .join("-");

    // Deux lignes de 7 groupes : lisible et facile à recopier.
    let mid = groups.len().div_ceil(2);
    let first = Zeroizing::new(groups.get(..mid).unwrap_or_default().join("-") + "-");
    let second = Zeroizing::new(groups.get(mid..).unwrap_or_default().join("-"));
    let shown = ui.show_secret(
        "VOTRE CLÉ DE RÉCUPÉRATION",
        &[
            Row::Strong(first.to_string(), Tone::Accent),
            Row::Strong(second.to_string(), Tone::Accent),
            Row::Blank,
            Row::text("Elle ouvre tous les fichiers chiffrés désormais sur cet ordinateur, même sans mot de passe."),
            Row::Blank,
            Row::bullet("Recopiez-la sur papier et rangez-la en lieu sûr (coffre, proche de confiance)."),
            Row::bullet("Ne la stockez jamais à côté de vos fichiers chiffrés ni dans un fichier non protégé."),
            Row::bullet("Elle ne sera PLUS JAMAIS affichée. Sans elle ni mot de passe, les données sont perdues."),
        ],
    );
    let mut extra = 0;
    loop {
        let typed = Zeroizing::new(ui.input(
            &format!(
                "Pour vérifier, recopiez les 2 derniers groupes ({}-....-....)",
                style("OMR1").dim()
            ),
            None,
        )?);
        extra += 1;
        let norm = typed.trim().to_ascii_uppercase().replace(' ', "-");
        if norm == tail {
            break;
        }
        ui.warn("Ce ne sont pas les bons caractères. Relisez votre copie.");
        extra += 1;
    }
    if !ui.confirm(
        "J'ai noté ma clé de récupération et je la conserve en lieu sûr",
        false,
    )? {
        secrets::clear_screen_lines(shown + extra + 1);
        return Err(CliError::with_hint(
            "clé non enregistrée",
            "relancez ombra key recovery-init quand vous serez prêt",
        ));
    }
    secrets::clear_screen_lines(shown + extra + 1);
    let public = secret.public_key();
    config.recovery_public_key = Some(public.to_encoded());
    let path = config.save()?;
    ui.card(
        "Clé de récupération créée",
        Tone::Success,
        &[
            Row::text("Affichage effacé de l'écran. Les prochains fichiers chiffrés pourront être ouverts avec elle."),
            Row::kv("Enregistré", format!("partie publique seulement, dans {}", path.display())),
        ],
    );
    Ok(public)
}

fn recovery_show(ui: &Ui) -> Result<(), CliError> {
    let config = Config::load()?;
    let Some(public) = config.recovery_key()? else {
        return Err(CliError::with_hint(
            "aucune clé de récupération configurée",
            "créez-la avec ombra key recovery-init",
        ));
    };
    if ui.json {
        ui.emit_json(&json!({"ok": true, "command": "key recovery-show", "recovery_public_key": public.to_encoded(), "config": config::path()?.display().to_string()}));
    } else {
        println!("{}", public.to_encoded());
        ui.detail("Clé PUBLIQUE (non secrète) : elle permet seulement d'ajouter l'accès de secours aux nouveaux fichiers.");
    }
    Ok(())
}

struct RecoverArgs<'a> {
    file: &'a Path,
    output: Option<&'a Path>,
    recovery_file: Option<&'a Path>,
    password_file: Option<&'a Path>,
    key_files: &'a [PathBuf],
    kdf: KdfProfile,
    dry_run: bool,
}

fn recover(ui: &Ui, args: &RecoverArgs<'_>) -> Result<(), CliError> {
    let header = {
        let f = File::open(args.file)
            .map_err(|e| CliError::io(&format!("ouverture de {}", args.file.display()), &e))?;
        Header::read(&mut BufReader::new(f))?
    };
    if !header
        .slots()
        .iter()
        .any(|s| matches!(s.kind(), SlotKind::Recovery | SlotKind::KeyFile))
    {
        return Err(CliError::with_hint(
            "ce fichier n'a pas d'accès de secours (12 mots ou clé de récupération)",
            "il ne peut s'ouvrir qu'avec son mot de passe, ou chez le destinataire",
        ));
    }
    let dest = args.output.unwrap_or(args.file).to_path_buf();
    let in_place = args.output.is_none();
    if !in_place && exists(&dest) {
        return Err(CliError::with_hint(
            format!("{} existe déjà", dest.display()),
            "choisissez un autre nom avec -o",
        ));
    }
    let count = |k: SlotKind| header.slots().iter().filter(|s| s.kind() == k).count();
    let others = count(SlotKind::KeyFile) + count(SlotKind::Address);
    if args.dry_run {
        ui.title("Simulation (--dry-run) : rien ne sera écrit");
        ui.info(&format!(
            "Remplacerait les accès de {} par : nouveau mot de passe + clé de récupération",
            args.file.display()
        ));
        ui.info(&format!("Écrirait {}", dest.display()));
        if others > args.key_files.len() {
            ui.warn("Seuls vos 12 mots et les fichiers clés donnés avec -k seraient conservés en plus du nouveau mot de passe.");
        }
        ui.emit_json(&json!({"ok": true, "command": "key recover", "dry_run": true, "output": dest.display().to_string()}));
        return Ok(());
    }

    let input = match args.recovery_file {
        Some(p) => secrets::load_recovery_file(p)?,
        None => unlock::prompt_recovery(ui)?,
    };
    let mut ids = vec![Identity::Recovery(&input.secret)];
    ids.extend(input.profile.as_ref().map(Identity::KeyFile));
    // Vérifie la clé avant de demander un nouveau mot de passe.
    let spinner = ui.spinner("Vérification de la clé de récupération…");
    let check = header.unlock(&ids);
    spinner.finish_and_clear();
    check?;
    ui.success("Clé de récupération acceptée.");

    let key_files: Vec<KeyFile> = args
        .key_files
        .iter()
        .map(|p| secrets::load_key_file(p))
        .collect::<Result<_, _>>()?;
    let password = match args.password_file {
        Some(p) => {
            let pw = secrets::nfc(&secrets::read_secret_file(p)?);
            secrets::ensure_strong(&pw, secrets::PasswordFor::File)?;
            pw
        }
        None => secrets::prompt_new_password(ui, secrets::PasswordFor::File)?,
    };
    let public = input.secret.public_key();
    let mut recipients = vec![
        Recipient::Password {
            password: password.as_bytes(),
            params: args.kdf.params(),
        },
        // Les 12 mots ouvrent par leur clé symétrique, sans accès X25519.
        match &input.profile {
            Some(profile) => Recipient::KeyFile(profile),
            None => Recipient::Recovery(&public),
        },
    ];
    recipients.extend(key_files.iter().map(Recipient::KeyFile));
    if others > key_files.len() + usize::from(input.profile.is_some()) {
        ui.warn("Les autres accès (fichier clé, adresse) ne sont pas conservés (ajoutez -k pour garder un fichier clé).");
    }
    if header.flags().signed {
        ui.warn("La signature de l'expéditeur sera retirée : ce fichier ne prouvera plus qui l'a envoyé.");
    }
    if in_place
        && !ui.confirm(
            &format!(
                "Mettre à jour les accès de {} ? (le contenu ne change pas)",
                args.file.display()
            ),
            true,
        )?
    {
        return Err(CliError::with_hint(
            "opération annulée",
            "aucun fichier n'a été modifié",
        ));
    }

    let _busy = Busy::start();
    let out = AtomicFile::create(&dest)?;
    let summary = {
        let f = File::open(args.file)
            .map_err(|e| CliError::io(&format!("ouverture de {}", args.file.display()), &e))?;
        let mut input = Interruptible(BufReader::with_capacity(1 << 16, f));
        let mut w = out.writer();
        let pb = ui.progress(None, "Mise à jour");
        let s = ombra_core::rekey(&ids, &recipients, &mut input, &mut w, &mut |n| {
            pb.set_position(n);
        })?;
        w.flush().map_err(|e| CliError::io("écriture", &e))?;
        pb.finish_and_clear();
        s
    };
    out.commit(in_place)?;
    ui.success(&format!(
        "Nouveau mot de passe enregistré : {}",
        dest.display()
    ));
    ui.detail("La clé de contenu est inchangée : une ancienne copie de ce fichier s'ouvre encore avec l'ancien mot de passe.");
    ui.detail("Si l'ancien mot de passe est compromis, déchiffrez puis rechiffrez entièrement (ombra open puis ombra seal).");
    ui.emit_json(&json!({"ok": true, "command": "key recover", "output": dest.display().to_string(), "bytes": summary.plaintext_len}));
    Ok(())
}

fn passphrase(ui: &Ui, words: u8, output: Option<&Path>) -> Result<(), CliError> {
    let phrase = secrets::generate_passphrase(words)?;
    let bits = f64::from(words) * 7776f64.log2();
    if let Some(path) = output {
        let mut contents = Zeroizing::new(phrase.to_string());
        contents.push('\n');
        write_new_file(path, &contents)?;
        ui.success(&format!(
            "Phrase de passe de {words} mots écrite dans {} (≈ {bits:.0} bits).",
            path.display()
        ));
        ui.emit_json(&json!({"ok": true, "command": "key passphrase", "file": path.display().to_string(), "words": words, "entropy_bits": bits.round()}));
        return Ok(());
    }
    if !Term::stderr().is_term() || ui.json {
        return Err(CliError::usage(
            "une phrase de passe ne s'affiche que dans un terminal",
            "utilisez -o FICHIER pour l'écrire dans un fichier",
        ));
    }
    ui.show_secret(
        "Mot de passe généré",
        &[
            Row::Strong(phrase.to_string(), Tone::Accent),
            Row::Blank,
            Row::kv(
                "Force",
                format!("{words} mots parmi 7776 (liste EFF) · ≈ {bits:.0} bits"),
            ),
            Row::note("Notez-le maintenant : il n'est enregistré nulle part."),
        ],
    );
    Ok(())
}
