//! Commandes principales : seal, open, info, verify.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use ombra_core::{Flags, Header, Identity, KeyFile, Recipient, SealOptions, SlotKind};

use serde_json::json;

use crate::archive;
use crate::cli::{InfoArgs, OpenArgs, SealArgs, VerifyArgs};
use crate::config::Config;
use crate::errors::{CliError, exit};
use crate::fsops::{self, AtomicFile, Busy, Interruptible, exists};
use crate::keycmd;
use crate::render::{Row, Tone};
use crate::secrets::{self, Secret};
use crate::ui::Ui;
use crate::unlock;
use crate::vault;

const EXT: &str = "ombra";

fn methods_label(methods: &[&str]) -> String {
    methods
        .iter()
        .map(|m| match *m {
            "password" => "mot de passe",
            "recovery" => "clé de récupération",
            "vault" => "votre coffre",
            _ => "fichier clé",
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn content_label(files: u64, dirs: u64, bytes: u64) -> String {
    let plural = |n: u64, one: &str, many: &str| format!("{n} {}", if n > 1 { many } else { one });
    format!(
        "{} · {} · {}",
        plural(files, "fichier", "fichiers"),
        plural(dirs, "dossier", "dossiers"),
        crate::ui::bytes(bytes)
    )
}

fn is_dash(p: &Path) -> bool {
    p.as_os_str() == "-"
}

fn open_input(path: &Path) -> Result<Box<dyn Read>, CliError> {
    if is_dash(path) {
        return Ok(Box::new(Interruptible(io::stdin().lock())));
    }
    let f = File::open(path)
        .map_err(|e| CliError::io(&format!("ouverture de {}", path.display()), &e))?;
    Ok(Box::new(Interruptible(BufReader::with_capacity(
        1 << 16,
        f,
    ))))
}

fn refuse_terminal_stdout(ui: &Ui) -> Result<(), CliError> {
    if io::stdout().is_terminal() {
        return Err(CliError::usage(
            "refus d'écrire des données binaires dans le terminal",
            "redirigez la sortie (> fichier) ou utilisez -o FICHIER",
        ));
    }
    if ui.json {
        return Err(CliError::usage(
            "--json est incompatible avec -o -",
            "écrivez dans un fichier avec -o",
        ));
    }
    Ok(())
}

/// Nom aléatoire (16 caractères base32, 80 bits) dans le dossier de `path`.
fn hidden_sealed_name(path: &Path) -> Result<PathBuf, CliError> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| CliError::with_hint("aléa système indisponible", "relancez ombra doctor"))?;
    let name: String = bytes
        .iter()
        .filter_map(|b| ALPHABET.get(usize::from(b % 32)).copied().map(char::from))
        .collect();
    let abs = path
        .canonicalize()
        .map_err(|e| CliError::io(&format!("accès à {}", path.display()), &e))?;
    let dir = abs.parent().map_or_else(PathBuf::new, Path::to_path_buf);
    Ok(dir.join(format!("{name}.{EXT}")))
}

fn default_sealed_name(path: &Path) -> Result<PathBuf, CliError> {
    let abs = path
        .canonicalize()
        .map_err(|e| CliError::io(&format!("accès à {}", path.display()), &e))?;
    let name = abs.file_name().ok_or_else(|| {
        CliError::usage("nom de sortie impossible à déduire", "indiquez-le avec -o")
    })?;
    let mut out = name.to_os_string();
    out.push(".");
    out.push(EXT);
    // Conserve la forme relative quand c'est possible, pour des messages lisibles.
    Ok(match path.parent() {
        Some(p) if !p.as_os_str().is_empty() && path.file_name().is_some() => p.join(out),
        _ if path.file_name().is_some() => PathBuf::from(out),
        _ => abs.with_file_name(out),
    })
}

fn kind_name(kind: SlotKind) -> &'static str {
    match kind {
        SlotKind::Password => "password",
        SlotKind::Recovery => "recovery",
        SlotKind::KeyFile => "keyfile",
    }
}

fn kind_label(kind: SlotKind) -> &'static str {
    match kind {
        SlotKind::Password => "mot de passe",
        SlotKind::Recovery => "secours (12 mots)",
        SlotKind::KeyFile => "coffre ou fichier clé",
    }
}

fn join_thread<T>(
    h: std::thread::JoinHandle<io::Result<T>>,
    what: &str,
) -> Result<io::Result<T>, CliError> {
    h.join().map_err(|_| {
        CliError::with_hint(
            format!("erreur interne pendant {what}"),
            "signalez ce bug sur le dépôt GitHub d'ombra",
        )
    })
}

// ------------------------------------------------------------------ seal

pub fn seal(ui: &Ui, args: &SealArgs) -> Result<(), CliError> {
    ui.header("Chiffrement");
    let from_stdin = is_dash(&args.path);
    let plan = if from_stdin {
        None
    } else {
        Some(archive::plan(&args.path)?)
    };
    let output = match (&args.output, from_stdin) {
        (Some(o), _) => o.clone(),
        (None, false) if args.hide_name => hidden_sealed_name(&args.path)?,
        (None, false) => default_sealed_name(&args.path)?,
        (None, true) => {
            return Err(CliError::usage(
                "un fichier de sortie est requis avec l'entrée standard",
                "ajoutez -o FICHIER.ombra (ou -o - pour la sortie standard)",
            ));
        }
    };
    let to_stdout = is_dash(&output);
    if to_stdout {
        refuse_terminal_stdout(ui)?;
        if args.delete_original {
            return Err(CliError::usage(
                "--delete-original exige un fichier de sortie",
                "utilisez -o FICHIER.ombra",
            ));
        }
    } else if exists(&output) && !args.force {
        return Err(CliError::new(
            "exists",
            exit::GENERIC,
            format!("{} existe déjà", output.display()),
            Some("choisissez un autre nom avec -o, ou ajoutez --force pour le remplacer".into()),
        ));
    }
    if args.delete_original && from_stdin {
        return Err(CliError::usage(
            "--delete-original est impossible avec l'entrée standard",
            "retirez cette option",
        ));
    }

    let config = Config::load()?;
    let mut recovery = if args.no_recovery {
        None
    } else {
        config.recovery_key()?
    };
    let mut key_files: Vec<KeyFile> = args
        .key_files
        .iter()
        .map(|p| secrets::load_key_file(p))
        .collect::<Result<_, _>>()?;
    // Sans option d'accès explicite, le coffre personnel protège le fichier.
    let use_vault = !args.no_vault
        && args.password_file.is_none()
        && !args.no_password
        && key_files.is_empty()
        && vault::exists();
    // Avec un coffre, config.toml n'est jamais une source de clé de récupération (il pourrait
    // être falsifié) : en mode coffre elle vient du coffre, en partage il n'y en a pas.
    let has_vault = vault::exists();
    if has_vault {
        recovery = None;
    }

    if args.dry_run {
        return seal_dry_run(
            ui,
            args,
            plan.as_ref(),
            &output,
            recovery.is_some() || (use_vault && !args.no_recovery),
            key_files.len(),
            use_vault,
        );
    }

    ui.card(
        "À chiffrer",
        Tone::Accent,
        &[
            Row::kv(
                "Source",
                if from_stdin {
                    "entrée standard".to_string()
                } else {
                    args.path.display().to_string()
                },
            ),
            Row::kv(
                "Contenu",
                plan.as_ref().map_or_else(
                    || "flux de données".to_string(),
                    |p| content_label(p.files, p.dirs, p.bytes),
                ),
            ),
            Row::kv(
                "Destination",
                if to_stdout {
                    "sortie standard".to_string()
                } else {
                    output.display().to_string()
                },
            ),
            Row::kv(
                "Protection",
                format!(
                    "{}{}",
                    if use_vault {
                        "votre coffre".to_string()
                    } else if has_vault && args.key_files.is_empty() && !args.no_password {
                        "mot de passe du fichier (pour le partager)".to_string()
                    } else {
                        format!("mot de passe · Argon2id {}", args.kdf.label())
                    },
                    if args.compress {
                        " · compression zstd"
                    } else {
                        ""
                    }
                ),
            ),
        ],
    );

    if recovery.is_none() && !args.no_recovery && !has_vault && ui.interactive() {
        ui.warn("Aucune clé de récupération n'est configurée sur cet ordinateur.");
        ui.detail("Elle permet de récupérer vos fichiers si vous oubliez le mot de passe.");
        if ui.confirm(
            "Créer votre clé de récupération maintenant ? (recommandé)",
            true,
        )? {
            recovery = Some(keycmd::recovery_init_flow(ui, false)?);
        }
    }

    let password: Option<Secret> = if use_vault {
        let opened = vault::unlock(ui, args.vault_password_file.as_deref())?;
        // La clé de récupération vient du coffre authentifié, jamais de config.toml.
        if !args.no_recovery {
            recovery = Some(opened.recovery);
        }
        key_files.push(opened.profile);
        None
    } else if let Some(pf) = &args.password_file {
        let p = secrets::nfc(&secrets::read_secret_file(pf)?);
        secrets::ensure_strong(&p, secrets::PasswordFor::File)?;
        Some(p)
    } else if args.no_password || !key_files.is_empty() {
        None
    } else if ui.interactive() {
        Some(secrets::prompt_new_password(
            ui,
            secrets::PasswordFor::File,
        )?)
    } else {
        return Err(CliError::usage(
            "mot de passe requis en mode non interactif",
            "utilisez --password-file FICHIER, ou -k FICHIER_CLÉ --no-password",
        ));
    };

    let params = args.kdf.params();
    let mut recipients: Vec<Recipient<'_>> = Vec::new();
    if let Some(p) = &password {
        recipients.push(Recipient::Password {
            password: p.as_bytes(),
            params,
        });
    }
    recipients.extend(key_files.iter().map(Recipient::KeyFile));
    if recipients.is_empty() {
        return Err(CliError::usage(
            "aucune méthode d'accès : le fichier serait impossible à ouvrir",
            "retirez --no-password ou ajoutez -k FICHIER_CLÉ",
        ));
    }
    if let Some(r) = &recovery {
        recipients.push(Recipient::Recovery(r));
    } else if !args.no_recovery && !has_vault {
        ui.warn("Sans clé de récupération, un mot de passe ou fichier clé perdu signifie des données perdues définitivement.");
    }

    if exists(&output)
        && args.force
        && !to_stdout
        && !ui.confirm(&format!("Remplacer {} ?", output.display()), false)?
    {
        return Err(CliError::with_hint(
            "opération annulée",
            "aucun fichier n'a été modifié",
        ));
    }

    let opts = SealOptions {
        chunk_log2: args.chunk_log2,
        flags: Flags {
            archive: plan.is_some(),
            compressed: args.compress,
        },
    };
    let total = plan.as_ref().map(|p| p.bytes);
    let _busy = Busy::start();
    let pb = ui.progress(total, "Chiffrement");
    let mut on_progress = |n: u64| pb.set_position(n);

    let run = |w: &mut dyn Write,
               on_progress: &mut dyn FnMut(u64)|
     -> Result<ombra_core::SealSummary, CliError> {
        match &plan {
            Some(p) => {
                let (reader, handle) = archive::spawn_builder(p.clone(), args.compress)?;
                let sealed = ombra_core::seal(
                    opts,
                    &recipients,
                    &mut Interruptible(reader),
                    w,
                    on_progress,
                );
                // L'archive est vérifiée en premier : un échec de lecture invaliderait le résultat.
                join_thread(handle, "la lecture des fichiers")?
                    .map_err(|e| CliError::io("lecture des fichiers à chiffrer", &e))?;
                sealed.map_err(CliError::core)
            }
            None => ombra_core::seal(
                opts,
                &recipients,
                &mut Interruptible(io::stdin().lock()),
                w,
                on_progress,
            )
            .map_err(CliError::core),
        }
    };

    let summary = if to_stdout {
        let mut w = BufWriter::new(io::stdout().lock());
        let s = run(&mut w, &mut on_progress)?;
        w.flush()
            .map_err(|e| CliError::io("écriture sur la sortie standard", &e))?;
        s
    } else {
        let file = AtomicFile::create(&output)?;
        let s = {
            let mut w = file.writer();
            let s = run(&mut w, &mut on_progress)?;
            w.flush()
                .map_err(|e| CliError::io("écriture du fichier chiffré", &e))?;
            s
        };
        file.commit(args.force)?;
        s
    };
    pb.finish_and_clear();

    let methods: Vec<&str> = recipients
        .iter()
        .map(|r| match r {
            Recipient::Password { .. } => "password",
            Recipient::Recovery(_) => "recovery",
            Recipient::KeyFile(_) if use_vault => "vault",
            Recipient::KeyFile(_) => "keyfile",
        })
        .collect();
    let skipped: Vec<String> = plan
        .as_ref()
        .map(|p| p.skipped.iter().map(|s| s.display().to_string()).collect())
        .unwrap_or_default();

    let mut rows = vec![
        Row::kv(
            "Fichier",
            if to_stdout {
                "sortie standard".to_string()
            } else {
                output.display().to_string()
            },
        ),
        Row::kv("Taille", crate::ui::bytes(summary.sealed_len)),
    ];
    if let Some(p) = &plan {
        rows.push(Row::kv("Contenu", content_label(p.files, p.dirs, p.bytes)));
    }
    rows.push(Row::kv_tone(
        "Accès",
        if use_vault && recovery.is_some() {
            "votre coffre · vos 12 mots".to_string()
        } else {
            methods_label(&methods)
        },
        Tone::Accent,
    ));
    rows.push(Row::kv(
        "Chiffrement",
        "XChaCha20-Poly1305 · noms et dates inclus",
    ));
    rows.push(Row::Blank);
    rows.push(Row::note(
        "Gardez une copie de sauvegarde : un fichier endommagé est refusé, pas réparé.",
    ));
    ui.card("Chiffré", Tone::Success, &rows);
    for s in &skipped {
        ui.warn(&format!("Ignoré (lien ou fichier spécial) : {s}"));
    }

    let mut deleted = false;
    if let (true, Some(p)) = (args.delete_original, &plan) {
        deleted = delete_original(ui, &args.path, p, &output, password.as_ref(), &key_files)?;
    }

    ui.emit_json(&json!({
        "ok": true,
        "command": "seal",
        "output": if to_stdout { None } else { Some(output.display().to_string()) },
        "plaintext_bytes": summary.plaintext_len,
        "sealed_bytes": summary.sealed_len,
        "files": plan.as_ref().map(|p| p.files),
        "dirs": plan.as_ref().map(|p| p.dirs),
        "methods": methods,
        "skipped": skipped,
        "original_deleted": deleted,
    }));
    Ok(())
}

fn seal_dry_run(
    ui: &Ui,
    args: &SealArgs,
    plan: Option<&archive::Plan>,
    output: &Path,
    recovery: bool,
    key_files: usize,
    use_vault: bool,
) -> Result<(), CliError> {
    let access = if use_vault {
        format!(
            "votre coffre{}",
            if recovery { " + vos 12 mots" } else { "" }
        )
    } else {
        format!(
            "{}{}{}",
            if args.no_password && args.password_file.is_none() {
                ""
            } else {
                "mot de passe "
            },
            if key_files > 0 {
                format!("+ {key_files} fichier(s) clé ")
            } else {
                String::new()
            },
            if recovery {
                "+ clé de récupération"
            } else {
                "(pas de clé de récupération)"
            }
        )
    };
    ui.card(
        "Simulation (--dry-run) : rien ne sera écrit",
        Tone::Muted,
        &[
            Row::kv(
                "Chiffrerait",
                match plan {
                    Some(p) => format!(
                        "{} ({})",
                        args.path.display(),
                        content_label(p.files, p.dirs, p.bytes)
                    ),
                    None => "l'entrée standard".to_string(),
                },
            ),
            Row::kv("Vers", output.display().to_string()),
            Row::kv("Accès", access),
        ],
    );
    if args.delete_original {
        ui.warn(&format!(
            "Supprimerait ensuite l'original {} après vérification",
            args.path.display()
        ));
    }
    ui.emit_json(&json!({
        "ok": true, "command": "seal", "dry_run": true,
        "output": output.display().to_string(),
        "files": plan.map(|p| p.files), "dirs": plan.map(|p| p.dirs), "bytes": plan.map(|p| p.bytes),
        "recovery": recovery, "delete_original": args.delete_original,
    }));
    Ok(())
}

/// Relit intégralement le fichier produit, puis supprime l'original après confirmation.
fn delete_original(
    ui: &Ui,
    original: &Path,
    plan: &archive::Plan,
    sealed: &Path,
    password: Option<&Secret>,
    key_files: &[KeyFile],
) -> Result<bool, CliError> {
    let mut ids: Vec<Identity<'_>> = key_files.iter().map(Identity::KeyFile).collect();
    if let Some(p) = password {
        ids.push(Identity::Password(p.as_bytes()));
    }
    if ids.is_empty() {
        return Err(CliError::with_hint(
            "aucune clé disponible pour vérifier le fichier chiffré",
            "l'original n'a PAS été supprimé",
        ));
    }
    if !plan.skipped.is_empty() {
        return Err(CliError::with_hint(
            "l'original contient des liens ou fichiers spéciaux non chiffrés",
            "l'original n'a PAS été supprimé ; supprimez-le vous-même après vérification",
        ));
    }
    let not_deleted = |why: String| {
        CliError::with_hint(
            format!("vérification du fichier chiffré impossible ({why})"),
            "l'original n'a PAS été supprimé",
        )
    };
    let spinner = ui.spinner("Vérification complète du fichier chiffré avant suppression…");
    let mut input = open_input(sealed)?;
    let header = Header::read(&mut input).map_err(|e| not_deleted(e.to_string()))?;
    let key = header
        .unlock(&ids)
        .map_err(|e| not_deleted(e.to_string()))?;
    // Déchiffre et relit l'archive entière, sans rien écrire, pour en dresser l'inventaire.
    let (reader, writer) = io::pipe().map_err(|e| CliError::io("création d'un tube", &e))?;
    let inventory_thread = archive::spawn_lister(reader, header.flags().compressed);
    let decrypted = {
        let mut w = BufWriter::with_capacity(1 << 16, writer);
        let r = header.decrypt_payload(&key, &mut input, &mut w, &mut |_| {});
        let f = w.flush();
        r.map_err(|e| e.to_string())
            .and_then(|_| f.map_err(|e| e.to_string()))
    };
    let inventory = join_thread(inventory_thread, "la vérification")?;
    spinner.finish_and_clear();
    decrypted.map_err(not_deleted)?;
    let listed = inventory.map_err(|e| not_deleted(e.to_string()))?;
    // L'original ne doit pas avoir changé depuis le chiffrement.
    let now = archive::plan(original)?;
    if listed != plan.listing() || now.listing() != listed || !now.skipped.is_empty() {
        return Err(not_deleted(
            "le contenu chiffré ne correspond pas exactement à l'original, qui a peut-être changé"
                .into(),
        ));
    }
    ui.success(&format!(
        "Fichier chiffré vérifié : {} fichier(s), {} dossier(s), {} identiques à l'original.",
        listed.files,
        listed.dirs,
        crate::ui::bytes(listed.bytes)
    ));
    ui.warn("Suppression simple : sur SSD, clé USB ou disque journalisé, les données d'origine peuvent rester récupérables.");
    ui.detail("Pour une vraie protection, chiffrez le disque entier (BitLocker, FileVault, LUKS).");
    let what = if plan.is_dir() {
        format!("le dossier {} et tout son contenu", original.display())
    } else {
        original.display().to_string()
    };
    if !ui.confirm(&format!("Supprimer définitivement {what} ?"), false)? {
        ui.info("Original conservé.");
        return Ok(false);
    }
    let res = if plan.is_dir() {
        fs::remove_dir_all(original)
    } else {
        fs::remove_file(original)
    };
    res.map_err(|e| CliError::io(&format!("suppression de {}", original.display()), &e))?;
    ui.success(&format!("Original supprimé : {}", original.display()));
    Ok(true)
}

// ------------------------------------------------------------------ open

pub fn open(ui: &Ui, args: &OpenArgs) -> Result<(), CliError> {
    ui.header("Déchiffrement");
    let mut input = open_input(&args.file)?;
    let header = Header::read(&mut input)?;
    if header.flags().archive {
        open_archive(ui, args, &header, input)
    } else {
        open_raw(ui, args, &header, input)
    }
}

fn open_archive(
    ui: &Ui,
    args: &OpenArgs,
    header: &Header,
    mut input: Box<dyn Read>,
) -> Result<(), CliError> {
    let dest = args.output.clone().unwrap_or_else(|| PathBuf::from("."));
    if is_dash(&dest) {
        return Err(CliError::usage(
            "ce fichier contient une archive (fichiers ou dossier) : il se restaure dans un dossier",
            "utilisez -o DOSSIER",
        ));
    }
    if args.dry_run {
        ui.title("Simulation (--dry-run) : rien ne sera déchiffré ni écrit");
        ui.info(&format!("Restaurerait le contenu dans {}", dest.display()));
        ui.emit_json(&json!({"ok": true, "command": "open", "dry_run": true, "destination": dest.display().to_string()}));
        return Ok(());
    }
    let key = unlock::unlock(ui, header, &args.unlock)?;
    fs::create_dir_all(&dest)
        .map_err(|e| CliError::io(&format!("création de {}", dest.display()), &e))?;

    let _busy = Busy::start();
    let tmp = tempfile::Builder::new()
        .prefix(".ombra-")
        .tempdir_in(&dest)
        .map_err(|e| {
            CliError::io(
                &format!("création d'un dossier temporaire dans {}", dest.display()),
                &e,
            )
        })?;
    let (reader, writer) = io::pipe().map_err(|e| CliError::io("création d'un tube", &e))?;
    let handle =
        archive::spawn_extractor(reader, header.flags().compressed, tmp.path().to_path_buf());

    let pb = ui.progress(None, "Déchiffrement");
    let decrypted = {
        let mut w = BufWriter::with_capacity(1 << 16, writer);
        let r = header.decrypt_payload(&key, &mut input, &mut w, &mut |n| pb.set_position(n));
        let f = w.flush();
        r.and_then(|n| f.map(|()| n).map_err(Into::into))
    };
    let extracted = join_thread(handle, "l'extraction")?;
    pb.finish_and_clear();

    let report = match (decrypted, extracted) {
        (Ok(_), Ok(rep)) => rep,
        (Err(ombra_core::Error::Io(e)), Err(x)) if e.kind() == io::ErrorKind::BrokenPipe => {
            return Err(unsafe_archive(&x));
        }
        (Err(e), _) => return Err(e.into()),
        (Ok(_), Err(x)) => return Err(unsafe_archive(&x)),
    };

    let conflicts: Vec<String> = report
        .top_level
        .iter()
        .filter(|n| exists(&dest.join(n)))
        .map(|n| n.to_string_lossy().into_owned())
        .collect();
    if !conflicts.is_empty() {
        return Err(CliError::new(
            "exists",
            exit::GENERIC,
            format!(
                "déjà présent dans {} : {}",
                dest.display(),
                conflicts.join(", ")
            ),
            Some(
                "rien n'a été écrit. Choisissez un autre dossier avec -o, ou déplacez l'existant"
                    .into(),
            ),
        ));
    }
    let mut placed: Vec<&std::ffi::OsString> = Vec::new();
    for name in &report.top_level {
        if let Err(e) = fsops::move_no_clobber(&tmp.path().join(name), &dest.join(name)) {
            // Tout ou rien : ce qui a déjà été placé retourne dans le dossier temporaire,
            // supprimé ensuite avec lui.
            for done in placed {
                let _ = fs::rename(dest.join(done), tmp.path().join(done));
            }
            return Err(CliError::io(
                &format!("placement de {}", name.to_string_lossy()),
                &e,
            ));
        }
        placed.push(name);
    }
    tmp.close()
        .map_err(|e| CliError::io("nettoyage du dossier temporaire", &e))?;

    let names: Vec<String> = report
        .top_level
        .iter()
        .map(|n| n.to_string_lossy().into_owned())
        .collect();
    let mut rows = vec![
        Row::kv("Destination", dest.display().to_string()),
        Row::kv(
            "Contenu",
            format!("{} fichier(s) · {} dossier(s)", report.files, report.dirs),
        ),
    ];
    for (i, n) in names.iter().enumerate() {
        if i == 5 {
            rows.push(Row::bullet(format!("… et {} autre(s)", names.len() - 5)));
            break;
        }
        rows.push(Row::bullet(dest.join(n).display().to_string()));
    }
    rows.push(Row::Blank);
    rows.push(Row::note(
        "Chaque bloc a été authentifié : le contenu est exactement celui qui a été chiffré.",
    ));
    ui.card("Déchiffré et vérifié", Tone::Success, &rows);
    ui.emit_json(&json!({
        "ok": true, "command": "open", "destination": dest.display().to_string(),
        "entries": names, "files": report.files, "dirs": report.dirs,
    }));
    Ok(())
}

fn unsafe_archive(err: &io::Error) -> CliError {
    if crate::fsops::interrupted() {
        return CliError::interrupted();
    }
    CliError::new(
        "unsafe_archive",
        exit::INTEGRITY,
        format!("{err}"),
        Some("aucun fichier n'a été écrit dans le dossier de destination".into()),
    )
}

fn open_raw(
    ui: &Ui,
    args: &OpenArgs,
    header: &Header,
    mut input: Box<dyn Read>,
) -> Result<(), CliError> {
    let output = match &args.output {
        Some(o) => o.clone(),
        None => {
            let stem = (!is_dash(&args.file))
                .then(|| args.file.file_name())
                .flatten()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".ombra"))
                .filter(|s| !s.is_empty());
            match stem {
                Some(s) => args.file.with_file_name(s),
                None => {
                    return Err(CliError::usage(
                        "nom de sortie impossible à déduire",
                        "indiquez-le avec -o FICHIER",
                    ));
                }
            }
        }
    };
    let to_stdout = is_dash(&output);
    if to_stdout {
        refuse_terminal_stdout(ui)?;
    } else if exists(&output) && !args.force {
        return Err(CliError::new(
            "exists",
            exit::GENERIC,
            format!("{} existe déjà", output.display()),
            Some("choisissez un autre nom avec -o, ou ajoutez --force pour le remplacer".into()),
        ));
    }
    if args.dry_run {
        ui.title("Simulation (--dry-run) : rien ne sera déchiffré ni écrit");
        ui.info(&format!("Écrirait le contenu dans {}", output.display()));
        ui.emit_json(&json!({"ok": true, "command": "open", "dry_run": true, "output": output.display().to_string()}));
        return Ok(());
    }
    let key = unlock::unlock(ui, header, &args.unlock)?;
    if exists(&output)
        && args.force
        && !to_stdout
        && !ui.confirm(&format!("Remplacer {} ?", output.display()), false)?
    {
        return Err(CliError::with_hint(
            "opération annulée",
            "aucun fichier n'a été modifié",
        ));
    }
    let _busy = Busy::start();
    let pb = ui.progress(None, "Déchiffrement");
    let n = if to_stdout {
        // Les données partent au fil de l'eau : l'appelant doit vérifier le code de sortie.
        let mut w = BufWriter::new(io::stdout().lock());
        header.decrypt_payload(&key, &mut input, &mut w, &mut |n| pb.set_position(n))?
    } else {
        let file = AtomicFile::create(&output)?;
        let n = {
            let mut w = file.writer();
            let n =
                header.decrypt_payload(&key, &mut input, &mut w, &mut |n| pb.set_position(n))?;
            w.flush().map_err(|e| CliError::io("écriture", &e))?;
            n
        };
        drop(input);
        file.commit(args.force)?;
        n
    };
    pb.finish_and_clear();
    if !to_stdout {
        ui.card(
            "Déchiffré et vérifié",
            Tone::Success,
            &[
                Row::kv("Fichier", output.display().to_string()),
                Row::kv("Taille", crate::ui::bytes(n)),
                Row::Blank,
                Row::note("Chaque bloc a été authentifié : le contenu est intact."),
            ],
        );
    }
    ui.emit_json(&json!({"ok": true, "command": "open", "output": if to_stdout { None } else { Some(output.display().to_string()) }, "bytes": n}));
    Ok(())
}

// ------------------------------------------------------------------ info

pub fn info(ui: &Ui, args: &InfoArgs) -> Result<(), CliError> {
    let meta = fs::metadata(&args.file)
        .map_err(|e| CliError::io(&format!("accès à {}", args.file.display()), &e))?;
    let mut input = open_input(&args.file)?;
    let header = Header::read(&mut input)?;
    let file_len = meta.len();
    let hlen = u64::try_from(header.encoded_len()).unwrap_or(u64::MAX);
    let ct_chunk = u64::try_from(header.chunk_size()).unwrap_or(u64::MAX) + 16;
    let payload = file_len.saturating_sub(hlen + 32);
    let chunks = payload.div_ceil(ct_chunk).max(1);
    let content = payload.saturating_sub(chunks * 16);

    let slots: Vec<serde_json::Value> = header
        .slots()
        .iter()
        .map(|s| match s {
            ombra_core::Slot::Password { params, .. } => json!({
                "type": "password",
                "kdf": "argon2id",
                "memory_kib": params.memory_kib(),
                "iterations": params.iterations(),
                "parallelism": params.parallelism(),
            }),
            other => json!({"type": kind_name(other.kind())}),
        })
        .collect();

    ui.header("Informations");
    let mut rows = vec![
        Row::kv(
            "Format",
            format!(
                "ombra v{} · XChaCha20-Poly1305 (STREAM) · Argon2id · X25519",
                header.version()
            ),
        ),
        Row::kv(
            "Taille",
            format!(
                "{} · contenu chiffré ≈ {}",
                crate::ui::bytes(file_len),
                crate::ui::bytes(content)
            ),
        ),
        Row::kv(
            "Contenu",
            format!(
                "{}{}",
                if header.flags().archive {
                    "fichiers ou dossier (noms chiffrés)"
                } else {
                    "flux brut"
                },
                if header.flags().compressed {
                    ", compressé"
                } else {
                    ""
                }
            ),
        ),
        Row::kv(
            "Blocs",
            format!(
                "{chunks} × {}",
                crate::ui::bytes(u64::try_from(header.chunk_size()).unwrap_or(0))
            ),
        ),
        Row::kv_tone(
            "Accès",
            format!("{} méthode(s)", header.slots().len()),
            Tone::Accent,
        ),
    ];
    for s in header.slots() {
        rows.push(Row::bullet(match s {
            ombra_core::Slot::Password { params, .. } => format!(
                "mot de passe (Argon2id : {}, {} passes, {} voies)",
                crate::ui::bytes(u64::from(params.memory_kib()) * 1024),
                params.iterations(),
                params.parallelism()
            ),
            other => kind_label(other.kind()).to_string(),
        }));
    }
    rows.push(Row::Blank);
    rows.push(Row::note(
        "Aucun nom de fichier, aucune date ni aucun secret n'est lisible sans la clé.",
    ));
    let title = args.file.file_name().map_or_else(
        || args.file.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    ui.card(&title, Tone::Accent, &rows);
    ui.emit_json(&json!({
        "ok": true, "command": "info", "file": args.file.display().to_string(),
        "format_version": header.version(), "suite": "xchacha20poly1305-stream-be32",
        "file_bytes": file_len, "content_bytes_approx": content, "chunk_size": header.chunk_size(), "chunks": chunks,
        "archive": header.flags().archive, "compressed": header.flags().compressed, "slots": slots,
    }));
    Ok(())
}

// ------------------------------------------------------------------ verify

pub fn verify(ui: &Ui, args: &VerifyArgs) -> Result<(), CliError> {
    ui.header("Vérification");
    let mut input = open_input(&args.file)?;
    let header = Header::read(&mut input)?;
    let _busy = Busy::start();
    if args.quick {
        let pb = ui.spinner("Contrôle de structure…");
        let rep = header.verify_structure(&mut input)?;
        pb.finish_and_clear();
        ui.card(
            "Structure intacte",
            Tone::Warn,
            &[
                Row::kv("Blocs", rep.chunks.to_string()),
                Row::kv("Somme", "correcte"),
                Row::Blank,
                Row::text("Contrôle rapide : détecte une corruption accidentelle, pas une modification volontaire."),
                Row::note("Pour une garantie cryptographique : ombra verify sans --quick (clé requise)."),
            ],
        );
        ui.emit_json(&json!({"ok": true, "command": "verify", "mode": "quick", "chunks": rep.chunks, "authenticated": false}));
        return Ok(());
    }
    let key = unlock::unlock(ui, &header, &args.unlock)?;
    let pb = ui.progress(None, "Vérification");
    let n = header.decrypt_payload(&key, &mut input, &mut io::sink(), &mut |n| {
        pb.set_position(n);
    })?;
    pb.finish_and_clear();
    ui.card(
        "Intégrité vérifiée",
        Tone::Success,
        &[
            Row::kv("Fichier", args.file.display().to_string()),
            Row::kv("Authentifié", crate::ui::bytes(n)),
            Row::kv_tone("Résultat", "aucune altération", Tone::Success),
        ],
    );
    ui.emit_json(&json!({"ok": true, "command": "verify", "mode": "full", "bytes": n, "authenticated": true}));
    Ok(())
}
