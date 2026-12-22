//! Archives tar : construction en flux et extraction défensive.
//!
//! À l'extraction, seuls les fichiers ordinaires et les dossiers sont acceptés.
//! Les liens, fichiers spéciaux, chemins absolus, `..` et noms dangereux sont refusés :
//! une archive piégée ne peut rien écrire hors du dossier de destination.
//!
//! Les mêmes règles de noms servent au chiffrement (`plan`), à la vérification et à
//! l'ouverture (`walk`) : ombra ne produit pas de fichier qu'il refuserait ensuite d'ouvrir.

use std::cell::Cell;
use std::collections::{BTreeSet, HashSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tar::{Archive, Builder, Entry, EntryType, Header};
use walkdir::WalkDir;

use crate::errors::CliError;
use crate::fsops::{Interruptible, interrupted, mark_from_internet};
use crate::ui::printable;

/// Un fichier ou dossier à archiver.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    src: PathBuf,
    /// Nom dans l'archive.
    name: PathBuf,
    /// Taille et date de modification d'un fichier ; `None` pour un dossier.
    file: Option<(u64, Option<SystemTime>)>,
}

/// Ce qui sera archivé.
#[derive(Debug, Clone)]
pub struct Plan {
    root: PathBuf,
    entries: Vec<Item>,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub skipped: Vec<PathBuf>,
    /// Noms acceptés ici mais que Windows (ou un Mac standard) refuserait à l'ouverture.
    pub not_portable: Vec<String>,
}

impl Plan {
    /// Mêmes fichiers, mêmes tailles et mêmes dates : rien n'a changé entre les deux inventaires.
    pub fn same_as(&self, other: &Self) -> bool {
        self.entries == other.entries && self.skipped == other.skipped
    }

    pub fn is_dir(&self) -> bool {
        self.root.is_dir()
    }

    /// Ce que l'archive doit contenir d'après cet inventaire.
    pub fn listing(&self) -> Listing {
        Listing {
            files: self.files,
            dirs: self.dirs,
            bytes: self.bytes,
        }
    }
}

/// Inventorie un fichier ou un dossier. Les liens symboliques sont ignorés et signalés.
pub fn plan(path: &Path) -> Result<Plan, CliError> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| CliError::io(&format!("accès à {}", path.display()), &e))?;
    if meta.file_type().is_symlink() {
        return Err(CliError::usage(
            format!("{} est un lien symbolique", path.display()),
            "indiquez directement le fichier ou le dossier visé",
        ));
    }
    let abs = path
        .canonicalize()
        .map_err(|e| CliError::io(&format!("accès à {}", path.display()), &e))?;
    let name = abs.file_name().map(OsString::from).ok_or_else(|| {
        CliError::usage(
            "impossible de chiffrer la racine d'un disque",
            "indiquez un dossier précis",
        )
    })?;
    let mut plan = Plan {
        root: path.to_path_buf(),
        entries: Vec::new(),
        files: 0,
        dirs: 0,
        bytes: 0,
        skipped: Vec::new(),
        not_portable: Vec::new(),
    };
    let mut names = NameCheck::default();
    if meta.is_file() {
        names.add(Path::new(&name));
        plan.push_file(path, PathBuf::from(&name), &meta);
        return names.finish(plan);
    }
    if !meta.is_dir() {
        return Err(CliError::usage(
            format!("{} n'est ni un fichier ni un dossier", path.display()),
            "indiquez un fichier ou un dossier",
        ));
    }
    for entry in WalkDir::new(path).follow_links(false).sort_by_file_name() {
        let entry = entry.map_err(|e| {
            CliError::with_hint(
                format!("lecture du dossier : {e}"),
                "vérifiez vos droits d'accès sur ce dossier",
            )
        })?;
        let rel = entry.path().strip_prefix(path).unwrap_or(entry.path());
        let archived = Path::new(&name).join(rel);
        let ft = entry.file_type();
        if !ft.is_dir() && !ft.is_file() {
            plan.skipped.push(entry.path().to_path_buf());
        } else if !names.add(&archived) {
            // Nom refusé : le chiffrement échouera, après les avoir tous listés.
        } else if ft.is_dir() {
            plan.dirs += 1;
            plan.entries.push(Item {
                src: entry.path().to_path_buf(),
                name: archived,
                file: None,
            });
        } else {
            // Pas `entry.metadata()` : sous Windows, il peut être en retard sur un fichier
            // encore ouvert par un autre programme.
            let meta = fs::symlink_metadata(entry.path())
                .map_err(|e| CliError::io(&format!("accès à {}", entry.path().display()), &e))?;
            plan.push_file(entry.path(), archived, &meta);
        }
    }
    names.finish(plan)
}

impl Plan {
    fn push_file(&mut self, src: &Path, name: PathBuf, meta: &fs::Metadata) {
        self.files += 1;
        self.bytes += meta.len();
        self.entries.push(Item {
            src: src.to_path_buf(),
            name,
            file: Some((meta.len(), meta.modified().ok())),
        });
    }
}

/// Windows et macOS confondent par défaut `Photo.jpg` et `photo.jpg`.
const FOLDS_CASE: bool = cfg!(any(windows, target_os = "macos"));

/// Contrôle les noms avant de chiffrer : un nom refusé à l'ouverture l'est dès maintenant.
#[derive(Default)]
struct NameCheck {
    seen: HashSet<String>,
    refused: Vec<String>,
    not_portable: Vec<String>,
}

impl NameCheck {
    /// `false` si ombra ne pourrait pas rouvrir ce nom sur cet ordinateur.
    fn add(&mut self, name: &Path) -> bool {
        let line = |why: &str| format!("{} ({why})", printable(&name.to_string_lossy()));
        if let Err(why) = check_path(name, cfg!(windows)) {
            self.refused.push(line(why));
            return false;
        }
        if !self.seen.insert(name.to_string_lossy().to_lowercase()) {
            let why = "même nom qu'un autre, aux majuscules près";
            if FOLDS_CASE {
                self.refused.push(line(why));
                return false;
            }
            self.not_portable.push(line(why));
        } else if let Err(why) = check_path(name, true) {
            self.not_portable.push(line(why));
        }
        true
    }

    fn finish(self, mut plan: Plan) -> Result<Plan, CliError> {
        const SHOWN: usize = 20;
        if self.refused.is_empty() {
            plan.not_portable = self.not_portable;
            return Ok(plan);
        }
        let list = self
            .refused
            .iter()
            .take(SHOWN)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ; ");
        let more = match self.refused.len().saturating_sub(SHOWN) {
            0 => String::new(),
            n => format!(" ; et {n} autre(s)"),
        };
        Err(CliError::with_hint(
            format!("ombra ne pourrait pas rouvrir ces noms : {list}{more}"),
            "renommez-les, puis recommencez. Rien n'a été chiffré",
        ))
    }
}

/// Ouvre un fichier de l'inventaire en refusant qu'il ait été remplacé entre-temps par un lien
/// (ou autre chose qu'un fichier ordinaire) : sinon le contenu d'un autre fichier serait chiffré.
fn open_regular(src: &Path) -> io::Result<File> {
    let before = fs::symlink_metadata(src).map_err(|e| named(src, &e))?;
    if !before.file_type().is_file() {
        return Err(changed(src));
    }
    let f = File::open(src).map_err(|e| named(src, &e))?;
    let after = f.metadata().map_err(|e| named(src, &e))?;
    if !after.is_file() {
        return Err(changed(src));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(changed(src));
        }
    }
    Ok(f)
}

/// Ajoute à une erreur système le fichier concerné.
fn named(src: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{} : {e}", src.display()))
}

fn changed(src: &Path) -> io::Error {
    io::Error::other(format!(
        "{} a changé pendant le chiffrement (remplacé par un lien ?) : opération annulée",
        src.display()
    ))
}

/// Dossier créé avec des droits réservés au propriétaire (Unix).
fn create_private_dir_all(path: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(path)
}

fn mtime_of(meta: io::Result<fs::Metadata>) -> u64 {
    meta.and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

/// Lit exactement `len` octets : erreur si la source est plus courte ou plus longue.
struct ExactLen<'a, R> {
    inner: R,
    remaining: u64,
    path: &'a Path,
}

impl<'a, R: Read> ExactLen<'a, R> {
    fn new(inner: R, len: u64, path: &'a Path) -> Self {
        Self {
            inner,
            remaining: len,
            path,
        }
    }

    fn changed(&self) -> io::Error {
        io::Error::other(format!(
            "{} a été modifié pendant le chiffrement ; relancez quand il n'est plus utilisé",
            self.path.display()
        ))
    }
}

impl<R: Read> Read for ExactLen<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            // Fin attendue : le fichier ne doit pas avoir grossi.
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(self.changed()),
            };
        }
        let max = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let (head, _) = buf.split_at_mut(max);
        let n = self.inner.read(head).map_err(|e| named(self.path, &e))?;
        if n == 0 {
            return Err(self.changed());
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn build<W: Write>(plan: &Plan, out: W) -> io::Result<W> {
    let mut b = Builder::new(out);
    b.follow_symlinks(false);
    for Item { src, name, file } in &plan.entries {
        if interrupted() {
            return Err(io::Error::other("opération interrompue (Ctrl+C)"));
        }
        let mut h = Header::new_gnu();
        if file.is_none() {
            h.set_mtime(mtime_of(fs::metadata(src)));
            h.set_entry_type(EntryType::Directory);
            h.set_mode(0o755);
            h.set_size(0);
            b.append_data(&mut h, name, io::empty())?;
        } else {
            let f = open_regular(src)?;
            let meta = f.metadata().map_err(|e| named(src, &e))?;
            let len = meta.len();
            h.set_mtime(mtime_of(Ok(meta)));
            h.set_entry_type(EntryType::Regular);
            h.set_mode(0o644);
            h.set_size(len);
            // Longueur exacte : un fichier modifié pendant la lecture fait échouer le
            // chiffrement au lieu de produire une archive incohérente.
            b.append_data(&mut h, name, ExactLen::new(Interruptible(f), len, src))?;
        }
    }
    b.into_inner()
}

/// Construit l'archive dans un fil séparé ; retourne le lecteur du flux tar (éventuellement compressé).
pub fn spawn_builder(
    plan: Plan,
    compress: bool,
) -> Result<(io::PipeReader, JoinHandle<io::Result<()>>), CliError> {
    let (reader, writer) = io::pipe().map_err(|e| CliError::io("création d'un tube", &e))?;
    let handle = std::thread::spawn(move || -> io::Result<()> {
        let w = BufWriter::with_capacity(1 << 16, writer);
        if compress {
            let enc = zstd::Encoder::new(w, 3)?;
            build(&plan, enc)?.finish()?.flush()
        } else {
            build(&plan, w)?.flush()
        }
    });
    Ok((reader, handle))
}

/// Résultat d'une extraction.
#[derive(Debug, Default)]
pub struct Extracted {
    pub top_level: BTreeSet<OsString>,
    pub files: u64,
    pub dirs: u64,
}

const RESERVED: [&str; 30] = [
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM1", "COM2", "COM3", "COM4", "COM5",
    "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
    "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

fn refused(why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("archive refusée : {why}"),
    )
}

/// Règles propres à Windows : ailleurs, ces noms sont valides et doivent pouvoir être restaurés.
fn windows_refuses(s: &str) -> Option<&'static str> {
    if s.contains(['<', '>', ':', '"', '|', '?', '*', '\\']) {
        return Some("caractère interdit par Windows");
    }
    if s.ends_with(['.', ' ']) {
        return Some("nom terminé par un point ou une espace, interdit par Windows");
    }
    let stem = s.split('.').next().unwrap_or(s);
    RESERVED
        .contains(&stem.trim_end_matches(' ').to_uppercase().as_str())
        .then_some("nom réservé par Windows")
}

/// Dossiers imbriqués au maximum : au-delà, la création devient très lente.
const MAX_DEPTH: usize = 256;

/// Valide un chemin : uniquement des composants ordinaires. `windows` ajoute ses règles.
fn check_path(raw: &Path, windows: bool) -> Result<PathBuf, &'static str> {
    let mut out = PathBuf::new();
    for (depth, comp) in raw.components().enumerate() {
        if depth >= MAX_DEPTH {
            return Err("trop de dossiers imbriqués");
        }
        match comp {
            Component::Normal(part) => {
                let s = part.to_str().ok_or("nom non Unicode")?;
                // Limite des systèmes de fichiers : 255 unités UTF-16, ou 255 octets sous Linux.
                let len = if FOLDS_CASE {
                    s.encode_utf16().count()
                } else {
                    s.len()
                };
                if len > 255 {
                    return Err("nom trop long");
                }
                if s.contains(char::is_control) {
                    return Err("caractère de contrôle");
                }
                if let Some(why) = windows.then(|| windows_refuses(s)).flatten() {
                    return Err(why);
                }
                out.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir => return Err("remontée « .. »"),
            Component::RootDir | Component::Prefix(_) => return Err("chemin absolu"),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("nom vide");
    }
    Ok(out)
}

/// Valide un nom d'entrée reçu.
fn sanitize(raw: &Path) -> io::Result<PathBuf> {
    check_path(raw, cfg!(windows)).map_err(|why| {
        let name: String = raw.to_string_lossy().chars().take(200).collect();
        refused(&format!("chemin dangereux « {name} » ({why})"))
    })
}

/// Octets lus au plus entre deux contenus : en-têtes et nom d'une entrée (un chemin Windows
/// tient en 96 Kio). Sans cette borne, un nom de plusieurs centaines de Mio irait en mémoire.
const HEADER_BUDGET: u64 = 256 * 1024;

struct Budget<R> {
    inner: R,
    left: Rc<Cell<u64>>,
}

impl<R: Read> Read for Budget<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.left.get();
        if left == 0 {
            return Err(refused("en-tête ou nom démesuré"));
        }
        let max = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        let (head, _) = buf.split_at_mut(max);
        let n = self.inner.read(head)?;
        self.left.set(left - n as u64);
        Ok(n)
    }
}

/// Parcourt une archive en appliquant toutes les règles, puis en consomme la fin (bourrage tar)
/// pour que le déchiffrement aille au bout. `visit` reçoit l'entrée, son nom validé et si c'est
/// un fichier.
fn walk<R: Read>(
    reader: R,
    mut visit: impl FnMut(&mut Entry<'_, Budget<R>>, &Path, bool) -> io::Result<()>,
) -> io::Result<()> {
    let left = Rc::new(Cell::new(HEADER_BUDGET));
    let mut archive = Archive::new(Budget {
        inner: reader,
        left: Rc::clone(&left),
    });
    let mut seen = HashSet::new();
    let mut root: Option<OsString> = None;
    let mut entries = archive.entries()?;
    loop {
        left.set(HEADER_BUDGET);
        let Some(entry) = entries.next() else { break };
        if interrupted() {
            return Err(io::Error::other("opération interrompue (Ctrl+C)"));
        }
        let mut entry = entry?;
        left.set(u64::MAX);
        let rel = sanitize(&entry.path()?)?;
        let is_file = match entry.header().entry_type() {
            EntryType::Directory => false,
            EntryType::Regular | EntryType::Continuous => true,
            other => {
                return Err(refused(&format!(
                    "« {} » est un lien ou un fichier spécial ({other:?}), jamais produit par ombra",
                    rel.display()
                )));
            }
        };
        let text = rel.to_string_lossy();
        if !seen.insert(if FOLDS_CASE {
            text.to_lowercase()
        } else {
            text.into_owned()
        }) {
            return Err(refused(&format!(
                "entrée en double « {} » (aux majuscules près)",
                rel.display()
            )));
        }
        // ombra place toujours un seul élément à la racine : un second serait un ajout caché.
        let first = rel.iter().next().unwrap_or_default();
        if root.get_or_insert_with(|| first.to_os_string()) != first {
            return Err(refused("plusieurs éléments à la racine"));
        }
        visit(&mut entry, &rel, is_file)?;
    }
    left.set(u64::MAX);
    io::copy(&mut archive.into_inner(), &mut io::sink())?;
    Ok(())
}

fn extract<R: Read>(reader: R, dest: &Path, zone: Option<u32>) -> io::Result<Extracted> {
    let mut report = Extracted::default();
    walk(reader, |entry, rel, is_file| {
        if let Some(first) = rel.iter().next() {
            report.top_level.insert(first.to_os_string());
        }
        let target = dest.join(rel);
        if !is_file {
            create_private_dir_all(&target)?;
            report.dirs += 1;
            return Ok(());
        }
        if let Some(parent) = target.parent() {
            create_private_dir_all(parent)?;
        }
        // create_new : une entrée en double ne peut pas écraser un fichier déjà extrait.
        // Droits 0600 : le contenu déchiffré n'est lisible que par son propriétaire.
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&target).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                refused(&format!("entrée en double « {} »", rel.display()))
            } else {
                e
            }
        })?;
        io::copy(entry, &mut f)?;
        // Avant la date : écrire la marque change la date de modification.
        mark_from_internet(&target, zone);
        let date = entry
            .header()
            .mtime()
            .ok()
            .and_then(|secs| UNIX_EPOCH.checked_add(Duration::from_secs(secs)));
        if let Some(date) = date {
            let _ = f.set_modified(date);
        }
        report.files += 1;
        Ok(())
    })?;
    Ok(report)
}

/// Inventaire d'une archive, établi sans rien écrire.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Listing {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
}

fn list<R: Read>(reader: R) -> io::Result<Listing> {
    let mut listing = Listing::default();
    walk(reader, |entry, _, is_file| {
        if is_file {
            listing.files += 1;
            listing.bytes += io::copy(entry, &mut io::sink())?;
        } else {
            listing.dirs += 1;
        }
        Ok(())
    })?;
    Ok(listing)
}

/// Lit l'archive déchiffrée dans un fil séparé et en dresse l'inventaire.
pub fn spawn_lister(reader: io::PipeReader, compressed: bool) -> JoinHandle<io::Result<Listing>> {
    std::thread::spawn(move || {
        if compressed {
            let mut dec = zstd::Decoder::new(reader)?;
            let listing = list(&mut dec)?;
            io::copy(&mut dec, &mut io::sink())?;
            Ok(listing)
        } else {
            list(reader)
        }
    })
}

/// Extrait dans `dest` (un dossier temporaire neuf) depuis un fil séparé. `zone` : marque
/// « vient d'Internet » du fichier chiffré, à reporter sur chaque fichier.
pub fn spawn_extractor(
    reader: io::PipeReader,
    compressed: bool,
    dest: PathBuf,
    zone: Option<u32>,
) -> JoinHandle<io::Result<Extracted>> {
    std::thread::spawn(move || {
        if compressed {
            let mut dec = zstd::Decoder::new(reader)?;
            let rep = extract(&mut dec, &dest, zone)?;
            io::copy(&mut dec, &mut io::sink())?;
            Ok(rep)
        } else {
            extract(reader, &dest, zone)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longueur_exacte_exigee() {
        let p = Path::new("f");
        let mut out = Vec::new();
        assert!(io::copy(&mut ExactLen::new(&b"abc"[..], 3, p), &mut out).is_ok());
        assert!(io::copy(&mut ExactLen::new(&b"ab"[..], 3, p), &mut out).is_err());
        assert!(io::copy(&mut ExactLen::new(&b"abcd"[..], 3, p), &mut out).is_err());
    }

    #[test]
    fn chemins_dangereux_refuses() {
        for bad in ["../x", "a/../../x", "/etc/passwd", "", "a\u{1b}[2J", "a\nb"] {
            assert!(check_path(Path::new(bad), false).is_err(), "{bad:?}");
        }
        for windows_only in [
            "a/CON",
            "nul.txt",
            "a:b",
            "x.",
            "CON .txt",
            "com¹.log",
            "conin$",
            "quoi ?",
        ] {
            assert!(
                check_path(Path::new(windows_only), true).is_err(),
                "{windows_only}"
            );
        }
        for good in ["a", "dossier/fichier.txt", "./a/b", "été/données.md"] {
            assert!(check_path(Path::new(good), true).is_ok(), "{good}");
        }
        let deep = |n: usize| PathBuf::from("a/".repeat(n));
        assert!(check_path(&deep(MAX_DEPTH), true).is_ok());
        assert!(check_path(&deep(MAX_DEPTH + 1), true).is_err());
    }

    #[test]
    fn noms_impossibles_a_rouvrir_refuses_au_chiffrement() {
        let mut names = NameCheck::default();
        assert!(names.add(Path::new("Photo.jpg")));
        // Même nom aux majuscules près : refusé là où le système les confond, signalé ailleurs.
        assert_eq!(names.add(Path::new("photo.jpg")), !FOLDS_CASE);
        assert_eq!(names.add(Path::new("aux.c")), !cfg!(windows));
        assert_eq!(names.refused.len() + names.not_portable.len(), 2);
    }

    #[test]
    fn inventaire_compare_taille_et_date() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("a.txt");
        fs::write(&file, "AAAA")?;
        let before = plan(dir.path())?;
        assert!(before.same_as(&plan(dir.path())?));
        // Même taille, contenu réécrit : seule la date le montre.
        fs::write(&file, "BBBB")?;
        File::options()
            .write(true)
            .open(&file)?
            .set_modified(SystemTime::now() + Duration::from_secs(5))?;
        assert!(!before.same_as(&plan(dir.path())?));
        Ok(())
    }
}
