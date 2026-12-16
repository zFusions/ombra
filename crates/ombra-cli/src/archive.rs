//! Archives tar : construction en flux et extraction défensive.
//!
//! À l'extraction, seuls les fichiers ordinaires et les dossiers sont acceptés.
//! Les liens, fichiers spéciaux, chemins absolus, `..` et noms dangereux sont refusés :
//! une archive piégée ne peut rien écrire hors du dossier de destination.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::thread::JoinHandle;
use std::time::{Duration, UNIX_EPOCH};

use tar::{Archive, Builder, EntryType, Header};
use walkdir::WalkDir;

use crate::errors::CliError;
use crate::fsops::{Interruptible, interrupted};

/// Ce qui sera archivé.
#[derive(Debug, Clone)]
pub struct Plan {
    root: PathBuf,
    entries: Vec<(PathBuf, PathBuf, bool)>, // (source, nom dans l'archive, est_dossier)
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub skipped: Vec<PathBuf>,
}

impl Plan {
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
    };
    if meta.is_file() {
        plan.entries
            .push((path.to_path_buf(), PathBuf::from(&name), false));
        plan.files = 1;
        plan.bytes = meta.len();
        return Ok(plan);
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
        if ft.is_dir() {
            plan.dirs += 1;
            plan.entries
                .push((entry.path().to_path_buf(), archived, true));
        } else if ft.is_file() {
            let len = entry.metadata().map_or(0, |m| m.len());
            plan.files += 1;
            plan.bytes += len;
            plan.entries
                .push((entry.path().to_path_buf(), archived, false));
        } else {
            plan.skipped.push(entry.path().to_path_buf());
        }
    }
    Ok(plan)
}

/// Ouvre un fichier de l'inventaire en refusant qu'il ait été remplacé entre-temps par un lien
/// (ou autre chose qu'un fichier ordinaire) : sinon le contenu d'un autre fichier serait chiffré.
fn open_regular(src: &Path) -> io::Result<File> {
    let before = fs::symlink_metadata(src)?;
    if !before.file_type().is_file() {
        return Err(changed(src));
    }
    let f = File::open(src)?;
    let after = f.metadata()?;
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

fn mtime_of(path: &Path) -> u64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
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
        let n = self.inner.read(head)?;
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
    for (src, name, is_dir) in &plan.entries {
        if interrupted() {
            return Err(io::Error::other("opération interrompue (Ctrl+C)"));
        }
        let mut h = Header::new_gnu();
        h.set_mtime(mtime_of(src));
        if *is_dir {
            h.set_entry_type(EntryType::Directory);
            h.set_mode(0o755);
            h.set_size(0);
            b.append_data(&mut h, name, io::empty())?;
        } else {
            let f = open_regular(src)?;
            let len = f.metadata()?.len();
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

fn unsafe_path(raw: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "archive refusée : chemin dangereux « {} » ({why})",
            raw.display()
        ),
    )
}

/// Valide un nom d'entrée : uniquement des composants ordinaires, portables sur tous les systèmes.
pub fn sanitize(raw: &Path) -> io::Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(part) => {
                let s = part
                    .to_str()
                    .ok_or_else(|| unsafe_path(raw, "nom non Unicode"))?;
                if s.len() > 255 {
                    return Err(unsafe_path(raw, "nom trop long"));
                }
                if s.chars().any(|c| {
                    c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\')
                }) {
                    return Err(unsafe_path(raw, "caractère interdit"));
                }
                if s.ends_with('.') || s.ends_with(' ') {
                    return Err(unsafe_path(raw, "nom terminé par un point ou une espace"));
                }
                let stem = s
                    .split('.')
                    .next()
                    .unwrap_or(s)
                    .trim_end_matches(' ')
                    .to_uppercase();
                if RESERVED.contains(&stem.as_str()) {
                    return Err(unsafe_path(raw, "nom réservé par Windows"));
                }
                out.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir => return Err(unsafe_path(raw, "remontée « .. »")),
            Component::RootDir | Component::Prefix(_) => {
                return Err(unsafe_path(raw, "chemin absolu"));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(unsafe_path(raw, "nom vide"));
    }
    Ok(out)
}

fn extract<R: Read>(reader: R, dest: &Path) -> io::Result<Extracted> {
    let mut report = Extracted::default();
    let mut archive = Archive::new(reader);
    for entry in archive.entries()? {
        if interrupted() {
            return Err(io::Error::other("opération interrompue (Ctrl+C)"));
        }
        let mut entry = entry?;
        let raw = entry.path()?.into_owned();
        let rel = sanitize(&raw)?;
        if let Some(Component::Normal(first)) = rel.components().next() {
            report.top_level.insert(first.to_os_string());
        }
        let target = dest.join(&rel);
        match entry.header().entry_type() {
            EntryType::Directory => {
                create_private_dir_all(&target)?;
                report.dirs += 1;
            }
            EntryType::Regular | EntryType::Continuous => {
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
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("archive refusée : entrée en double « {} »", raw.display()),
                        )
                    } else {
                        e
                    }
                })?;
                io::copy(&mut entry, &mut f)?;
                if let Ok(secs) = entry.header().mtime() {
                    let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(secs));
                }
                report.files += 1;
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "archive refusée : « {} » est un lien ou un fichier spécial ({other:?}), jamais produit par ombra",
                        raw.display()
                    ),
                ));
            }
        }
    }
    // Consomme la fin du flux (bourrage tar) pour que le déchiffrement aille au bout.
    io::copy(&mut archive.into_inner(), &mut io::sink())?;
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
    let mut archive = Archive::new(reader);
    for entry in archive.entries()? {
        let mut entry = entry?;
        sanitize(&entry.path()?)?;
        match entry.header().entry_type() {
            EntryType::Directory => listing.dirs += 1,
            EntryType::Regular | EntryType::Continuous => {
                listing.files += 1;
                listing.bytes += io::copy(&mut entry, &mut io::sink())?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "archive refusée : entrée inattendue",
                ));
            }
        }
    }
    io::copy(&mut archive.into_inner(), &mut io::sink())?;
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

/// Extrait dans `dest` (un dossier temporaire neuf) depuis un fil séparé.
pub fn spawn_extractor(
    reader: io::PipeReader,
    compressed: bool,
    dest: PathBuf,
) -> JoinHandle<io::Result<Extracted>> {
    std::thread::spawn(move || {
        if compressed {
            let mut dec = zstd::Decoder::new(reader)?;
            let rep = extract(&mut dec, &dest)?;
            io::copy(&mut dec, &mut io::sink())?;
            Ok(rep)
        } else {
            extract(reader, &dest)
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
        for bad in [
            "../x",
            "a/../../x",
            "/etc/passwd",
            "a/CON",
            "nul.txt",
            "a:b",
            "x.",
            "a\\..\\b",
            "",
            "CON .txt",
            "com¹.log",
            "conin$",
        ] {
            assert!(sanitize(Path::new(bad)).is_err(), "{bad}");
        }
        for good in ["a", "dossier/fichier.txt", "./a/b", "été/données.md"] {
            assert!(sanitize(Path::new(good)).is_ok(), "{good}");
        }
    }
}
