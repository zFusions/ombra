//! Opérations sur le système de fichiers : écriture atomique, interruption propre (Ctrl+C).

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use tempfile::NamedTempFile;

use crate::errors::{CliError, exit};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static BUSY: AtomicBool = AtomicBool::new(false);

/// Installe le gestionnaire Ctrl+C : pendant une opération, on l'interrompt proprement
/// (les fichiers temporaires sont supprimés) ; sinon on quitte immédiatement.
pub fn install_ctrlc_handler() {
    let _ = ctrlc::set_handler(|| {
        if BUSY.load(Ordering::SeqCst) {
            INTERRUPTED.store(true, Ordering::SeqCst);
        } else {
            let _ = console::Term::stderr().show_cursor();
            eprintln!();
            std::process::exit(i32::from(exit::INTERRUPTED));
        }
    });
}

pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

/// Oublie un Ctrl+C déjà traité : en mode guidé, l'opération suivante doit pouvoir démarrer.
pub fn clear_interrupt() {
    INTERRUPTED.store(false, Ordering::SeqCst);
}

/// Marque une opération en cours tant que le garde existe.
pub struct Busy;

impl Busy {
    pub fn start() -> Self {
        BUSY.store(true, Ordering::SeqCst);
        Self
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
    }
}

fn interrupted_error() -> io::Error {
    io::Error::other("opération interrompue (Ctrl+C)")
}

/// Lecteur qui s'arrête dès que Ctrl+C est pressé.
pub struct Interruptible<R>(pub R);

impl<R: Read> Read for Interruptible<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if interrupted() {
            return Err(interrupted_error());
        }
        self.0.read(buf)
    }
}

/// Écrivain qui s'arrête dès que Ctrl+C est pressé.
pub struct InterruptibleWrite<W>(pub W);

impl<W: Write> Write for InterruptibleWrite<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if interrupted() {
            return Err(interrupted_error());
        }
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Dossier parent d'un chemin de sortie (le dossier courant si vide).
pub fn parent_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Fichier temporaire créé à côté de la destination, supprimé automatiquement en cas d'échec.
pub struct AtomicFile {
    tmp: NamedTempFile,
    dest: PathBuf,
}

impl AtomicFile {
    pub fn create(dest: &Path) -> Result<Self, CliError> {
        let dir = parent_dir(dest);
        let tmp = tempfile::Builder::new()
            .prefix(".ombra-")
            .suffix(".tmp")
            .tempfile_in(&dir)
            .map_err(|e| {
                CliError::io(
                    &format!("création d'un fichier temporaire dans {}", dir.display()),
                    &e,
                )
            })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tmp
                .as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        Ok(Self {
            tmp,
            dest: dest.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        self.tmp.path()
    }

    pub fn writer(&self) -> BufWriter<InterruptibleWrite<&File>> {
        BufWriter::with_capacity(1 << 16, InterruptibleWrite(self.tmp.as_file()))
    }

    /// Rend le fichier visible sous son nom définitif, en une seule opération.
    pub fn commit(self, overwrite: bool) -> Result<(), CliError> {
        self.tmp
            .as_file()
            .sync_all()
            .map_err(|e| CliError::io("synchronisation sur le disque", &e))?;
        let dest = self.dest;
        let res = if overwrite {
            self.tmp.persist(&dest).map(|_| ()).map_err(|e| e.error)
        } else {
            match self.tmp.persist_noclobber(&dest) {
                Ok(_) => Ok(()),
                // macOS sur clé USB exFAT : renommage exclusif non pris en charge.
                Err(e) if cfg!(unix) && e.error.kind() != io::ErrorKind::AlreadyExists => {
                    reserve_and_rename(e.file.path(), &dest)
                }
                Err(e) => Err(e.error),
            }
        };
        res.map_err(|e| CliError::io(&format!("écriture de {}", dest.display()), &e))?;
        sync_parent(&dest);
        Ok(())
    }
}

/// Unix : synchronise le dossier parent pour que le renommage survive à une coupure de courant.
/// (Windows : NTFS journalise déjà le renommage.) Best effort : le fichier est déjà en place.
fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
        && let Ok(d) = File::open(dir)
    {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Déplace `src` vers `dst` sans jamais écraser ce qui existe à `dst`, même si cela apparaît
/// après une vérification (pas de fenêtre entre contrôle et renommage).
pub fn move_no_clobber(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(src)?;
    if meta.is_dir() {
        // Unix : rename() remplacerait un dossier vide existant ; on réserve d'abord le nom
        // (create_dir échoue s'il existe), puis on remplace notre propre dossier vide.
        #[cfg(unix)]
        std::fs::create_dir(dst)?;
        // Windows : rename() échoue toujours si un dossier existe déjà à `dst`.
        let res = std::fs::rename(src, dst);
        #[cfg(unix)]
        if res.is_err() {
            let _ = std::fs::remove_dir(dst);
        }
        res
    } else {
        // Un lien dur échoue si `dst` existe : réservation et placement en une seule opération.
        match std::fs::hard_link(src, dst) {
            Ok(()) => std::fs::remove_file(src),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
            // exFAT et FAT32 (clés USB) n'ont pas de liens durs.
            Err(_) => reserve_and_rename(src, dst),
        }
    }
}

/// Place un fichier sans écraser, là où le système n'offre pas d'opération unique : le nom est
/// d'abord réservé (échec s'il existe), puis notre propre fichier vide est remplacé.
fn reserve_and_rename(src: &Path, dst: &Path) -> io::Result<()> {
    File::options().write(true).create_new(true).open(dst)?;
    std::fs::rename(src, dst).inspect_err(|_| {
        let _ = std::fs::remove_file(dst);
    })
}

/// Restes d'une opération tuée avant son nettoyage (fenêtre fermée, coupure de courant).
pub fn leftovers(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".ombra-"))
        .map(|e| e.path())
        .collect()
}

/// Flux NTFS où Windows note l'origine d'un fichier.
#[cfg(windows)]
fn zone_stream(path: &Path) -> Option<PathBuf> {
    let mut name = path.file_name()?.to_os_string();
    name.push(":Zone.Identifier");
    // Avec son dossier : « a:Zone.Identifier » seul désignerait le lecteur A.
    Some(parent_dir(path).join(name))
}

/// Zone d'origine (3 : Internet, 4 : site sensible) d'un fichier téléchargé, sous Windows.
pub fn internet_zone(path: &Path) -> Option<u32> {
    #[cfg(windows)]
    {
        let mut text = Vec::new();
        File::open(zone_stream(path)?)
            .ok()?
            .take(4096)
            .read_to_end(&mut text)
            .ok()?;
        String::from_utf8_lossy(&text)
            .lines()
            .find_map(|l| l.trim().strip_prefix("ZoneId=")?.trim().parse().ok())
            .filter(|zone| *zone >= 3)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// Reporte la marque « vient d'Internet » : Office et `SmartScreen` restent prudents avec le
/// fichier déchiffré. Au mieux : exFAT et FAT32 ne savent pas la conserver.
pub fn mark_from_internet(path: &Path, zone: Option<u32>) {
    #[cfg(windows)]
    if let (Some(zone), Some(stream)) = (zone, zone_stream(path)) {
        let _ = std::fs::write(stream, format!("[ZoneTransfer]\r\nZoneId={zone}\r\n"));
    }
    #[cfg(not(windows))]
    let _ = (path, zone);
}

/// Le chemin existe-t-il (y compris lien cassé) ?
pub fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_sans_jamais_ecraser() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let (src, dst) = (dir.path().join("src"), dir.path().join("dst"));
        for place in [move_no_clobber, reserve_and_rename] {
            std::fs::write(&src, "nouveau")?;
            std::fs::write(&dst, "existant")?;
            assert!(place(&src, &dst).is_err());
            assert_eq!(std::fs::read_to_string(&dst)?, "existant");
            assert_eq!(std::fs::read_to_string(&src)?, "nouveau");
            std::fs::remove_file(&dst)?;
            place(&src, &dst)?;
            assert_eq!(std::fs::read_to_string(&dst)?, "nouveau");
            assert!(!exists(&src));
            std::fs::remove_file(&dst)?;
        }
        Ok(())
    }
}
