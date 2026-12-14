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
            self.tmp.persist(&dest)
        } else {
            self.tmp.persist_noclobber(&dest)
        };
        res.map(|_| ())
            .map_err(|e| CliError::io(&format!("écriture de {}", dest.display()), &e.error))
    }
}

/// Le chemin existe-t-il (y compris lien cassé) ?
pub fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}
