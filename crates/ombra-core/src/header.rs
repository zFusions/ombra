//! En-tête du format ombra v1. Voir `docs/FORMAT.md` pour la spécification.

use std::io::{ErrorKind, Read};

use x_wing::CIPHERTEXT_SIZE;

use crate::error::{Error, Result};
use crate::kdf::Argon2Params;

/// Signature de début de fichier (inspirée de PNG : détecte les transferts en mode texte).
pub const MAGIC: [u8; 8] = [0x89, b'O', b'M', b'B', b'\r', b'\n', 0x1A, b'\n'];
/// Seule version de format connue.
pub const FORMAT_VERSION: u16 = 1;
/// Suite 1 : XChaCha20-Poly1305 / STREAM-BE32, HKDF-SHA256, HMAC-SHA256, Argon2id, X25519, X-Wing.
pub const SUITE_V1: u16 = 0x0001;
/// Taille de bloc minimale (2^16 = 64 Kio).
pub const MIN_CHUNK_LOG2: u8 = 16;
/// Taille de bloc maximale (2^24 = 16 Mio).
pub const MAX_CHUNK_LOG2: u8 = 24;
/// Taille de bloc par défaut (64 Kio).
pub const DEFAULT_CHUNK_LOG2: u8 = 16;
/// Nombre maximal d'emplacements de clé.
pub const MAX_SLOTS: usize = 8;

pub(crate) const PREFIX_LEN: usize = 14;
pub(crate) const WRAPPED_LEN: usize = 48;

const FLAG_ARCHIVE: u8 = 0b0000_0001;
const FLAG_COMPRESSED: u8 = 0b0000_0010;
const FLAG_SIGNED: u8 = 0b0000_0100;
const FLAGS_KNOWN: u8 = FLAG_ARCHIVE | FLAG_COMPRESSED | FLAG_SIGNED;

const SLOT_PASSWORD: u8 = 0x01;
const SLOT_RECOVERY: u8 = 0x02;
const SLOT_KEYFILE: u8 = 0x03;
const SLOT_ADDRESS: u8 = 0x04;

const SLOT_PASSWORD_LEN: u16 = 4 + 4 + 1 + 16 + 24 + 48;
const SLOT_RECOVERY_LEN: u16 = 32 + 24 + 48;
const SLOT_KEYFILE_LEN: u16 = 16 + 24 + 48;
const SLOT_ADDRESS_LEN: u16 = 1120 + 24 + 48;
const _: () = assert!(CIPHERTEXT_SIZE == 1120);

/// Indicateurs de contenu (authentifiés).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags {
    /// Le contenu est une archive tar (dossier).
    pub archive: bool,
    /// Le contenu est compressé avec zstd avant chiffrement.
    pub compressed: bool,
    /// Le fichier porte la signature chiffrée de son expéditeur. Fixé par le scellement.
    pub signed: bool,
}

impl Flags {
    fn to_byte(self) -> u8 {
        let mut b = 0;
        if self.archive {
            b |= FLAG_ARCHIVE;
        }
        if self.compressed {
            b |= FLAG_COMPRESSED;
        }
        if self.signed {
            b |= FLAG_SIGNED;
        }
        b
    }

    fn from_byte(b: u8) -> Result<Self> {
        if b & !FLAGS_KNOWN != 0 {
            return Err(Error::MalformedHeader("indicateurs inconnus"));
        }
        Ok(Self {
            archive: b & FLAG_ARCHIVE != 0,
            compressed: b & FLAG_COMPRESSED != 0,
            signed: b & FLAG_SIGNED != 0,
        })
    }
}

/// Type d'un emplacement de clé (information publique).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    /// Mot de passe (Argon2id).
    Password,
    /// Clé de récupération (X25519).
    Recovery,
    /// Fichier clé de 256 bits.
    KeyFile,
    /// Adresse de partage (X-Wing, résistante au quantique).
    Address,
}

/// Emplacement de clé : la clé de fichier enveloppée pour une méthode d'accès.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slot {
    /// Mot de passe.
    Password {
        /// Paramètres Argon2id.
        params: Argon2Params,
        /// Sel Argon2id.
        salt: [u8; 16],
        /// Nonce XChaCha20-Poly1305.
        nonce: [u8; 24],
        /// Clé de fichier chiffrée et son tag.
        wrapped: [u8; WRAPPED_LEN],
    },
    /// Clé de récupération.
    Recovery {
        /// Clé publique éphémère X25519.
        ephemeral: [u8; 32],
        /// Nonce XChaCha20-Poly1305.
        nonce: [u8; 24],
        /// Clé de fichier chiffrée et son tag.
        wrapped: [u8; WRAPPED_LEN],
    },
    /// Fichier clé.
    KeyFile {
        /// Sel HKDF.
        salt: [u8; 16],
        /// Nonce XChaCha20-Poly1305.
        nonce: [u8; 24],
        /// Clé de fichier chiffrée et son tag.
        wrapped: [u8; WRAPPED_LEN],
    },
    /// Adresse de partage.
    Address {
        /// Chiffré X-Wing (ML-KEM-768 puis X25519).
        ciphertext: Box<[u8; CIPHERTEXT_SIZE]>,
        /// Nonce XChaCha20-Poly1305.
        nonce: [u8; 24],
        /// Clé de fichier chiffrée et son tag.
        wrapped: [u8; WRAPPED_LEN],
    },
}

impl Slot {
    /// Type de l'emplacement.
    #[must_use]
    pub fn kind(&self) -> SlotKind {
        match self {
            Self::Password { .. } => SlotKind::Password,
            Self::Recovery { .. } => SlotKind::Recovery,
            Self::KeyFile { .. } => SlotKind::KeyFile,
            Self::Address { .. } => SlotKind::Address,
        }
    }

    fn type_byte(&self) -> u8 {
        match self {
            Self::Password { .. } => SLOT_PASSWORD,
            Self::Recovery { .. } => SLOT_RECOVERY,
            Self::KeyFile { .. } => SLOT_KEYFILE,
            Self::Address { .. } => SLOT_ADDRESS,
        }
    }

    /// Corps de l'emplacement sans la clé enveloppée : sert de donnée authentifiée.
    pub(crate) fn params_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        match self {
            Self::Password {
                params,
                salt,
                nonce,
                ..
            } => {
                out.extend_from_slice(&params.memory_kib().to_be_bytes());
                out.extend_from_slice(&params.iterations().to_be_bytes());
                out.push(params.parallelism());
                out.extend_from_slice(salt);
                out.extend_from_slice(nonce);
            }
            Self::Recovery {
                ephemeral, nonce, ..
            } => {
                out.extend_from_slice(ephemeral);
                out.extend_from_slice(nonce);
            }
            Self::KeyFile { salt, nonce, .. } => {
                out.extend_from_slice(salt);
                out.extend_from_slice(nonce);
            }
            Self::Address {
                ciphertext, nonce, ..
            } => {
                out.extend_from_slice(ciphertext.as_slice());
                out.extend_from_slice(nonce);
            }
        }
        out
    }

    pub(crate) fn type_and_params(&self) -> Vec<u8> {
        let mut out = vec![self.type_byte()];
        out.extend_from_slice(&self.params_bytes());
        out
    }

    pub(crate) fn nonce(&self) -> &[u8; 24] {
        match self {
            Self::Password { nonce, .. }
            | Self::Recovery { nonce, .. }
            | Self::KeyFile { nonce, .. }
            | Self::Address { nonce, .. } => nonce,
        }
    }

    pub(crate) fn wrapped(&self) -> &[u8; WRAPPED_LEN] {
        match self {
            Self::Password { wrapped, .. }
            | Self::Recovery { wrapped, .. }
            | Self::KeyFile { wrapped, .. }
            | Self::Address { wrapped, .. } => wrapped,
        }
    }

    pub(crate) fn set_wrapped(&mut self, value: [u8; WRAPPED_LEN]) {
        match self {
            Self::Password { wrapped, .. }
            | Self::Recovery { wrapped, .. }
            | Self::KeyFile { wrapped, .. }
            | Self::Address { wrapped, .. } => *wrapped = value,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        let len = match self {
            Self::Password { .. } => SLOT_PASSWORD_LEN,
            Self::Recovery { .. } => SLOT_RECOVERY_LEN,
            Self::KeyFile { .. } => SLOT_KEYFILE_LEN,
            Self::Address { .. } => SLOT_ADDRESS_LEN,
        };
        out.push(self.type_byte());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.params_bytes());
        out.extend_from_slice(self.wrapped());
    }
}

/// En-tête complet d'un fichier ombra.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub(crate) chunk_log2: u8,
    pub(crate) flags: Flags,
    pub(crate) slots: Vec<Slot>,
    pub(crate) payload_salt: [u8; 16],
    pub(crate) nonce_prefix: [u8; 19],
    pub(crate) mac: [u8; 32],
}

fn eof_as(err: std::io::Error, on_eof: Error) -> Error {
    if err.kind() == ErrorKind::UnexpectedEof {
        on_eof
    } else {
        Error::Io(err)
    }
}

fn read_array<const N: usize, R: Read + ?Sized>(r: &mut R) -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    r.read_exact(&mut buf)
        .map_err(|e| eof_as(e, Error::MalformedHeader("en-tête tronqué")))?;
    Ok(buf)
}

fn read_u16<R: Read + ?Sized>(r: &mut R) -> Result<u16> {
    Ok(u16::from_be_bytes(read_array(r)?))
}

fn read_u32<R: Read + ?Sized>(r: &mut R) -> Result<u32> {
    Ok(u32::from_be_bytes(read_array(r)?))
}

fn read_u8<R: Read + ?Sized>(r: &mut R) -> Result<u8> {
    let [b] = read_array::<1, R>(r)?;
    Ok(b)
}

impl Header {
    /// Version du format.
    #[must_use]
    pub const fn version(&self) -> u16 {
        FORMAT_VERSION
    }
    /// Identifiant de suite cryptographique.
    #[must_use]
    pub const fn suite(&self) -> u16 {
        SUITE_V1
    }
    /// Taille d'un bloc de texte clair, en octets.
    #[must_use]
    pub const fn chunk_size(&self) -> usize {
        1usize << self.chunk_log2
    }
    /// Indicateurs de contenu.
    #[must_use]
    pub const fn flags(&self) -> Flags {
        self.flags
    }
    /// Emplacements de clé.
    #[must_use]
    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }
    /// Taille de l'en-tête sérialisé, en octets.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.to_bytes().len()
    }

    /// Les 14 premiers octets, liés à chaque emplacement de clé.
    pub(crate) fn prefix_bytes(chunk_log2: u8, flags: Flags) -> [u8; PREFIX_LEN] {
        let mut p = [0u8; PREFIX_LEN];
        let mut v = Vec::with_capacity(PREFIX_LEN);
        v.extend_from_slice(&MAGIC);
        v.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        v.extend_from_slice(&SUITE_V1.to_be_bytes());
        v.push(chunk_log2);
        v.push(flags.to_byte());
        p.copy_from_slice(&v);
        p
    }

    /// Tous les octets couverts par le MAC d'en-tête.
    pub(crate) fn authenticated_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&Self::prefix_bytes(self.chunk_log2, self.flags));
        // Le nombre d'emplacements est borné par MAX_SLOTS (<= 255).
        out.push(u8::try_from(self.slots.len()).unwrap_or(u8::MAX));
        for slot in &self.slots {
            slot.write(&mut out);
        }
        out.extend_from_slice(&self.payload_salt);
        out.extend_from_slice(&self.nonce_prefix);
        out
    }

    /// Sérialise l'en-tête complet (MAC inclus).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.authenticated_bytes();
        out.extend_from_slice(&self.mac);
        out
    }

    /// Lit et valide la structure d'un en-tête. Ne vérifie PAS le MAC :
    /// il faut une clé, voir [`Header::unlock`].
    pub fn read<R: Read + ?Sized>(r: &mut R) -> Result<Self> {
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)
            .map_err(|e| eof_as(e, Error::NotOmbra))?;
        if magic != MAGIC {
            return Err(Error::NotOmbra);
        }
        let version = read_u16(r)?;
        if version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let suite = read_u16(r)?;
        if suite != SUITE_V1 {
            return Err(Error::UnsupportedSuite(suite));
        }
        let chunk_log2 = read_u8(r)?;
        if !(MIN_CHUNK_LOG2..=MAX_CHUNK_LOG2).contains(&chunk_log2) {
            return Err(Error::MalformedHeader("taille de bloc hors limites"));
        }
        let flags = Flags::from_byte(read_u8(r)?)?;
        let slot_count = usize::from(read_u8(r)?);
        if slot_count == 0 || slot_count > MAX_SLOTS {
            return Err(Error::MalformedHeader(
                "nombre d'emplacements de clé invalide",
            ));
        }
        let mut slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            slots.push(Self::read_slot(r)?);
        }
        let payload_salt = read_array(r)?;
        let nonce_prefix = read_array(r)?;
        let mac = read_array(r)?;
        Ok(Self {
            chunk_log2,
            flags,
            slots,
            payload_salt,
            nonce_prefix,
            mac,
        })
    }

    fn read_slot<R: Read + ?Sized>(r: &mut R) -> Result<Slot> {
        let ty = read_u8(r)?;
        let len = read_u16(r)?;
        let expected = match ty {
            SLOT_PASSWORD => SLOT_PASSWORD_LEN,
            SLOT_RECOVERY => SLOT_RECOVERY_LEN,
            SLOT_KEYFILE => SLOT_KEYFILE_LEN,
            SLOT_ADDRESS => SLOT_ADDRESS_LEN,
            other => return Err(Error::UnsupportedSlot(other)),
        };
        if len != expected {
            return Err(Error::MalformedHeader(
                "taille d'emplacement de clé incorrecte",
            ));
        }
        Ok(match ty {
            SLOT_PASSWORD => {
                let m = read_u32(r)?;
                let t = read_u32(r)?;
                let p = read_u8(r)?;
                let params = Argon2Params::new(m, t, p)?;
                Slot::Password {
                    params,
                    salt: read_array(r)?,
                    nonce: read_array(r)?,
                    wrapped: read_array(r)?,
                }
            }
            SLOT_RECOVERY => Slot::Recovery {
                ephemeral: read_array(r)?,
                nonce: read_array(r)?,
                wrapped: read_array(r)?,
            },
            SLOT_ADDRESS => Slot::Address {
                ciphertext: Box::new(read_array(r)?),
                nonce: read_array(r)?,
                wrapped: read_array(r)?,
            },
            _ => Slot::KeyFile {
                salt: read_array(r)?,
                nonce: read_array(r)?,
                wrapped: read_array(r)?,
            },
        })
    }
}
