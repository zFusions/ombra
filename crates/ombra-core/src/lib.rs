//! # ombra-core
//!
//! Noyau cryptographique et format de fichier d'**ombra**, l'outil de chiffrement
//! de fichiers open source.
//!
//! Aucune primitive n'est inventée : XChaCha20-Poly1305 (STREAM-BE32), Argon2id,
//! HKDF-SHA256, HMAC-SHA256, X25519, X-Wing (X25519 + ML-KEM-768) et Ed25519 proviennent des crates
//! `RustCrypto` et `dalek`.
//! Le format est spécifié dans `docs/FORMAT.md`.
//!
//! ```
//! use ombra_core::{seal, open, Identity, KeyFile, Recipient, SealOptions};
//! # fn main() -> ombra_core::Result<()> {
//! let key = KeyFile::generate()?;
//! let mut sealed = Vec::new();
//! seal(SealOptions::default(), &[Recipient::KeyFile(&key)], &mut &b"Bonjour"[..], &mut sealed, &mut |_| {})?;
//! let mut clear = Vec::new();
//! open(&[Identity::KeyFile(&key)], &mut sealed.as_slice(), &mut clear, &mut |_| {})?;
//! assert_eq!(clear, b"Bonjour");
//! # Ok(()) }
//! ```

mod encoding;
mod error;
mod header;
mod kdf;
mod keys;
mod phrase;
mod rand;
mod seal;
mod sender;
mod stream;

pub use error::{Error, Result};
pub use header::{
    DEFAULT_CHUNK_LOG2, FORMAT_VERSION, Flags, Header, MAGIC, MAX_CHUNK_LOG2, MAX_SLOTS,
    MIN_CHUNK_LOG2, SUITE_V1, Slot, SlotKind,
};
pub use kdf::Argon2Params;
pub use keys::{Address, AddressSecret, KeyFile, RecoveryPublicKey, RecoverySecret};
pub use phrase::{PHRASE_WORDS, RecoveryPhrase};
pub use seal::{
    FileKey, Identity, Payload, Recipient, SealOptions, SealSummary, open, rekey, seal, seal_signed,
};
pub use sender::{SENDER_LEN, Sender};
pub use stream::{FOOTER_LEN, StructureReport, TAG_LEN};
