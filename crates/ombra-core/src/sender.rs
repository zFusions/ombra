//! Expéditeur d'un fichier : signature Ed25519 de tout le fichier chiffré, elle-même chiffrée.
//! Seul un destinataire peut donc lire qui a envoyé le fichier.

use core::fmt;

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::keys::AddressSecret;

/// Taille ajoutée à un fichier signé : clé de signature, empreinte de la clé X-Wing, signature, tag.
pub const SENDER_LEN: usize = 32 + 32 + 64 + 16;

/// Expéditeur dont la signature a été vérifiée.
#[derive(Clone, PartialEq, Eq)]
pub struct Sender {
    pub(crate) signing: [u8; 32],
    /// Lie la signature à l'adresse entière : l'empreinte affichée est celle de « Mon adresse ».
    pub(crate) kem_hash: [u8; 32],
}

impl Sender {
    /// Empreinte de son adresse (120 bits), à comparer de vive voix.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"ombra/v1/address-fingerprint");
        h.update(self.kem_hash);
        h.update(self.signing);
        let digest = h.finalize();
        let text = data_encoding::BASE32_NOPAD.encode(digest.get(..15).unwrap_or_default());
        let mut out = String::with_capacity(29);
        for (i, c) in text.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }

    fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
        [&b"ombra/v1/sender-signature"[..], &self.kem_hash, digest].concat()
    }
}

impl fmt::Debug for Sender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sender({})", self.fingerprint())
    }
}

/// Chiffre et déchiffre l'expéditeur, avec une clé propre au fichier et utilisée une seule fois :
/// le nonce est donc nul.
pub(crate) struct SenderBox(XChaCha20Poly1305);

impl SenderBox {
    pub(crate) fn new(key: &[u8; 32]) -> Result<Self> {
        XChaCha20Poly1305::new_from_slice(key)
            .map(Self)
            .map_err(|_| Error::Crypto)
    }

    /// `digest` : SHA-256 de l'en-tête et de tous les blocs chiffrés.
    pub(crate) fn seal(&self, secret: &AddressSecret, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let sender = secret.address().sender();
        let signature = secret.sign(&sender.message(digest));
        self.encrypt([&sender.signing[..], &sender.kem_hash, &signature.to_bytes()].concat())
    }

    #[cfg(test)]
    pub(crate) fn encrypt_for_test(&self, body: &[u8]) -> Vec<u8> {
        self.encrypt(body.to_vec()).unwrap_or_default()
    }

    fn encrypt(&self, mut out: Vec<u8>) -> Result<Vec<u8>> {
        let tag = self
            .0
            .encrypt_inout_detached(&XNonce::from([0; 24]), &[], out.as_mut_slice().into())
            .map_err(|_| Error::Crypto)?;
        out.extend_from_slice(tag.as_slice());
        Ok(out)
    }

    pub(crate) fn open(&self, sealed: &[u8], digest: &[u8; 32]) -> Result<Sender> {
        self.try_open(sealed, digest).ok_or(Error::SenderAuthFailed)
    }

    fn try_open(&self, sealed: &[u8], digest: &[u8; 32]) -> Option<Sender> {
        let (body, tag) = sealed.split_last_chunk::<16>()?;
        let mut body = body.to_vec();
        self.0
            .decrypt_inout_detached(
                &XNonce::from([0; 24]),
                &[],
                body.as_mut_slice().into(),
                &Tag::from(*tag),
            )
            .ok()?;
        let (signing, rest) = body.split_first_chunk::<32>()?;
        let (kem_hash, signature) = rest.split_first_chunk::<32>()?;
        let sender = Sender {
            signing: *signing,
            kem_hash: *kem_hash,
        };
        // `verify_strict` refuse aussi les clés faibles, qui valideraient n'importe quel message.
        VerifyingKey::from_bytes(signing)
            .ok()?
            .verify_strict(
                &sender.message(digest),
                &Signature::from_slice(signature).ok()?,
            )
            .ok()?;
        Some(sender)
    }
}
