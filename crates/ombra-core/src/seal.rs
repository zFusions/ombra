//! Assemblage : clé de fichier, emplacements de clé, MAC d'en-tête, flux chiffré.

use core::fmt;
use std::io::{Read, Write};

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::header::{
    DEFAULT_CHUNK_LOG2, Flags, Header, MAX_CHUNK_LOG2, MAX_SLOTS, MIN_CHUNK_LOG2, Slot, WRAPPED_LEN,
};
use crate::kdf::Argon2Params;
use crate::keys::{Address, AddressSecret, KeyFile, RecoveryPublicKey, RecoverySecret};
use crate::rand::{OsRandom, RandomSource};
use crate::sender::{Sender, SenderBox};
use crate::stream::{self, HashingWriter, StructureReport};

type Key32 = Zeroizing<[u8; 32]>;

const INFO_HEADER_MAC: &[u8] = b"ombra/v1/header-mac";
const INFO_PAYLOAD: &[u8] = b"ombra/v1/payload";
const INFO_SENDER: &[u8] = b"ombra/v1/sender";
const INFO_RECOVERY: &[u8] = b"ombra/v1/recovery";
const INFO_KEYFILE: &[u8] = b"ombra/v1/keyfile";
const INFO_ADDRESS_SLOT: &[u8] = b"ombra/v1/address";
const AAD_SLOT: &[u8] = b"ombra/v1/slot";

pub(crate) fn hkdf32(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> Result<Key32> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, out.as_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(out)
}

/// Clé de contenu (256 bits, unique par fichier). Ne s'obtient qu'en ouvrant un en-tête.
pub struct FileKey(Key32);

impl FileKey {
    fn generate(rng: &mut dyn RandomSource) -> Result<Self> {
        let mut k = Zeroizing::new([0u8; 32]);
        rng.fill(k.as_mut())?;
        Ok(Self(k))
    }

    fn header_mac(&self, data: &[u8]) -> Result<Hmac<Sha256>> {
        let key = hkdf32(None, self.0.as_ref(), INFO_HEADER_MAC)?;
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(key.as_ref()).map_err(|_| Error::Crypto)?;
        mac.update(data);
        Ok(mac)
    }

    fn payload_key(&self, salt: &[u8; 16]) -> Result<Key32> {
        hkdf32(Some(salt), self.0.as_ref(), INFO_PAYLOAD)
    }

    fn sender_box(&self, header: &Header) -> Result<Option<SenderBox>> {
        if !header.flags.signed {
            return Ok(None);
        }
        let key = hkdf32(Some(&header.payload_salt), self.0.as_ref(), INFO_SENDER)?;
        SenderBox::new(&key).map(Some)
    }
}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileKey([masqué])")
    }
}

/// Destinataire : une méthode d'accès pour laquelle la clé de fichier est enveloppée.
pub enum Recipient<'a> {
    /// Mot de passe, dérivé avec Argon2id.
    Password {
        /// Mot de passe (UTF-8 conseillé).
        password: &'a [u8],
        /// Paramètres Argon2id.
        params: Argon2Params,
    },
    /// Clé publique de récupération.
    Recovery(&'a RecoveryPublicKey),
    /// Fichier clé.
    KeyFile(&'a KeyFile),
    /// Adresse de partage. Ne se combine pas avec [`Recipient::Recovery`].
    Address(&'a Address),
}

impl fmt::Debug for Recipient<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password { params, .. } => write!(f, "Recipient::Password([masqué], {params:?})"),
            Self::Recovery(p) => write!(f, "Recipient::Recovery({p:?})"),
            Self::KeyFile(_) => f.write_str("Recipient::KeyFile([masqué])"),
            Self::Address(a) => write!(f, "Recipient::Address({a:?})"),
        }
    }
}

/// Identité : un secret capable d'ouvrir un emplacement de clé.
pub enum Identity<'a> {
    /// Mot de passe.
    Password(&'a [u8]),
    /// Secret de récupération.
    Recovery(&'a RecoverySecret),
    /// Fichier clé.
    KeyFile(&'a KeyFile),
    /// Secret d'une adresse de partage.
    Address(&'a AddressSecret),
}

impl fmt::Debug for Identity<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Password(_) => "Identity::Password([masqué])",
            Self::Recovery(_) => "Identity::Recovery([masqué])",
            Self::KeyFile(_) => "Identity::KeyFile([masqué])",
            Self::Address(_) => "Identity::Address([masqué])",
        })
    }
}

/// Options de scellement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealOptions {
    /// Taille de bloc en puissance de 2 (16 à 24).
    pub chunk_log2: u8,
    /// Indicateurs de contenu.
    pub flags: Flags,
}

impl Default for SealOptions {
    fn default() -> Self {
        Self {
            chunk_log2: DEFAULT_CHUNK_LOG2,
            flags: Flags::default(),
        }
    }
}

/// Résumé d'un scellement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealSummary {
    /// Octets de contenu chiffrés.
    pub plaintext_len: u64,
    /// Taille totale du fichier produit.
    pub sealed_len: u64,
}

/// Résultat d'un déchiffrement complet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    /// Octets de contenu déchiffrés.
    pub plaintext_len: u64,
    /// Expéditeur, si le fichier est signé (signature vérifiée).
    pub sender: Option<Sender>,
}

/// Donnée authentifiée d'un emplacement : son type et ses paramètres. Le reste de
/// l'en-tête est protégé par le MAC, ce qui permet de distinguer « mauvaise clé »
/// et « en-tête modifié ».
fn slot_aad(slot: &Slot) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_SLOT.len() + 64);
    aad.extend_from_slice(AAD_SLOT);
    aad.extend_from_slice(&slot.type_and_params());
    aad
}

fn wrap_key(
    kek: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    fk: &FileKey,
) -> Result<[u8; WRAPPED_LEN]> {
    let cipher = XChaCha20Poly1305::new_from_slice(kek).map_err(|_| Error::Crypto)?;
    let mut buf = Zeroizing::new(*fk.0);
    let tag = cipher
        .encrypt_inout_detached(&XNonce::from(*nonce), aad, buf.as_mut_slice().into())
        .map_err(|_| Error::Crypto)?;
    let mut out = [0u8; WRAPPED_LEN];
    let (ct, t) = out.split_at_mut(32);
    ct.copy_from_slice(buf.as_ref());
    t.copy_from_slice(tag.as_slice());
    Ok(out)
}

fn unwrap_key(
    kek: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    wrapped: &[u8; WRAPPED_LEN],
) -> Option<FileKey> {
    let cipher = XChaCha20Poly1305::new_from_slice(kek).ok()?;
    let (ct, t) = wrapped.split_at(32);
    let tag = Tag::try_from(t).ok()?;
    let mut buf = Zeroizing::new([0u8; 32]);
    buf.copy_from_slice(ct);
    cipher
        .decrypt_inout_detached(&XNonce::from(*nonce), aad, buf.as_mut_slice().into(), &tag)
        .ok()?;
    Some(FileKey(buf))
}

fn recovery_kek(shared: &[u8; 32], ephemeral: &[u8; 32], recipient: &[u8; 32]) -> Result<Key32> {
    let mut salt = [0u8; 64];
    let (a, b) = salt.split_at_mut(32);
    a.copy_from_slice(ephemeral);
    b.copy_from_slice(recipient);
    hkdf32(Some(&salt), shared, INFO_RECOVERY)
}

fn make_slot(recipient: &Recipient<'_>, fk: &FileKey, rng: &mut dyn RandomSource) -> Result<Slot> {
    let mut nonce = [0u8; 24];
    rng.fill(&mut nonce)?;
    let (mut slot, kek) = match recipient {
        Recipient::Password { password, params } => {
            let mut salt = [0u8; 16];
            rng.fill(&mut salt)?;
            let kek = params.derive(password, &salt)?;
            (
                Slot::Password {
                    params: *params,
                    salt,
                    nonce,
                    wrapped: [0; WRAPPED_LEN],
                },
                kek,
            )
        }
        Recipient::Recovery(public) => {
            let mut eph_bytes = Zeroizing::new([0u8; 32]);
            rng.fill(eph_bytes.as_mut())?;
            let eph = StaticSecret::from(*eph_bytes);
            let eph_pub = PublicKey::from(&eph);
            let shared = eph.diffie_hellman(public.inner());
            if !shared.was_contributory() {
                return Err(Error::InvalidKeyEncoding(
                    "clé publique de récupération invalide",
                ));
            }
            let kek = recovery_kek(
                shared.as_bytes(),
                eph_pub.as_bytes(),
                public.inner().as_bytes(),
            )?;
            (
                Slot::Recovery {
                    ephemeral: eph_pub.to_bytes(),
                    nonce,
                    wrapped: [0; WRAPPED_LEN],
                },
                kek,
            )
        }
        Recipient::KeyFile(kf) => {
            let mut salt = [0u8; 16];
            rng.fill(&mut salt)?;
            let kek = hkdf32(Some(&salt), kf.bytes(), INFO_KEYFILE)?;
            (
                Slot::KeyFile {
                    salt,
                    nonce,
                    wrapped: [0; WRAPPED_LEN],
                },
                kek,
            )
        }
        Recipient::Address(address) => {
            let (ciphertext, shared) = address.encapsulate(rng)?;
            (
                Slot::Address {
                    ciphertext: Box::new(ciphertext),
                    nonce,
                    wrapped: [0; WRAPPED_LEN],
                },
                hkdf32(None, shared.as_ref(), INFO_ADDRESS_SLOT)?,
            )
        }
    };
    let wrapped = wrap_key(&kek, &nonce, &slot_aad(&slot), fk)?;
    slot.set_wrapped(wrapped);
    Ok(slot)
}

/// Chiffre `input` vers `output` pour les destinataires donnés.
///
/// `output` reçoit un fichier complet ; l'appelant doit écrire dans un fichier
/// temporaire et le renommer seulement si la fonction renvoie `Ok`.
pub fn seal<R: Read + ?Sized, W: Write>(
    options: SealOptions,
    recipients: &[Recipient<'_>],
    input: &mut R,
    output: W,
    progress: &mut dyn FnMut(u64),
) -> Result<SealSummary> {
    seal_with_rng(
        options,
        None,
        recipients,
        input,
        output,
        progress,
        &mut OsRandom,
    )
}

/// Comme [`seal`], en signant tout le fichier chiffré au nom de `sender`. Un destinataire ne peut
/// donc ni changer le contenu, ni transmettre le fichier à quelqu'un d'autre sous ce nom.
pub fn seal_signed<R: Read + ?Sized, W: Write>(
    options: SealOptions,
    sender: &AddressSecret,
    recipients: &[Recipient<'_>],
    input: &mut R,
    output: W,
    progress: &mut dyn FnMut(u64),
) -> Result<SealSummary> {
    seal_with_rng(
        options,
        Some(sender),
        recipients,
        input,
        output,
        progress,
        &mut OsRandom,
    )
}

pub(crate) fn seal_with_rng<R: Read + ?Sized, W: Write>(
    options: SealOptions,
    sender: Option<&AddressSecret>,
    recipients: &[Recipient<'_>],
    input: &mut R,
    output: W,
    progress: &mut dyn FnMut(u64),
    rng: &mut dyn RandomSource,
) -> Result<SealSummary> {
    check_recipients(recipients)?;
    if !(MIN_CHUNK_LOG2..=MAX_CHUNK_LOG2).contains(&options.chunk_log2) {
        return Err(Error::InvalidParams("taille de bloc hors limites"));
    }
    let fk = FileKey::generate(rng)?;
    let slots = recipients
        .iter()
        .map(|r| make_slot(r, &fk, rng))
        .collect::<Result<Vec<_>>>()?;
    let mut payload_salt = [0u8; 16];
    rng.fill(&mut payload_salt)?;
    let mut nonce_prefix = [0u8; 19];
    rng.fill(&mut nonce_prefix)?;
    let mut header = Header {
        chunk_log2: options.chunk_log2,
        flags: Flags {
            signed: sender.is_some(),
            ..options.flags
        },
        slots,
        payload_salt,
        nonce_prefix,
        mac: [0; 32],
    };
    let tag = fk
        .header_mac(&header.authenticated_bytes())?
        .finalize()
        .into_bytes();
    header.mac.copy_from_slice(tag.as_slice());

    let mut out = HashingWriter::new(output);
    out.write_all(&header.to_bytes())?;
    let payload_key = fk.payload_key(&header.payload_salt)?;
    let stream = stream::make_stream(&payload_key, &header.nonce_prefix)?;
    let plaintext_len =
        stream::encrypt_payload(&stream, header.chunk_size(), input, &mut out, progress)?;
    if let (Some(secret), Some(sender_box)) = (sender, fk.sender_box(&header)?) {
        let sealed = sender_box.seal(secret, &out.digest())?;
        out.write_all(&sealed)?;
    }
    let (_, sealed_len) = out.finish()?;
    Ok(SealSummary {
        plaintext_len,
        sealed_len,
    })
}

impl Header {
    /// Tente d'ouvrir un emplacement avec chacune des identités, puis vérifie le MAC d'en-tête.
    ///
    /// Erreurs : [`Error::NoMatchingKey`] si aucune identité ne convient,
    /// [`Error::HeaderAuthFailed`] si la clé est bonne mais l'en-tête modifié.
    pub fn unlock(&self, identities: &[Identity<'_>]) -> Result<FileKey> {
        for identity in identities {
            for slot in &self.slots {
                let kek = match (identity, slot) {
                    (Identity::Password(pw), Slot::Password { params, salt, .. }) => {
                        params.derive(pw, salt)?
                    }
                    (Identity::Recovery(secret), Slot::Recovery { ephemeral, .. }) => {
                        let shared = secret.inner().diffie_hellman(&PublicKey::from(*ephemeral));
                        if !shared.was_contributory() {
                            continue;
                        }
                        let ours = secret.public_key();
                        recovery_kek(shared.as_bytes(), ephemeral, ours.inner().as_bytes())?
                    }
                    (Identity::KeyFile(kf), Slot::KeyFile { salt, .. }) => {
                        hkdf32(Some(salt), kf.bytes(), INFO_KEYFILE)?
                    }
                    (Identity::Address(secret), Slot::Address { ciphertext, .. }) => {
                        let Some(shared) = secret.decapsulate(ciphertext) else {
                            continue;
                        };
                        hkdf32(None, shared.as_ref(), INFO_ADDRESS_SLOT)?
                    }
                    _ => continue,
                };
                if let Some(fk) = unwrap_key(&kek, slot.nonce(), &slot_aad(slot), slot.wrapped()) {
                    self.verify_mac(&fk)?;
                    return Ok(fk);
                }
            }
        }
        Err(Error::NoMatchingKey)
    }

    fn verify_mac(&self, fk: &FileKey) -> Result<()> {
        fk.header_mac(&self.authenticated_bytes())?
            .verify_slice(&self.mac)
            .map_err(|_| Error::HeaderAuthFailed)
    }

    /// Déchiffre le flux qui suit l'en-tête. Le MAC d'en-tête est revérifié avec `key`.
    ///
    /// Les données sont écrites au fil de l'eau : n'utilisez le résultat que si la
    /// fonction renvoie `Ok` (écriture dans un temporaire puis renommage).
    pub fn decrypt_payload<R: Read + ?Sized, W: Write + ?Sized>(
        &self,
        key: &FileKey,
        input: &mut R,
        output: &mut W,
        progress: &mut dyn FnMut(u64),
    ) -> Result<Payload> {
        self.verify_mac(key)?;
        let payload_key = key.payload_key(&self.payload_salt)?;
        let stream = stream::make_stream(&payload_key, &self.nonce_prefix)?;
        let (plaintext_len, sender) = stream::decrypt_payload(
            &stream,
            self.chunk_size(),
            &self.to_bytes(),
            key.sender_box(self)?.as_ref(),
            input,
            output,
            progress,
        )?;
        Ok(Payload {
            plaintext_len,
            sender,
        })
    }

    /// Vérifie la structure et la somme finale sans clé (corruption accidentelle seulement).
    pub fn verify_structure<R: Read + ?Sized>(&self, input: &mut R) -> Result<StructureReport> {
        stream::verify_structure(
            self.chunk_size(),
            &self.to_bytes(),
            self.flags.signed,
            input,
        )
    }
}

/// Change les méthodes d'accès d'un fichier sans le déchiffrer sur disque :
/// la clé de fichier est ré-enveloppée pour `recipients`, chaque bloc est
/// authentifié puis recopié à l'identique.
///
/// La signature de l'expéditeur couvrait les anciens accès : elle est vérifiée, puis retirée.
///
/// La clé de contenu ne change pas : une ancienne copie du fichier reste ouvrable
/// avec les anciennes méthodes. Pour révoquer un secret compromis, rechiffrez
/// entièrement avec [`seal`].
pub fn rekey<R: Read + ?Sized, W: Write>(
    identities: &[Identity<'_>],
    recipients: &[Recipient<'_>],
    input: &mut R,
    output: W,
    progress: &mut dyn FnMut(u64),
) -> Result<SealSummary> {
    rekey_with_rng(
        identities,
        recipients,
        input,
        output,
        progress,
        &mut OsRandom,
    )
}

pub(crate) fn rekey_with_rng<R: Read + ?Sized, W: Write>(
    identities: &[Identity<'_>],
    recipients: &[Recipient<'_>],
    input: &mut R,
    output: W,
    progress: &mut dyn FnMut(u64),
    rng: &mut dyn RandomSource,
) -> Result<SealSummary> {
    check_recipients(recipients)?;
    let old = Header::read(input)?;
    let fk = old.unlock(identities)?;
    let slots = recipients
        .iter()
        .map(|r| make_slot(r, &fk, rng))
        .collect::<Result<Vec<_>>>()?;
    let mut header = Header {
        slots,
        mac: [0; 32],
        flags: Flags {
            signed: false,
            ..old.flags
        },
        ..old.clone()
    };
    let tag = fk
        .header_mac(&header.authenticated_bytes())?
        .finalize()
        .into_bytes();
    header.mac.copy_from_slice(tag.as_slice());

    let mut out = HashingWriter::new(output);
    out.write_all(&header.to_bytes())?;
    let payload_key = fk.payload_key(&old.payload_salt)?;
    let stream = stream::make_stream(&payload_key, &old.nonce_prefix)?;
    let (plaintext_len, _) = stream::copy_payload_verified(
        &stream,
        old.chunk_size(),
        &old.to_bytes(),
        fk.sender_box(&old)?.as_ref(),
        input,
        &mut out,
        progress,
    )?;
    let (_, sealed_len) = out.finish()?;
    Ok(SealSummary {
        plaintext_len,
        sealed_len,
    })
}

fn check_recipients(recipients: &[Recipient<'_>]) -> Result<()> {
    if recipients.is_empty() {
        return Err(Error::InvalidParams(
            "au moins une méthode d'accès est requise",
        ));
    }
    if recipients.len() > MAX_SLOTS {
        return Err(Error::InvalidParams("8 méthodes d'accès au maximum"));
    }
    // Un seul accès X25519 suffirait à un ordinateur quantique : il annulerait l'adresse.
    if recipients
        .iter()
        .any(|r| matches!(r, Recipient::Address(_)))
        && recipients
            .iter()
            .any(|r| matches!(r, Recipient::Recovery(_)))
    {
        return Err(Error::InvalidParams(
            "une adresse ombra ne se combine pas avec une clé de récupération X25519",
        ));
    }
    Ok(())
}

/// Ouvre un fichier complet en une étape : en-tête, déverrouillage, déchiffrement.
pub fn open<R: Read + ?Sized, W: Write + ?Sized>(
    identities: &[Identity<'_>],
    input: &mut R,
    output: &mut W,
    progress: &mut dyn FnMut(u64),
) -> Result<(Header, Payload)> {
    let header = Header::read(input)?;
    let key = header.unlock(identities)?;
    let payload = header.decrypt_payload(&key, input, output, progress)?;
    Ok((header, payload))
}

#[cfg(test)]
#[path = "seal_tests.rs"]
mod tests;
