//! Chiffrement par blocs : construction STREAM (Hoang, Reyhanitabar, Rogaway, Vizár 2015)
//! via `aead-stream::StreamBE32` sur XChaCha20-Poly1305.
//!
//! Nonce de 24 octets = préfixe aléatoire de 19 octets || compteur 32 bits BE || drapeau « dernier ».
//! Toute réorganisation, suppression, duplication ou troncature de bloc fait échouer l'authentification.

use std::io::{ErrorKind, Read, Write};

use aead_stream::{StreamBE32, StreamPrimitive};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::sender::{SENDER_LEN, Sender, SenderBox};

/// Taille du tag Poly1305.
pub const TAG_LEN: usize = 16;
/// Taille de la somme de contrôle finale (SHA-256).
pub const FOOTER_LEN: usize = 32;

pub(crate) type Stream = StreamBE32<XChaCha20Poly1305>;

pub(crate) fn make_stream(key: &[u8; 32], nonce_prefix: &[u8; 19]) -> Result<Stream> {
    use aead_stream::NewStream;
    let aead = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Crypto)?;
    let prefix = aead_stream::Nonce::<XChaCha20Poly1305, Stream>::try_from(&nonce_prefix[..])
        .map_err(|_| Error::Crypto)?;
    Ok(Stream::from_aead(aead, &prefix))
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Écrivain qui calcule le SHA-256 de tout ce qui passe.
pub(crate) struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    /// SHA-256 de ce qui est déjà écrit.
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.hasher.clone().finalize().into()
    }

    /// Ajoute la somme de contrôle finale et rend l'écrivain interne.
    pub(crate) fn finish(mut self) -> Result<(W, u64)> {
        let digest = self.hasher.finalize();
        self.inner.write_all(&digest)?;
        self.inner.flush()?;
        Ok((self.inner, self.written + len_u64(FOOTER_LEN)))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.written += len_u64(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Lit jusqu'à `limit` octets supplémentaires dans `buf` (s'arrête seulement à la fin du flux).
fn read_up_to<R: Read + ?Sized>(r: &mut R, buf: &mut Vec<u8>, limit: usize) -> Result<()> {
    r.take(len_u64(limit)).read_to_end(buf)?;
    Ok(())
}

/// Lit un seul octet ; `None` à la fin du flux.
fn read_one<R: Read + ?Sized>(r: &mut R) -> Result<Option<u8>> {
    let mut one = [0u8; 1];
    loop {
        match r.read(&mut one) {
            Ok(0) => return Ok(None),
            Ok(_) => {
                let [b] = one;
                one.zeroize();
                return Ok(Some(b));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// Chiffre tout `input` en blocs STREAM. Retourne la taille du texte clair.
pub(crate) fn encrypt_payload<R: Read + ?Sized, W: Write + ?Sized>(
    stream: &Stream,
    chunk_size: usize,
    input: &mut R,
    output: &mut W,
    progress: &mut dyn FnMut(u64),
) -> Result<u64> {
    let mut buf = Zeroizing::new(Vec::with_capacity(chunk_size + TAG_LEN));
    let mut carry: Option<u8> = None;
    let mut position: u32 = 0;
    let mut total: u64 = 0;
    loop {
        buf.clear();
        if let Some(b) = carry.take() {
            buf.push(b);
        }
        let missing = chunk_size - buf.len();
        read_up_to(input, &mut buf, missing)?;
        // Un bloc est le dernier si le flux s'arrête ici (lecture d'un octet d'avance).
        let last = if buf.len() < chunk_size {
            true
        } else {
            carry = read_one(input)?;
            carry.is_none()
        };
        total += len_u64(buf.len());
        stream
            .encrypt_in_place(position, last, &[], &mut *buf)
            .map_err(|_| Error::Crypto)?;
        output.write_all(&buf)?;
        progress(total);
        if last {
            return Ok(total);
        }
        // Le compteur maximal est réservé : on refuse plutôt que de boucler.
        position = position
            .checked_add(1)
            .filter(|p| *p != u32::MAX)
            .ok_or(Error::TooLarge)?;
    }
}

/// Parcourt les blocs chiffrés avec une fenêtre d'avance pour isoler la fin du fichier :
/// expéditeur (si le fichier est signé), puis somme finale.
struct ChunkReader<'a, R: Read + ?Sized> {
    input: &'a mut R,
    window: Vec<u8>,
    ct_chunk: usize,
    tail_len: usize,
    hasher: Sha256,
    position: u32,
}

enum Chunk {
    Middle(Vec<u8>),
    Last {
        data: Vec<u8>,
        footer_ok: bool,
        /// SHA-256 de l'en-tête et de tous les blocs.
        digest: [u8; 32],
        tail: Vec<u8>,
    },
}

impl<'a, R: Read + ?Sized> ChunkReader<'a, R> {
    fn new(input: &'a mut R, chunk_size: usize, header_bytes: &[u8], signed: bool) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(header_bytes);
        let ct_chunk = chunk_size + TAG_LEN;
        let tail_len = FOOTER_LEN + if signed { SENDER_LEN } else { 0 };
        Self {
            input,
            window: Vec::with_capacity(ct_chunk + tail_len + 1),
            ct_chunk,
            tail_len,
            hasher,
            position: 0,
        }
    }

    fn next_chunk(&mut self) -> Result<Chunk> {
        let want = self.ct_chunk + self.tail_len + 1;
        let missing = want.saturating_sub(self.window.len());
        read_up_to(self.input, &mut self.window, missing)?;
        if self.window.len() >= want {
            let data: Vec<u8> = self.window.drain(..self.ct_chunk).collect();
            self.hasher.update(&data);
            return Ok(Chunk::Middle(data));
        }
        if self.window.len() < TAG_LEN + self.tail_len {
            return Err(Error::Truncated);
        }
        let tail = self.window.split_off(self.window.len() - self.tail_len);
        let data = core::mem::take(&mut self.window);
        self.hasher.update(&data);
        let digest = self.hasher.clone().finalize().into();
        let (sender, footer) = tail.split_at(self.tail_len - FOOTER_LEN);
        self.hasher.update(sender);
        let sum = core::mem::take(&mut self.hasher).finalize();
        let footer_ok = sum.as_slice().ct_eq(footer).unwrap_u8() == 1;
        Ok(Chunk::Last {
            data,
            footer_ok,
            digest,
            tail,
        })
    }

    fn advance(&mut self) -> Result<()> {
        self.position = self
            .position
            .checked_add(1)
            .filter(|p| *p != u32::MAX)
            .ok_or(Error::TooLarge)?;
        Ok(())
    }
}

/// Reçoit chaque bloc authentifié : (chiffré, clair).
type ChunkSink<'a> = dyn FnMut(&[u8], &[u8]) -> Result<()> + 'a;

/// Parcourt, déchiffre et authentifie chaque bloc ; `sink` reçoit (chiffré, clair).
/// Le dernier bloc, la somme finale et l'expéditeur (`sender`, si le fichier est signé) sont
/// vérifiés avant l'appel final à `sink`.
fn authenticate_stream<R: Read + ?Sized>(
    stream: &Stream,
    chunk_size: usize,
    header_bytes: &[u8],
    sender: Option<&SenderBox>,
    input: &mut R,
    sink: &mut ChunkSink<'_>,
) -> Result<(u64, Option<Sender>)> {
    let mut reader = ChunkReader::new(input, chunk_size, header_bytes, sender.is_some());
    let mut total: u64 = 0;
    loop {
        let position = reader.position;
        match reader.next_chunk()? {
            Chunk::Middle(data) => {
                let mut buf = Zeroizing::new(data.clone());
                stream
                    .decrypt_in_place(position, false, &[], &mut *buf)
                    .map_err(|_| Error::PayloadAuthFailed { chunk: position })?;
                total += len_u64(buf.len());
                sink(&data, &buf)?;
                reader.advance()?;
            }
            Chunk::Last {
                data,
                footer_ok,
                digest,
                tail,
            } => {
                let mut buf = Zeroizing::new(data.clone());
                if stream
                    .decrypt_in_place(position, true, &[], &mut *buf)
                    .is_err()
                {
                    // Diagnostic : le fichier a-t-il été coupé pile entre deux blocs ?
                    let mut probe = Zeroizing::new(data);
                    probe.extend_from_slice(&tail);
                    let cut = probe.len() == reader.ct_chunk
                        && stream
                            .decrypt_in_place(position, false, &[], &mut *probe)
                            .is_ok();
                    return Err(if cut {
                        Error::Truncated
                    } else {
                        Error::PayloadAuthFailed { chunk: position }
                    });
                }
                if buf.is_empty() && position != 0 {
                    return Err(Error::MalformedPayload("bloc final vide"));
                }
                if !footer_ok {
                    return Err(Error::ChecksumMismatch);
                }
                let sender = sender
                    .map(|s| s.open(tail.get(..SENDER_LEN).unwrap_or_default(), &digest))
                    .transpose()?;
                total += len_u64(buf.len());
                sink(&data, &buf)?;
                return Ok((total, sender));
            }
        }
    }
}

/// Déchiffre et authentifie le flux. Les données sont écrites au fil de l'eau :
/// l'appelant DOIT écrire dans un emplacement temporaire et ne le valider que si
/// la fonction renvoie `Ok` (le dernier bloc et la somme finale sont vérifiés en dernier).
pub(crate) fn decrypt_payload<R: Read + ?Sized, W: Write + ?Sized>(
    stream: &Stream,
    chunk_size: usize,
    header_bytes: &[u8],
    sender: Option<&SenderBox>,
    input: &mut R,
    output: &mut W,
    progress: &mut dyn FnMut(u64),
) -> Result<(u64, Option<Sender>)> {
    let mut done: u64 = 0;
    let found = authenticate_stream(
        stream,
        chunk_size,
        header_bytes,
        sender,
        input,
        &mut |_, plain| {
            output.write_all(plain)?;
            done += len_u64(plain.len());
            progress(done);
            Ok(())
        },
    )?;
    output.flush()?;
    Ok(found)
}

/// Recopie les blocs chiffrés à l'identique après les avoir authentifiés. L'expéditeur est vérifié
/// mais pas recopié : sa signature couvre l'ancien en-tête.
pub(crate) fn copy_payload_verified<R: Read + ?Sized, W: Write + ?Sized>(
    stream: &Stream,
    chunk_size: usize,
    header_bytes: &[u8],
    sender: Option<&SenderBox>,
    input: &mut R,
    output: &mut W,
    progress: &mut dyn FnMut(u64),
) -> Result<(u64, Option<Sender>)> {
    let mut done: u64 = 0;
    authenticate_stream(
        stream,
        chunk_size,
        header_bytes,
        sender,
        input,
        &mut |cipher, plain| {
            output.write_all(cipher)?;
            done += len_u64(plain.len());
            progress(done);
            Ok(())
        },
    )
}

/// Rapport de vérification structurelle (sans clé).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructureReport {
    /// Nombre de blocs chiffrés.
    pub chunks: u64,
    /// Taille approximative du contenu (texte clair), en octets.
    pub plaintext_len: u64,
}

/// Vérifie la structure et la somme finale SANS clé. Détecte la corruption
/// accidentelle, pas une modification malveillante (un attaquant peut recalculer la somme).
pub(crate) fn verify_structure<R: Read + ?Sized>(
    chunk_size: usize,
    header_bytes: &[u8],
    signed: bool,
    input: &mut R,
) -> Result<StructureReport> {
    let mut reader = ChunkReader::new(input, chunk_size, header_bytes, signed);
    let mut chunks: u64 = 0;
    let mut plaintext_len: u64 = 0;
    loop {
        match reader.next_chunk()? {
            Chunk::Middle(data) => {
                chunks += 1;
                plaintext_len += len_u64(data.len() - TAG_LEN);
                reader.advance()?;
            }
            Chunk::Last {
                data, footer_ok, ..
            } => {
                if !footer_ok {
                    return Err(Error::ChecksumMismatch);
                }
                if data.len() == TAG_LEN && chunks != 0 {
                    return Err(Error::MalformedPayload("bloc final vide"));
                }
                chunks += 1;
                plaintext_len += len_u64(data.len() - TAG_LEN);
                return Ok(StructureReport {
                    chunks,
                    plaintext_len,
                });
            }
        }
    }
}
