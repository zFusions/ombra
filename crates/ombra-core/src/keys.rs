//! Clés manipulées par l'utilisateur : clé de récupération (X25519), fichier clé et adresse de
//! partage (X-Wing pour recevoir, Ed25519 pour signer).

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use x_wing::{
    CIPHERTEXT_SIZE, Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator,
    ENCAPSULATION_KEY_SIZE, ENCAPSULATION_RANDOMNESS_SIZE, EncapsulationKey, KeyExport,
    TryDecapsulate,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::encoding::{decode_key, decode_long, encode_key, encode_long};
use crate::error::{Error, Result};
use crate::rand::{OsRandom, RandomSource};
use crate::seal::hkdf32;
use crate::sender::Sender;

const PREFIX_RECOVERY_SECRET: &str = "OMR1";
const PREFIX_RECOVERY_PUBLIC: &str = "OMP1";
const PREFIX_KEYFILE: &str = "OMK1";
const PREFIX_ADDRESS: &str = "OMA1";
const INFO_ADDRESS: &[u8] = b"ombra/v1/address-secret";
const INFO_SIGNING: &[u8] = b"ombra/v1/signing-secret";
const ADDRESS_LEN: usize = ENCAPSULATION_KEY_SIZE + 32;

/// Secret de récupération X25519. À imprimer ou noter une seule fois, hors ligne.
pub struct RecoverySecret(StaticSecret);

impl RecoverySecret {
    /// Génère un nouveau secret avec le CSPRNG du système.
    pub fn generate() -> Result<Self> {
        Self::generate_with(&mut OsRandom)
    }

    pub(crate) fn generate_with(rng: &mut dyn RandomSource) -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rng.fill(bytes.as_mut())?;
        Ok(Self(StaticSecret::from(*bytes)))
    }

    /// Clé publique associée, à enregistrer dans la configuration.
    #[must_use]
    pub fn public_key(&self) -> RecoveryPublicKey {
        RecoveryPublicKey(PublicKey::from(&self.0))
    }

    /// Forme texte `OMR1-XXXX-...` (secrète).
    #[must_use]
    pub fn to_encoded(&self) -> Zeroizing<String> {
        encode_key(PREFIX_RECOVERY_SECRET, self.0.as_bytes())
    }

    /// Relit une clé de récupération saisie par l'utilisateur.
    pub fn from_encoded(text: &str) -> Result<Self> {
        let bytes = decode_key(PREFIX_RECOVERY_SECRET, text)?;
        Ok(Self(StaticSecret::from(*bytes)))
    }

    pub(crate) fn from_static(secret: StaticSecret) -> Self {
        Self(secret)
    }

    pub(crate) fn inner(&self) -> &StaticSecret {
        &self.0
    }
}

impl fmt::Debug for RecoverySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoverySecret([masqué])")
    }
}

/// Clé publique de récupération : peut être stockée sans protection.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryPublicKey(PublicKey);

impl RecoveryPublicKey {
    /// Forme texte `OMP1-XXXX-...` (publique).
    #[must_use]
    pub fn to_encoded(&self) -> String {
        encode_key(PREFIX_RECOVERY_PUBLIC, self.0.as_bytes()).to_string()
    }

    /// Relit une clé publique de récupération.
    pub fn from_encoded(text: &str) -> Result<Self> {
        let bytes = decode_key(PREFIX_RECOVERY_PUBLIC, text)?;
        Ok(Self(PublicKey::from(*bytes)))
    }

    pub(crate) fn inner(&self) -> &PublicKey {
        &self.0
    }
}

impl fmt::Debug for RecoveryPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryPublicKey({})", self.to_encoded())
    }
}

/// Secrets d'une adresse de partage (réception et signature), dérivés de la clé personnelle.
#[derive(Clone)]
pub struct AddressSecret {
    kem: DecapsulationKeyRejectNonContrib,
    signing: SigningKey,
}

impl AddressSecret {
    /// Adresse publique correspondante.
    #[must_use]
    pub fn address(&self) -> Address {
        Address {
            kem: self.kem.encapsulation_key().clone(),
            signing: self.signing.verifying_key(),
        }
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Signature {
        self.signing.sign(message)
    }

    /// Secret partagé d'un emplacement, ou `None` si le chiffré est dégénéré. Une mauvaise clé
    /// donne un secret faux : c'est l'AEAD de l'emplacement qui la refuse.
    pub(crate) fn decapsulate(
        &self,
        ciphertext: &[u8; CIPHERTEXT_SIZE],
    ) -> Option<Zeroizing<[u8; 32]>> {
        let shared = self
            .kem
            .try_decapsulate(&Ciphertext::from(*ciphertext))
            .ok()?;
        Some(Zeroizing::new(shared.into()))
    }
}

impl fmt::Debug for AddressSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AddressSecret([masqué])")
    }
}

/// Adresse de partage, publique : clé X-Wing (X25519 et ML-KEM-768) pour chiffrer pour son
/// propriétaire, clé Ed25519 pour reconnaître les fichiers qu'il envoie.
#[derive(Clone, PartialEq, Eq)]
pub struct Address {
    kem: EncapsulationKey,
    signing: VerifyingKey,
}

impl Address {
    /// Forme texte `OMA1-...` (1673 caractères).
    #[must_use]
    pub fn to_encoded(&self) -> String {
        let kem = self.kem.to_bytes();
        encode_long(
            PREFIX_ADDRESS,
            &[kem.as_slice(), self.signing.as_bytes()].concat(),
        )
    }

    /// Relit une adresse.
    pub fn from_encoded(text: &str) -> Result<Self> {
        let invalid = Error::InvalidKeyEncoding("clé d'adresse invalide");
        let bytes = decode_long::<ADDRESS_LEN>(PREFIX_ADDRESS, text)?;
        let parts = bytes.split_last_chunk::<32>().and_then(|(kem, signing)| {
            Some(Self {
                kem: EncapsulationKey::try_from(kem).ok()?,
                signing: VerifyingKey::from_bytes(signing)
                    .ok()
                    .filter(|k| !k.is_weak())?,
            })
        });
        parts.ok_or(invalid)
    }

    /// Contenu d'un fichier adresse, avec un commentaire explicatif.
    #[must_use]
    pub fn to_file_contents(&self) -> String {
        format!(
            "# Adresse ombra v1 (publique) : elle sert à chiffrer pour son propriétaire et à reconnaître ses envois.\n{}\n",
            self.to_encoded()
        )
    }

    /// Relit un fichier adresse (lignes `#` ignorées, retours à la ligne ajoutés en route tolérés).
    pub fn from_file_contents(contents: &str) -> Result<Self> {
        let kept: String = contents
            .trim_start_matches('\u{feff}')
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect();
        Self::from_encoded(&kept)
    }

    /// Expéditeur correspondant : c'est lui qu'on compare à la signature d'un fichier reçu.
    #[must_use]
    pub fn sender(&self) -> Sender {
        Sender {
            signing: self.signing.to_bytes(),
            kem_hash: Sha256::digest(self.kem.to_bytes()).into(),
        }
    }

    /// Empreinte courte (120 bits) de toute l'adresse, à comparer de vive voix avec le propriétaire.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.sender().fingerprint()
    }

    /// Crée un secret partagé pour le propriétaire de l'adresse, et le chiffré qui le lui transmet.
    pub(crate) fn encapsulate(
        &self,
        rng: &mut dyn RandomSource,
    ) -> Result<([u8; CIPHERTEXT_SIZE], Zeroizing<[u8; 32]>)> {
        let mut seed = Zeroizing::new([0u8; ENCAPSULATION_RANDOMNESS_SIZE]);
        rng.fill(seed.as_mut())?;
        // 64 octets neufs du CSPRNG à chaque appel, comme `encapsulate_with_rng`.
        let (ciphertext, shared) = self.kem.encapsulate_deterministic((&*seed).into());
        Ok((ciphertext.into(), Zeroizing::new(shared.into())))
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", self.fingerprint())
    }
}

/// Fichier clé : 256 bits aléatoires, prioritaires sur le mot de passe.
#[derive(Clone)]
pub struct KeyFile(Zeroizing<[u8; 32]>);

impl KeyFile {
    /// Génère une nouvelle clé aléatoire.
    pub fn generate() -> Result<Self> {
        Self::generate_with(&mut OsRandom)
    }

    pub(crate) fn generate_with(rng: &mut dyn RandomSource) -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rng.fill(bytes.as_mut())?;
        Ok(Self(bytes))
    }

    /// Forme texte `OMK1-XXXX-...` (secrète).
    #[must_use]
    pub fn to_encoded(&self) -> Zeroizing<String> {
        encode_key(PREFIX_KEYFILE, &self.0)
    }

    /// Contenu complet d'un fichier clé, avec un commentaire explicatif.
    #[must_use]
    pub fn to_file_contents(&self) -> Zeroizing<String> {
        let mut s = Zeroizing::new(String::from(
            "# Fichier clé ombra v1. SECRET : ne le partagez pas.\n",
        ));
        s.push_str(&self.to_encoded());
        s.push('\n');
        s
    }

    /// Relit une clé texte.
    pub fn from_encoded(text: &str) -> Result<Self> {
        Ok(Self(decode_key(PREFIX_KEYFILE, text)?))
    }

    /// Relit le contenu d'un fichier clé (lignes `#` ignorées).
    pub fn from_file_contents(contents: &str) -> Result<Self> {
        let mut found = None;
        for line in contents.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if found.is_some() {
                return Err(Error::InvalidKeyEncoding(
                    "le fichier clé contient plusieurs clés",
                ));
            }
            found = Some(line);
        }
        let line = found.ok_or(Error::InvalidKeyEncoding("fichier clé vide"))?;
        Self::from_encoded(line)
    }

    /// Secret de l'adresse de partage liée à cette clé personnelle.
    pub fn address_secret(&self) -> Result<AddressSecret> {
        let kem = hkdf32(None, self.0.as_ref(), INFO_ADDRESS)?;
        let signing = hkdf32(None, self.0.as_ref(), INFO_SIGNING)?;
        Ok(AddressSecret {
            kem: DecapsulationKeyRejectNonContrib::from(*kem),
            signing: SigningKey::from_bytes(&signing),
        })
    }

    pub(crate) fn from_secret(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyFile([masqué])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recuperation_aller_retour() -> Result<()> {
        let s = RecoverySecret::generate()?;
        let s2 = RecoverySecret::from_encoded(&s.to_encoded())?;
        assert_eq!(s.public_key(), s2.public_key());
        let p = RecoveryPublicKey::from_encoded(&s.public_key().to_encoded())?;
        assert_eq!(p, s.public_key());
        Ok(())
    }

    #[test]
    fn fichier_cle_aller_retour() -> Result<()> {
        let k = KeyFile::generate()?;
        let k2 = KeyFile::from_file_contents(&k.to_file_contents())?;
        assert_eq!(k.bytes(), k2.bytes());
        Ok(())
    }

    #[test]
    fn adresse_stable_et_distincte() -> Result<()> {
        let k = KeyFile::from_secret(Zeroizing::new([7; 32]));
        let address = k.address_secret()?.address();
        // Valeur figée : si elle change, les fichiers déjà envoyés ne s'ouvrent plus.
        assert_eq!(address.fingerprint(), "EI25-ANQX-QLUJ-ZLEA-Q6RZ-SG2U");
        let text = address.to_encoded();
        // Limite des messageries courantes (2000 caractères).
        assert_eq!(text.len(), 1673);
        assert_eq!(Address::from_encoded(&text)?, address);
        let file = address.to_file_contents().replace("OMA1-", "OMA1-\r\n");
        assert_eq!(Address::from_file_contents(&file)?, address);
        let mut typo = text.into_bytes();
        if let Some(c) = typo.get_mut(900) {
            *c = if *c == b'A' { b'C' } else { b'A' };
        }
        assert!(Address::from_encoded(&String::from_utf8_lossy(&typo)).is_err());
        assert!(Address::from_encoded(&k.to_encoded()).is_err());
        Ok(())
    }

    #[test]
    fn debug_ne_fuit_pas() -> Result<()> {
        let k = KeyFile::generate()?;
        let s = RecoverySecret::generate()?;
        assert!(!format!("{k:?}").contains("OMK1"));
        assert!(!format!("{s:?}").contains("OMR1"));
        Ok(())
    }
}
