//! Clés manipulées par l'utilisateur : clé de récupération (X25519) et fichier clé.

use core::fmt;

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::encoding::{decode_key, encode_key};
use crate::error::{Error, Result};
use crate::rand::{OsRandom, RandomSource};
use crate::seal::hkdf32;

const PREFIX_RECOVERY_SECRET: &str = "OMR1";
const PREFIX_RECOVERY_PUBLIC: &str = "OMP1";
const PREFIX_KEYFILE: &str = "OMK1";
const PREFIX_ADDRESS: &str = "OMA1";
const INFO_ADDRESS: &[u8] = b"ombra/v1/address-secret";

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

    /// Forme texte `OMA1-XXXX-...` (publique) d'une adresse de partage. Préfixe distinct : une
    /// clé de récupération ne peut pas être prise pour une adresse.
    #[must_use]
    pub fn to_address(&self) -> String {
        encode_key(PREFIX_ADDRESS, self.0.as_bytes()).to_string()
    }

    /// Relit une adresse de partage.
    pub fn from_address(text: &str) -> Result<Self> {
        let bytes = decode_key(PREFIX_ADDRESS, text)?;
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

    /// Secret de l'adresse de partage liée à cette clé personnelle. Il ouvre les fichiers chiffrés
    /// pour l'adresse correspondante ([`RecoverySecret::public_key`]).
    pub fn address_secret(&self) -> Result<RecoverySecret> {
        let bytes = hkdf32(None, self.0.as_ref(), INFO_ADDRESS)?;
        Ok(RecoverySecret(StaticSecret::from(*bytes)))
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
        let address = k.address_secret()?.public_key();
        // Valeur figée : si elle change, les fichiers déjà envoyés ne s'ouvrent plus.
        assert_eq!(
            address.to_address(),
            "OMA1-STJB-BBOO-QL2N-5JJR-DZLD-N57L-JNCE-4QYK-ELSG-FXX6-Q34X-OWX3-NZFH-LAE2"
        );
        assert_eq!(
            RecoveryPublicKey::from_address(&address.to_address())?,
            address
        );
        assert!(RecoveryPublicKey::from_address(&address.to_encoded()).is_err());
        assert!(RecoveryPublicKey::from_address(&k.address_secret()?.to_encoded()).is_err());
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
