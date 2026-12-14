//! Phrase de secours de 12 mots : la racine de toutes les clés du coffre personnel.
//!
//! - 11 mots tirés uniformément dans la liste longue de l'EFF (7776 mots) : ≈ 142 bits d'entropie.
//! - Le 12e mot est une somme de contrôle : une faute de frappe est détectée au lieu de produire
//!   silencieusement d'autres clés.
//! - Les clés sont dérivées des indices des mots (et non du texte) par HKDF-SHA256, avec une
//!   étiquette distincte par usage. L'entropie étant élevée, aucune dérivation lente n'est utile.

use core::fmt;

use diceware_wordlists::Wordlist;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::keys::{KeyFile, RecoverySecret};
use crate::rand::{OsRandom, RandomSource};

/// Nombre de mots d'une phrase de secours.
pub const PHRASE_WORDS: usize = 12;
const RANDOM_WORDS: usize = PHRASE_WORDS - 1;
const LIST_LEN: u16 = 7776;

const CHECKSUM_LABEL: &[u8] = b"ombra/v1/phrase-checksum";
const SEED_SALT: &[u8] = b"ombra/v1/phrase";
const INFO_PROFILE: &[u8] = b"ombra/v1/profile-key";
const INFO_RECOVERY: &[u8] = b"ombra/v1/recovery-secret";

fn list() -> &'static [&'static str] {
    Wordlist::EffLong.get_list()
}

fn checksum(indices: &[u16]) -> u16 {
    let mut h = Sha256::new();
    h.update(CHECKSUM_LABEL);
    for i in indices {
        h.update(i.to_be_bytes());
    }
    let d = h.finalize();
    let v = u32::from(d.first().copied().unwrap_or(0)) << 16
        | u32::from(d.get(1).copied().unwrap_or(0)) << 8
        | u32::from(d.get(2).copied().unwrap_or(0));
    u16::try_from(v % u32::from(LIST_LEN)).unwrap_or(0)
}

/// Phrase de secours. Effacée de la mémoire à la destruction ; `Debug` ne révèle rien.
pub struct RecoveryPhrase(Zeroizing<[u16; PHRASE_WORDS]>);

impl RecoveryPhrase {
    /// Tire une nouvelle phrase avec le CSPRNG du système.
    pub fn generate() -> Result<Self> {
        Self::generate_with(&mut OsRandom)
    }

    pub(crate) fn generate_with(rng: &mut dyn RandomSource) -> Result<Self> {
        let mut idx = Zeroizing::new([0u16; PHRASE_WORDS]);
        // Tirage sans biais : rejet au-delà du plus grand multiple de 7776 sous 2^16.
        let zone = u16::MAX - (u16::MAX % LIST_LEN);
        for slot in idx.iter_mut().take(RANDOM_WORDS) {
            loop {
                let mut b = [0u8; 2];
                rng.fill(&mut b)?;
                let v = u16::from_be_bytes(b);
                b.zeroize();
                if v < zone {
                    *slot = v % LIST_LEN;
                    break;
                }
            }
        }
        let sum = checksum(idx.get(..RANDOM_WORDS).unwrap_or_default());
        if let Some(last) = idx.last_mut() {
            *last = sum;
        }
        Ok(Self(idx))
    }

    /// Relit une phrase saisie : 12 mots séparés par des espaces, virgules ou retours à la ligne.
    /// Les numéros éventuels (« 1. », « 2) ») et la casse sont ignorés.
    pub fn from_text(text: &str) -> Result<Self> {
        let lower = Zeroizing::new(text.to_lowercase());
        let tokens: Vec<&str> = lower
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .map(|t| t.trim_matches(|c: char| c == '.' || c == ')' || c == ':'))
            .filter(|t| !t.is_empty() && !t.chars().all(|c| c.is_ascii_digit()))
            .collect();
        if tokens.len() != PHRASE_WORDS {
            return Err(Error::InvalidPhrase(format!(
                "{} mot(s) trouvé(s), 12 attendus",
                tokens.len()
            )));
        }
        let words = list();
        let mut idx = Zeroizing::new([0u16; PHRASE_WORDS]);
        for (n, (slot, tok)) in idx.iter_mut().zip(&tokens).enumerate() {
            let pos = words.iter().position(|w| w == tok).ok_or_else(|| {
                Error::InvalidPhrase(format!("le mot n°{} n'existe pas dans la liste", n + 1))
            })?;
            *slot = u16::try_from(pos).map_err(|_| Error::Crypto)?;
        }
        let expected = checksum(idx.get(..RANDOM_WORDS).unwrap_or_default());
        if idx.last().copied() != Some(expected) {
            return Err(Error::InvalidPhrase(
                "faute de frappe ou mots dans le désordre (le contrôle ne correspond pas)".into(),
            ));
        }
        Ok(Self(idx))
    }

    /// Les 12 mots, dans l'ordre.
    #[must_use]
    pub fn words(&self) -> Vec<&'static str> {
        let words = list();
        self.0
            .iter()
            .map(|i| words.get(usize::from(*i)).copied().unwrap_or("?"))
            .collect()
    }

    /// Forme texte, mots séparés par une espace (secrète).
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        Zeroizing::new(self.words().join(" "))
    }

    fn derive(&self, info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let mut ikm = Zeroizing::new([0u8; PHRASE_WORDS * 2]);
        for (chunk, i) in ikm.as_chunks_mut::<2>().0.iter_mut().zip(self.0.iter()) {
            *chunk = i.to_be_bytes();
        }
        let mut out = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(SEED_SALT), ikm.as_ref())
            .expand(info, out.as_mut())
            .map_err(|_| Error::Crypto)?;
        Ok(out)
    }

    /// Clé personnelle du coffre (utilisée comme fichier clé dans chaque fichier chiffré).
    pub fn profile_key(&self) -> Result<KeyFile> {
        Ok(KeyFile::from_secret(self.derive(INFO_PROFILE)?))
    }

    /// Secret de récupération X25519 (sa clé publique est enregistrée dans la configuration).
    pub fn recovery_secret(&self) -> Result<RecoverySecret> {
        let bytes = self.derive(INFO_RECOVERY)?;
        Ok(RecoverySecret::from_static(StaticSecret::from(*bytes)))
    }
}

impl fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryPhrase([masqué])")
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::rand::TestRandom;

    #[test]
    fn aller_retour_et_numerotation() -> Result<()> {
        let p = RecoveryPhrase::generate()?;
        let text = p.to_text();
        let q = RecoveryPhrase::from_text(&text)?;
        assert_eq!(*p.0, *q.0);
        let mut numbered = String::new();
        for (i, w) in p.words().iter().enumerate() {
            numbered += &(i + 1).to_string();
            numbered += ". ";
            numbered += &w.to_uppercase();
            numbered += "\n";
        }
        assert_eq!(*RecoveryPhrase::from_text(&numbered)?.0, *p.0);
        Ok(())
    }

    #[test]
    fn faute_de_frappe_detectee() -> Result<()> {
        let p = RecoveryPhrase::generate_with(&mut TestRandom::new("phrase"))?;
        let mut words = p.words();
        assert!(RecoveryPhrase::from_text(&words.join(" ")).is_ok());
        // Inversion de deux mots.
        words.swap(0, 1);
        assert!(RecoveryPhrase::from_text(&words.join(" ")).is_err());
        words.swap(0, 1);
        // Mot remplacé par un autre mot valide.
        let other = list()
            .iter()
            .find(|w| **w != words[3])
            .copied()
            .unwrap_or("abacus");
        words[3] = other;
        assert!(RecoveryPhrase::from_text(&words.join(" ")).is_err());
        assert!(RecoveryPhrase::from_text("trop court").is_err());
        assert!(RecoveryPhrase::from_text(&"zzzz ".repeat(12)).is_err());
        Ok(())
    }

    #[test]
    fn derivation_deterministe_et_separee() -> Result<()> {
        let p = RecoveryPhrase::generate_with(&mut TestRandom::new("phrase"))?;
        let q = RecoveryPhrase::from_text(&p.to_text())?;
        assert_eq!(p.profile_key()?.bytes(), q.profile_key()?.bytes());
        assert_eq!(
            p.recovery_secret()?.public_key(),
            q.recovery_secret()?.public_key()
        );
        assert_ne!(
            p.profile_key()?.bytes(),
            p.recovery_secret()?.inner().as_bytes()
        );
        let r = RecoveryPhrase::generate_with(&mut TestRandom::new("autre"))?;
        assert_ne!(p.profile_key()?.bytes(), r.profile_key()?.bytes());
        Ok(())
    }

    #[test]
    fn debug_ne_fuit_pas() -> Result<()> {
        let p = RecoveryPhrase::generate()?;
        assert!(!format!("{p:?}").contains(p.words()[0]));
        Ok(())
    }
}
