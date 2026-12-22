//! Dérivation de clé depuis un mot de passe : Argon2id v1.3.

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Paramètres Argon2id, stockés en clair dans l'en-tête et authentifiés.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    m_kib: u32,
    t: u32,
    p: u8,
}

impl Argon2Params {
    /// Mémoire minimale acceptée : 19 Mio (recommandation OWASP).
    pub const MIN_M_KIB: u32 = 19 * 1024;
    /// Mémoire maximale acceptée : 4 Gio (protège contre un fichier piégé).
    pub const MAX_M_KIB: u32 = 4 * 1024 * 1024;
    /// Nombre minimal de passes.
    pub const MIN_T: u32 = 2;
    /// Nombre maximal de passes.
    pub const MAX_T: u32 = 64;
    /// Parallélisme maximal.
    pub const MAX_P: u8 = 16;

    /// Profil « modéré » : 64 Mio, 3 passes, 4 voies (RFC 9106, 2e recommandation).
    pub const MODERATE: Self = Self {
        m_kib: 64 * 1024,
        t: 3,
        p: 4,
    };
    /// Profil par défaut : 256 Mio, 3 passes, 4 voies.
    pub const DEFAULT: Self = Self {
        m_kib: 256 * 1024,
        t: 3,
        p: 4,
    };
    /// Profil « paranoïaque » : 1 Gio, 4 passes, 4 voies.
    pub const PARANOID: Self = Self {
        m_kib: 1024 * 1024,
        t: 4,
        p: 4,
    };
    /// Profil minimal, réservé aux tests et aux vecteurs publiés.
    pub const MINIMUM: Self = Self {
        m_kib: Self::MIN_M_KIB,
        t: Self::MIN_T,
        p: 1,
    };

    /// Crée et valide des paramètres.
    pub fn new(m_kib: u32, t: u32, p: u8) -> Result<Self> {
        let params = Self { m_kib, t, p };
        params.validate()?;
        Ok(params)
    }

    /// Mémoire en Kio.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.m_kib
    }
    /// Nombre de passes.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.t
    }
    /// Parallélisme.
    #[must_use]
    pub const fn parallelism(&self) -> u8 {
        self.p
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if !(Self::MIN_M_KIB..=Self::MAX_M_KIB).contains(&self.m_kib) {
            return Err(Error::InvalidParams(
                "mémoire Argon2 hors des bornes (19 Mio à 4 Gio)",
            ));
        }
        if !(Self::MIN_T..=Self::MAX_T).contains(&self.t) {
            return Err(Error::InvalidParams(
                "nombre de passes Argon2 hors des bornes (2 à 64)",
            ));
        }
        if self.p == 0 || self.p > Self::MAX_P {
            return Err(Error::InvalidParams(
                "parallélisme Argon2 hors des bornes (1 à 16)",
            ));
        }
        // Argon2 exige au moins 8 blocs de 1 Kio par voie.
        if self.m_kib < 8 * u32::from(self.p) {
            return Err(Error::InvalidParams(
                "mémoire Argon2 trop faible pour ce parallélisme",
            ));
        }
        Ok(())
    }

    /// Dérive une clé de 256 bits. Le résultat est effacé de la mémoire à sa destruction.
    pub(crate) fn derive(&self, password: &[u8], salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
        self.validate()?;
        if password.is_empty() {
            return Err(Error::InvalidParams("mot de passe vide"));
        }
        let params = Params::new(self.m_kib, self.t, u32::from(self.p), Some(32))
            .map_err(|_| Error::InvalidParams("paramètres Argon2 refusés"))?;
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password, salt, out.as_mut())
            .map_err(|e| match e {
                argon2::Error::OutOfMemory => Error::OutOfMemory,
                _ => Error::Crypto,
            })?;
        Ok(out)
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bornes() {
        assert!(Argon2Params::new(1024, 3, 1).is_err());
        assert!(Argon2Params::new(Argon2Params::MAX_M_KIB + 1, 3, 1).is_err());
        assert!(Argon2Params::new(65536, 1, 1).is_err());
        assert!(Argon2Params::new(65536, 65, 1).is_err());
        assert!(Argon2Params::new(65536, 3, 0).is_err());
        assert!(Argon2Params::new(65536, 3, 17).is_err());
        assert!(Argon2Params::DEFAULT.validate().is_ok());
        assert!(Argon2Params::MODERATE.validate().is_ok());
        assert!(Argon2Params::PARANOID.validate().is_ok());
        assert!(Argon2Params::MINIMUM.validate().is_ok());
    }

    #[test]
    fn mot_de_passe_vide_refuse() {
        assert!(Argon2Params::MINIMUM.derive(b"", &[0; 16]).is_err());
    }

    #[test]
    fn derivation_deterministe_et_dependante_du_sel() -> Result<()> {
        let p = Argon2Params::MINIMUM;
        let a = p.derive(b"ombra", &[1; 16])?;
        let b = p.derive(b"ombra", &[1; 16])?;
        let c = p.derive(b"ombra", &[2; 16])?;
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
        Ok(())
    }
}
