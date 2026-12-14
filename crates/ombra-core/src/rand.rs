//! Source d'aléa. En production : uniquement le CSPRNG du système d'exploitation.

use crate::error::{Error, Result};

/// Source d'octets aléatoires cryptographiquement sûrs.
pub(crate) trait RandomSource {
    fn fill(&mut self, dest: &mut [u8]) -> Result<()>;
}

/// CSPRNG du système (`getrandom`).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&mut self, dest: &mut [u8]) -> Result<()> {
        getrandom::fill(dest).map_err(|_| Error::Rng)
    }
}

/// Générateur déterministe réservé aux tests et aux vecteurs de test.
/// N'est jamais compilé dans le binaire.
#[cfg(test)]
pub(crate) struct TestRandom {
    seed: [u8; 32],
    counter: u64,
}

#[cfg(test)]
impl TestRandom {
    pub(crate) fn new(label: &str) -> Self {
        use sha2::{Digest, Sha256};
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&Sha256::digest(label.as_bytes()));
        Self { seed, counter: 0 }
    }
}

#[cfg(test)]
impl RandomSource for TestRandom {
    fn fill(&mut self, dest: &mut [u8]) -> Result<()> {
        use sha2::{Digest, Sha256};
        for chunk in dest.chunks_mut(32) {
            let mut h = Sha256::new();
            h.update(self.seed);
            h.update(self.counter.to_be_bytes());
            self.counter += 1;
            let block = h.finalize();
            for (d, s) in chunk.iter_mut().zip(block.iter()) {
                *d = *s;
            }
        }
        Ok(())
    }
}
