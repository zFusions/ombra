# Mentions et attributions

ombra est distribué sous double licence
MIT ou Apache-2.0, au choix (voir `LICENSE-MIT` et `LICENSE-APACHE`).

## Composants tiers

- **Liste de mots EFF « Long Wordlist »** (génération de phrases de passe), publiée par
  l'Electronic Frontier Foundation sous licence Creative Commons Attribution 3.0 United States
  (CC BY 3.0 US) : https://www.eff.org/dice. Intégrée via la crate `diceware_wordlists`
  (MIT OR Apache-2.0). Liste utilisée sans modification.
- **Primitives cryptographiques** : crates du projet RustCrypto (`chacha20poly1305`,
  `aead-stream`, `argon2`, `hkdf`, `hmac`, `sha2`) et `x25519-dalek` (projet dalek-cryptography),
  sous licences MIT/Apache-2.0 ou BSD-3-Clause.
- **zstd** (compression facultative) : bibliothèque Zstandard de Meta, licence BSD.

La liste complète des dépendances et de leurs licences est contrôlée en CI par `cargo deny`
(voir `deny.toml`).
