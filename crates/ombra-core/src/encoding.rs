//! Encodage texte des clés : préfixe de type, Base32 (RFC 4648) en groupes de 4,
//! somme de contrôle de 24 bits pour détecter les fautes de saisie.

use data_encoding::{BASE32_NOPAD, BASE64_NOPAD};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const CHECKSUM_LEN: usize = 3;

fn checksum(prefix: &str, bytes: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut h = Sha256::new();
    h.update(b"ombra/v1/key-checksum/");
    h.update(prefix.as_bytes());
    h.update(bytes);
    let d = h.finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    for (o, s) in out.iter_mut().zip(d.iter()) {
        *o = *s;
    }
    out
}

/// Octets suivis de leur somme de contrôle.
fn with_checksum(prefix: &str, bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut raw = Zeroizing::new(Vec::with_capacity(bytes.len() + CHECKSUM_LEN));
    raw.extend_from_slice(bytes);
    raw.extend_from_slice(&checksum(prefix, bytes));
    raw
}

/// Sépare la clé de sa somme de contrôle, et vérifie celle-ci.
fn split_checksum<const N: usize>(prefix: &str, raw: &[u8]) -> Result<Zeroizing<[u8; N]>> {
    if raw.len() != N + CHECKSUM_LEN {
        return Err(Error::InvalidKeyEncoding("longueur incorrecte"));
    }
    let (key_part, sum_part) = raw.split_at(N);
    let mut key = Zeroizing::new([0u8; N]);
    key.copy_from_slice(key_part);
    let expected = checksum(prefix, key.as_ref());
    if expected.ct_eq(sum_part).unwrap_u8() != 1 {
        return Err(Error::InvalidKeyEncoding(
            "somme de contrôle incorrecte (faute de frappe ?)",
        ));
    }
    Ok(key)
}

/// Encode une longue clé publique en `PRFX-` suivi de Base64 : elle se copie, elle ne se recopie
/// pas à la main. Alphabet standard : les messageries transforment les `_` en italique.
pub(crate) fn encode_long(prefix: &str, bytes: &[u8]) -> String {
    format!(
        "{prefix}-{}",
        BASE64_NOPAD.encode(&with_checksum(prefix, bytes))
    )
}

/// Décode une clé produite par [`encode_long`]. Seuls les espaces et retours à la ligne ajoutés en
/// route sont tolérés.
pub(crate) fn decode_long<const N: usize>(prefix: &str, text: &str) -> Result<Zeroizing<[u8; N]>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let body = compact
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('-'))
        .ok_or(Error::InvalidKeyEncoding(
            "type de clé inattendu (préfixe incorrect)",
        ))?;
    let raw = BASE64_NOPAD
        .decode(body.as_bytes())
        .map_err(|_| Error::InvalidKeyEncoding("caractère invalide ou longueur incorrecte"))?;
    split_checksum(prefix, &raw)
}

/// Encode 32 octets en `PRFX-XXXX-XXXX-...` (14 groupes de 4 caractères).
pub(crate) fn encode_key(prefix: &str, bytes: &[u8; 32]) -> Zeroizing<String> {
    let encoded = Zeroizing::new(BASE32_NOPAD.encode(&with_checksum(prefix, bytes)));
    let mut out = Zeroizing::new(String::with_capacity(
        prefix.len() + encoded.len() * 5 / 4 + 1,
    ));
    out.push_str(prefix);
    for (i, ch) in encoded.chars().enumerate() {
        if i % 4 == 0 {
            out.push('-');
        }
        out.push(ch);
    }
    out
}

/// Décode une clé texte. Tolère espaces, tirets, minuscules et les confusions
/// courantes de recopie (0/O, 1/I, 8/B).
pub(crate) fn decode_key(prefix: &str, text: &str) -> Result<Zeroizing<[u8; 32]>> {
    let compact: Zeroizing<String> = Zeroizing::new(
        text.chars()
            .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );
    let body = compact
        .strip_prefix(prefix)
        .ok_or(Error::InvalidKeyEncoding(
            "type de clé inattendu (préfixe incorrect)",
        ))?;
    let normalized: Zeroizing<String> = Zeroizing::new(
        body.chars()
            .map(|c| match c {
                '0' => 'O',
                '1' => 'I',
                '8' => 'B',
                other => other,
            })
            .collect(),
    );
    let raw = Zeroizing::new(
        BASE32_NOPAD
            .decode(normalized.as_bytes())
            .map_err(|_| Error::InvalidKeyEncoding("caractère invalide ou longueur incorrecte"))?,
    );
    split_checksum(prefix, &raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour_et_tolerance() -> Result<()> {
        let key = [0x5Au8; 32];
        let enc = encode_key("OMR1", &key);
        assert!(enc.starts_with("OMR1-"));
        assert_eq!(*decode_key("OMR1", &enc)?, key);
        let sloppy = enc.to_lowercase().replace('-', " ");
        assert_eq!(*decode_key("OMR1", &sloppy)?, key);
        Ok(())
    }

    #[test]
    fn faute_de_frappe_detectee() {
        let enc = encode_key("OMK1", &[7u8; 32]);
        let mut chars: Vec<char> = enc.chars().collect();
        if let Some(c) = chars.get_mut(10) {
            *c = if *c == 'A' { 'B' } else { 'A' };
        }
        let typo: String = chars.into_iter().collect();
        assert!(decode_key("OMK1", &typo).is_err());
    }

    #[test]
    fn mauvais_prefixe_refuse() {
        let enc = encode_key("OMP1", &[1u8; 32]);
        assert!(decode_key("OMR1", &enc).is_err());
    }
}
