//! Déchiffrement d'entrées arbitraires avec une clé connue : jamais de panique, et
//! jamais de succès sur des données qui ne sont pas le fichier d'origine.
#![no_main]

use std::sync::OnceLock;

use ombra_core::{AddressSecret, Identity, KeyFile, Recipient, SealOptions, open, seal_signed};
use libfuzzer_sys::fuzz_target;

// Clé de test publique (octets 0..32), jamais utilisée pour de vraies données.
const KEY: &str = "OMK1-AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT-CQKR-MFYY-DENB-WHA5-DYPU-S4XH";

fn reference() -> &'static (AddressSecret, KeyFile, Vec<u8>) {
    static REF: OnceLock<(AddressSecret, KeyFile, Vec<u8>)> = OnceLock::new();
    REF.get_or_init(|| {
        let key = KeyFile::from_encoded(KEY).expect("clé de test valide");
        let secret = key.address_secret().expect("adresse de test");
        let address = secret.address();
        let recipients = [Recipient::KeyFile(&key), Recipient::Address(&address)];
        let mut sealed = Vec::new();
        seal_signed(SealOptions::default(), &secret, &recipients, &mut &b"ombra fuzz"[..], &mut sealed, &mut |_| {})
            .expect("chiffrement de référence");
        (secret, key, sealed)
    })
}

fuzz_target!(|data: &[u8]| {
    let (secret, key, sealed) = reference();
    let ids = [Identity::Address(secret), Identity::KeyFile(key)];
    // 1. Entrée brute.
    let _ = open(&ids, &mut &data[..], &mut Vec::new(), &mut |_| {});
    // 2. Fichier valide altéré par les données du fuzzer (XOR) : doit toujours échouer.
    if data.iter().any(|b| *b != 0) {
        let mut altered = sealed.clone();
        for (i, b) in data.iter().enumerate() {
            if let Some(t) = altered.get_mut(i % sealed.len()) {
                *t ^= *b;
            }
        }
        if altered != *sealed {
            let result = open(&ids, &mut altered.as_slice(), &mut Vec::new(), &mut |_| {});
            assert!(result.is_err(), "un fichier altéré a été accepté");
        }
    }
});
