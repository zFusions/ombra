//! Décodage des clés texte saisies par l'utilisateur : jamais de panique.
#![no_main]

use ombra_core::{Address, KeyFile, RecoveryPublicKey, RecoverySecret};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = RecoverySecret::from_encoded(text);
        let _ = RecoveryPublicKey::from_encoded(text);
        let _ = KeyFile::from_encoded(text);
        let _ = KeyFile::from_file_contents(text);
        let _ = Address::from_file_contents(text);
    }
});
