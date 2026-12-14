//! Le parseur d'en-tête ne doit jamais paniquer, et tout en-tête accepté doit se
//! resérialiser à l'identique (pas d'ambiguïté d'encodage).
#![no_main]

use ombra_core::Header;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut input = data;
    if let Ok(header) = Header::read(&mut input) {
        let consumed = data.len() - input.len();
        assert_eq!(header.to_bytes(), &data[..consumed]);
        let _ = header.verify_structure(&mut input);
    }
});
