#![no_main]

use libfuzzer_sys::fuzz_target;
use neco_atproto_core::{
    AtIdentifier, AtUri, Cid, Datetime, Did, Handle, Language, Nsid, RecordKey, Tid,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Did::new(text.to_owned());
        let _ = Handle::new(text.to_owned());
        let _ = Nsid::new(text.to_owned());
        let _ = AtUri::new(text.to_owned());
        let _ = Tid::new(text.to_owned());
        let _ = RecordKey::new(text.to_owned());
        let _ = Cid::new(text.to_owned());
        let _ = Datetime::new(text.to_owned());
        let _ = Language::new(text.to_owned());
        let _ = AtIdentifier::new(text.to_owned());
    }
});
