#![no_main]

use libfuzzer_sys::fuzz_target;
use neco_atproto::initialize_lexicon;
use neco_atproto::stream::{decode_frame, decode_message};
use neco_atproto_sync::split_frame;

fuzz_target!(|data: &[u8]| {
    let _ = split_frame(data);
    if let Ok(frame) = decode_frame(data) {
        if let Ok(lex_cx) = initialize_lexicon() {
            let _ = decode_message(lex_cx, &frame);
        }
    }
});
