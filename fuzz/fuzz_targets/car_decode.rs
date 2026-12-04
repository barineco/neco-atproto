#![no_main]

use libfuzzer_sys::fuzz_target;
use neco_atproto::car::{decode_car, CarLimits};
use neco_atproto_repo::{import_repo_bounded, ImportRepoLimits};

fuzz_target!(|data: &[u8]| {
    let car_limits = CarLimits {
        max_bytes: 64 * 1024,
        max_blocks: 256,
        max_block_bytes: 16 * 1024,
    };
    let _ = decode_car(data, car_limits);
    let import_limits = ImportRepoLimits {
        max_total_bytes: 64 * 1024,
        max_block_count: 256,
        max_block_bytes: 16 * 1024,
    };
    let _ = import_repo_bounded(data, import_limits);
});
