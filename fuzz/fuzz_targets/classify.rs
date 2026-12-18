#![no_main]

use libfuzzer_sys::fuzz_target;
use xray::{classify, noise};

fuzz_target!(|text: &str| {
    for (class, value) in classify::classify(text) {
        let _ = noise::normalise(class, &value);
    }
    let _ = noise::canonical_symbol(text);
    let _ = noise::is_build_path(text);
});
