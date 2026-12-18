#![no_main]

use libfuzzer_sys::fuzz_target;
use xray::capability::Capabilities;

fuzz_target!(|text: &str| {
    let _ = Capabilities::parse(text);
});
