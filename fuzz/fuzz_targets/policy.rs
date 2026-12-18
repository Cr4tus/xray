#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use xray::capability::{Capabilities, DEFAULT};
use xray::policy::Policy;

static TABLE: LazyLock<Option<Capabilities>> = LazyLock::new(|| Capabilities::parse(DEFAULT).ok());

fuzz_target!(|text: &str| {
    if let Some(table) = TABLE.as_ref() {
        let _ = Policy::parse(text, table);
    }
});
