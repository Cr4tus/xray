//! Parse arbitrary bytes, then compare the result with an empty file so that
//! classification and both output formats see every value.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use xray::capability::{Capabilities, DEFAULT};
use xray::{diff, parse, report, sarif};

static TABLE: LazyLock<Option<Capabilities>> = LazyLock::new(|| Capabilities::parse(DEFAULT).ok());

fuzz_target!(|data: &[u8]| {
    let (Ok(facts), Some(table)) = (parse::parse(data), TABLE.as_ref()) else {
        return;
    };
    let mut empty = facts.clone();
    empty.imports.clear();
    empty.needed.clear();
    empty.rpath.clear();
    empty.runpath.clear();
    empty.strings.clear();
    empty.load.clear();
    empty.blind.clear();
    empty.limitations.clear();
    let mut found = diff::diff(&empty, &facts, table);
    let _ = diff::locate(&mut found, true, |targets| parse::trace(data, targets));
    // Which exports reach the file's own imports, compared with themselves.
    let wanted = facts.imports.iter().map(|i| i.value.clone()).collect();
    if let Ok(reach) = parse::reach(data, &wanted, None) {
        let _ = parse::reach(data, &wanted, Some(&reach));
    }
    let _ = report::text(&found, true);
    let _ = report::json(&found, true);
    let _ = sarif::sarif(&found, "old", "new");
});
