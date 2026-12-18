//! Property tests: the identity of a finding must not depend on where in the
//! file it was found.

use std::collections::BTreeSet;

use proptest::prelude::*;

use crate::capability::{Capabilities, DEFAULT};
use crate::diff::diff;
use crate::model::{Facts, Hardening, Item, LoadEntry, LoadKind, Pie, Relro, Setting};

fn facts(values: &[String], names: &[Option<String>], base: u64) -> Facts {
    let item = |(i, value): (usize, &String)| Item {
        value: value.clone(),
        section: ".s".into(),
        offset: base.wrapping_add(i as u64 * 8),
    };
    let set = |state| Setting {
        state,
        section: ".s".into(),
        offset: base,
    };
    Facts {
        arch: "x86-64",
        imports: values.iter().enumerate().map(item).collect(),
        needed: values.iter().enumerate().map(item).collect(),
        rpath: vec![],
        runpath: vec![],
        strings: values.iter().enumerate().map(item).collect(),
        load: names
            .iter()
            .enumerate()
            .map(|(i, name)| LoadEntry {
                kind: LoadKind::InitArray,
                name: name.clone(),
                address: base.wrapping_add(i as u64 * 16),
                section: ".init_array".into(),
                offset: base,
            })
            .collect(),
        hardening: Hardening {
            pie: Setting {
                state: Pie::Pie,
                section: ".s".into(),
                offset: base,
            },
            relro: Setting {
                state: Relro::Full,
                section: ".s".into(),
                offset: base,
            },
            bind_now: set(true),
            nx_stack: set(true),
            stack_protector: set(true),
        },
        blind: vec![],
        limitations: vec![],
    }
}

fn identities(new: &Facts) -> BTreeSet<(&'static str, String)> {
    let table = Capabilities::parse(DEFAULT).unwrap();
    let report = diff(&facts(&[], &[], 0), new, &table);
    report
        .findings
        .into_iter()
        .map(|f| (f.kind, f.key))
        .collect()
}

/// Strings of every class, names of load-time functions and imports.
fn value() -> impl Strategy<Value = String> {
    prop_oneof![
        "https://[a-z]{1,8}\\.example/[a-z]{1,8}",
        "/etc/[a-z]{1,8}",
        "[A-Z]{2,5}_[A-Z]{2,5}",
        "10\\.0\\.[0-9]\\.[0-9]",
        "[a-z]{1,10}",
    ]
}

proptest! {
    #[test]
    fn moving_and_reordering_keeps_identities(
        mut values in prop::collection::vec(value(), 0..12),
        mut names in prop::collection::vec(prop::option::of("[a-z]{1,4}"), 0..6),
        (first, second) in (any::<u64>(), any::<u64>()),
    ) {
        let before = identities(&facts(&values, &names, first));
        values.reverse();
        names.reverse();
        prop_assert_eq!(identities(&facts(&values, &names, second)), before);
    }

    #[test]
    fn a_version_bump_keeps_path_identities(
        name in "[a-z]{1,8}",
        (a, b) in (0u32..100, 0u32..100),
    ) {
        // Only strings: a version in a library or symbol name is a real change.
        let path = |minor| {
            let mut only = facts(&[format!("/usr/share/{name}-1.{minor}/data")], &[], 0);
            only.imports.clear();
            only.needed.clear();
            identities(&only)
        };
        prop_assert_eq!(path(a), path(b));
    }
}
