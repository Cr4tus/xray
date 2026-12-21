//! Existing exports that can now reach an import the old file already had.
//!
//! A new import is already a finding. This covers the case where the import
//! was there before and what changed is who can get to it. Only imports that
//! have a capability, or that are in `data/reach.txt`, are followed, because
//! for most imports a new route means nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use crate::capability::Capabilities;
use crate::diff::{Finding, Report, Status};
use crate::model::{Facts, MAX_EXAMPLES, Reach};
use crate::noise::canonical_symbol;
use crate::report::{chain, printable};

const CURATED: &str = include_str!("../data/reach.txt");

/// A gain is "wide" when at least this many exports gain it, and at least one
/// in four of the exports both files have. That looks like an abort, error or
/// logging path that most of a library ends up in, not a new feature.
const WIDE_MIN: usize = 8;

fn curated() -> &'static BTreeSet<String> {
    static NAMES: OnceLock<BTreeSet<String>> = OnceLock::new();
    NAMES.get_or_init(|| parse(CURATED))
}

/// Lines are `group: name name ...`; the group is only for the reader.
fn parse(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_once(':'))
        .flat_map(|(_, names)| names.split_whitespace().map(str::to_owned))
        .collect()
}

/// Plain names of imports both files have that are worth following.
pub fn candidates(old: &Facts, new: &Facts, capabilities: &Capabilities) -> BTreeSet<String> {
    let plain = |facts: &Facts| -> BTreeSet<String> {
        facts
            .imports
            .iter()
            .map(|i| canonical_symbol(&i.value).to_owned())
            .collect()
    };
    let had = plain(old);
    plain(new)
        .into_iter()
        .filter(|n| had.contains(n) && (capabilities.of(n).is_some() || curated().contains(n)))
        .collect()
}

/// Add a finding for each import that exports newly reach. Imports reached
/// from many exports are marked wide, which sorts them lower.
pub fn apply(
    report: &mut Report,
    new: &Facts,
    capabilities: &Capabilities,
    old_reach: &Reach,
    new_reach: &Reach,
) {
    if !old_reach.complete || !new_reach.complete {
        // Without a full reading, a lack of change means nothing.
        let listed = "which exports reach an import already present was not compared: \
                      a file is linked statically or was only partly read";
        report.limitations.push(listed.into());
        return;
    }
    for message in old_reach.limitations.iter().chain(&new_reach.limitations) {
        let listed = format!("reach: {message}");
        if !report.limitations.contains(&listed) {
            report.limitations.push(listed);
        }
    }
    let both: BTreeSet<&str> = old_reach.exports.iter().map(String::as_str).collect();
    let common = new_reach
        .exports
        .iter()
        .filter(|e| both.contains(e.as_str()))
        .count();
    let places: BTreeMap<&str, (&str, u64)> = new
        .imports
        .iter()
        .rev()
        .map(|i| (canonical_symbol(&i.value), (i.section.as_str(), i.offset)))
        .collect();
    for (import, indexes) in &new_reach.reaching {
        // A weak or data import in the old file was not followed there.
        if old_reach.followed.binary_search(import).is_err() {
            continue;
        }
        let before: BTreeSet<&str> = old_reach
            .reaching
            .get(import)
            .into_iter()
            .flatten()
            .filter_map(|&i| old_reach.exports.get(i as usize))
            .map(String::as_str)
            .collect();
        let gained: Vec<&str> = indexes
            .iter()
            .filter_map(|&i| new_reach.exports.get(i as usize))
            .map(String::as_str)
            .filter(|e| both.contains(e) && !before.contains(e))
            .collect();
        if gained.is_empty() {
            continue;
        }
        let wide = gained.len() >= WIDE_MIN && gained.len() * 4 >= common;
        let names: Vec<&str> = gained.iter().copied().take(MAX_EXAMPLES).collect();
        // Names come from the file, so they are made printable.
        let shown: Vec<String> = names.iter().map(|n| printable(n)).collect();
        let plural = if gained.len() == 1 {
            "export"
        } else {
            "exports"
        };
        let mut note = if wide {
            format!(
                "lower priority: now reachable from {} of {common} exports by direct calls, \
                 which looks like an abort or error path rather than a new use: ",
                gained.len()
            )
        } else {
            format!(
                "now reachable from {} {plural} by direct calls: ",
                gained.len()
            )
        };
        note.push_str(&shown.join(", "));
        if gained.len() > names.len() {
            note.push_str(&format!(" and {} more", gained.len() - names.len()));
        }
        if let Some((_, path)) = new_reach.examples.get(import).and_then(|e| {
            e.iter().find(|(i, _)| {
                new_reach.exports.get(*i as usize).map(String::as_str) == names.first().copied()
            })
        }) {
            note.push_str(&format!("; path: {}", chain(path)));
        }
        let (section, offset) = places
            .get(import.as_str())
            .copied()
            .unwrap_or((".dynsym", 0));
        report.findings.push(Finding {
            kind: "reach",
            value: import.clone(),
            section: section.into(),
            offset,
            capability: capabilities.of(import).map(str::to_owned),
            note: Some(note),
            key: import.clone(),
            status: Status::New,
            fails: false,
            places: vec![],
            usage: None,
            demoted: None,
            wide,
        });
    }
    report.order();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::DEFAULT;
    use crate::model::{Hardening, Item, Pie, Relro, Setting};

    fn setting<T>(state: T) -> Setting<T> {
        Setting {
            state,
            section: ".s".into(),
            offset: 0,
        }
    }

    fn facts(imports: &[&str]) -> Facts {
        Facts {
            arch: "x86-64",
            imports: imports
                .iter()
                .enumerate()
                .map(|(i, v)| Item {
                    value: (*v).into(),
                    section: ".dynsym".into(),
                    offset: i as u64 * 24,
                })
                .collect(),
            needed: vec![],
            rpath: vec![],
            runpath: vec![],
            strings: vec![],
            load: vec![],
            hardening: Hardening {
                pie: setting(Pie::Pie),
                relro: setting(Relro::Full),
                bind_now: setting(true),
                nx_stack: setting(true),
                stack_protector: setting(true),
            },
            blind: vec![],
            limitations: vec![],
        }
    }

    fn reach(exports: &[&str], reaching: &[(&str, &[u32])]) -> Reach {
        let mut followed: Vec<String> = reaching.iter().map(|(i, _)| (*i).into()).collect();
        followed.sort();
        Reach {
            exports: exports.iter().map(|e| (*e).into()).collect(),
            followed,
            reaching: reaching
                .iter()
                .map(|(i, e)| ((*i).into(), e.to_vec()))
                .collect(),
            complete: true,
            ..Reach::default()
        }
    }

    fn table() -> Capabilities {
        Capabilities::parse(DEFAULT).unwrap()
    }

    #[test]
    fn the_curated_list_parses_and_has_no_idioms() {
        let names = curated();
        for wanted in ["fopen", "getrandom", "pthread_create", "syscall", "openat"] {
            assert!(names.contains(wanted), "{wanted}");
        }
        for idiom in [
            "memcpy",
            "strlen",
            "__stack_chk_fail",
            "__assert_fail",
            "abort",
        ] {
            assert!(!names.contains(idiom), "{idiom}");
        }
        assert_eq!(
            parse("# note\nx: a b\n\ny: c"),
            ["a", "b", "c"].map(String::from).into()
        );
    }

    #[test]
    fn only_imports_in_both_files_with_a_reason_are_followed() {
        let old = facts(&["fopen64", "connect", "memcpy", "pthread_create"]);
        let new = facts(&["fopen", "connect", "memcpy", "getrandom", "__memcpy_chk"]);
        let wanted = candidates(&old, &new, &table());
        // `fopen64` and `fopen` are one import; `memcpy` has no reason to be
        // followed; `getrandom` is new, which is reported as an import.
        assert_eq!(wanted, ["connect", "fopen"].map(String::from).into());
    }

    #[test]
    fn gains_are_found_by_name_and_exports_the_old_file_lacked_are_not() {
        let new = facts(&["connect", "fopen"]);
        let old_reach = reach(&["a", "b"], &[("connect", &[0]), ("fopen", &[])]);
        let mut new_reach = reach(
            &["a", "b", "c"],
            // `a` already reached connect; `b` gains it; `c` is a new export.
            &[("connect", &[0, 1, 2]), ("fopen", &[2])],
        );
        new_reach.examples.insert(
            "connect".into(),
            vec![(1, vec!["b".into(), "connect".into()])],
        );
        let mut report = Report::default();
        apply(&mut report, &new, &table(), &old_reach, &new_reach);
        assert_eq!(report.findings.len(), 1);
        let found = &report.findings[0];
        assert_eq!((found.kind, found.value.as_str()), ("reach", "connect"));
        assert_eq!(found.capability.as_deref(), Some("network"));
        assert!(!found.wide);
        assert_eq!(
            found.note.as_deref(),
            Some("now reachable from 1 export by direct calls: b; path: b -> connect")
        );
    }

    #[test]
    fn names_from_the_file_cannot_move_the_cursor() {
        let new = facts(&["connect"]);
        let old_reach = reach(&["a\x1b[2J"], &[("connect", &[])]);
        let mut new_reach = reach(&["a\x1b[2J"], &[("connect", &[0])]);
        let long: Vec<String> = [
            "a\x1b[2J", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "connect",
        ]
        .map(String::from)
        .into();
        new_reach.examples.insert("connect".into(), vec![(0, long)]);
        let mut report = Report::default();
        apply(&mut report, &new, &table(), &old_reach, &new_reach);
        let note = report.findings[0].note.clone().unwrap();
        assert!(
            !note.contains('\x1b') && note.contains("a\\u{1b}[2J"),
            "{note}"
        );
        assert!(note.contains("f3 -> ... -> f6"), "{note}");
    }

    #[test]
    fn an_import_that_was_not_followed_in_the_old_file_is_skipped() {
        let new = facts(&["connect"]);
        // Weak or data in the old file: it is absent from `followed`.
        let old_reach = Reach {
            followed: vec![],
            ..reach(&["a"], &[])
        };
        let new_reach = reach(&["a"], &[("connect", &[0])]);
        let mut report = Report::default();
        apply(&mut report, &new, &table(), &old_reach, &new_reach);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn a_gain_across_many_exports_is_wide_and_still_listed() {
        let names: Vec<String> = (0..20).map(|i| format!("e{i}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let new = facts(&["write", "fopen"]);
        let old_reach = reach(&refs, &[("write", &[0]), ("fopen", &[])]);
        let everywhere: Vec<u32> = (0..20).collect();
        let few: Vec<u32> = (0..3).collect();
        let new_reach = reach(&refs, &[("write", &everywhere), ("fopen", &few)]);
        let mut report = Report::default();
        apply(&mut report, &new, &table(), &old_reach, &new_reach);
        let by = |name: &str| report.findings.iter().find(|f| f.value == name).unwrap();
        assert!(by("write").wide, "19 of 20 exports");
        assert!(
            by("write")
                .note
                .as_deref()
                .unwrap()
                .starts_with("lower priority: now reachable from 19 of 20")
        );
        assert!(!by("fopen").wide, "3 is under the minimum");
        // The wide one sorts after the other.
        assert_eq!(report.findings[0].value, "fopen");
        assert_eq!(report.findings.len(), 2);
    }

    #[test]
    fn nothing_is_claimed_when_a_file_could_not_be_read_in_full() {
        let new = facts(&["connect"]);
        let old_reach = reach(&["a"], &[("connect", &[])]);
        let new_reach = Reach {
            complete: false,
            ..reach(&["a"], &[("connect", &[0])])
        };
        let mut report = Report::default();
        apply(&mut report, &new, &table(), &old_reach, &new_reach);
        assert!(report.findings.is_empty());
        assert!(report.limitations[0].contains("was not compared"));
    }
}
