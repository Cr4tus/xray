//! What the new file has that the old one did not.

use std::collections::{BTreeMap, BTreeSet};

use crate::capability::Capabilities;
use crate::classify::{Class, classify};
use crate::model::{Facts, Item, LoadEntry, Pie, Relro, Setting, Target, Trace, Usage};
use crate::noise;
use crate::sinks;

/// Whether a policy covers a finding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    New,
    Expected,
    Accepted(String),
}

/// The part of a finding that stays the same between builds: no addresses or
/// offsets, build noise masked and libc variants folded together.
pub fn identity(kind: &str, value: &str) -> String {
    match Class::from_label(kind) {
        Some(class) => noise::normalise(class, value).0,
        None if kind == "import" => noise::canonical_symbol(value).into(),
        None => value.into(),
    }
}

/// Why a string is listed below the others. It is still a finding: it counts
/// for the policy and for `--fail-on` as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Demotion {
    /// No function references it, and it is not stored in data.
    Unreferenced,
    /// No function using it reaches, by direct calls, an import that takes
    /// that kind of string.
    NoMatchingCall,
}

impl Demotion {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unreferenced => "unreferenced",
            Self::NoMatchingCall => "no-matching-call",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str,
    pub value: String,
    pub section: String,
    pub offset: u64,
    pub capability: Option<String>,
    pub note: Option<String>,
    /// See [`identity`].
    pub key: String,
    pub status: Status,
    /// Set by [`crate::policy::apply`].
    pub fails: bool,
    /// File offsets of every string holding the value.
    pub places: Vec<u64>,
    /// Who references it. Set for imports and strings by [`locate`].
    pub usage: Option<Usage>,
    /// Set by [`locate`] for a string the tracing could judge.
    pub demoted: Option<Demotion>,
    /// A `reach` finding for an import that very many exports gain, which
    /// looks like an abort or error path. It is listed lower, not hidden.
    pub wide: bool,
}

/// Something the comparison could not look into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blind {
    pub key: String,
    pub detail: String,
    /// The old file did not have it, or had less of it.
    pub new: bool,
    /// Whether appearing counts against a policy.
    pub gates: bool,
    pub status: Status,
    pub fails: bool,
}

/// A value that is new byte for byte but was judged to be build noise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    pub kind: &'static str,
    pub value: String,
    pub rule: &'static str,
    pub old: Option<String>,
}

#[derive(Debug, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// Capabilities the old file had no import for.
    pub gained: BTreeMap<String, Vec<String>>,
    pub noise: Vec<Dropped>,
    /// Blind spots of the new file.
    pub blind: Vec<Blind>,
    pub limitations: Vec<String>,
}

fn finding(kind: &'static str, item: &Item) -> Finding {
    Finding {
        kind,
        value: item.value.clone(),
        section: item.section.clone(),
        offset: item.offset,
        capability: None,
        note: None,
        key: identity(kind, &item.value),
        status: Status::New,
        fails: false,
        places: vec![],
        usage: None,
        demoted: None,
        wide: false,
    }
}

fn imports(
    old: &Facts,
    new: &Facts,
    capabilities: &Capabilities,
    filter: bool,
    report: &mut Report,
) {
    let exact: BTreeSet<&str> = old.imports.iter().map(|i| i.value.as_str()).collect();
    let plain: BTreeMap<&str, &str> = old
        .imports
        .iter()
        .map(|i| (noise::canonical_symbol(&i.value), i.value.as_str()))
        .collect();
    let had: BTreeSet<&str> = plain.keys().filter_map(|n| capabilities.of(n)).collect();
    let mut seen = BTreeSet::new();
    for item in &new.imports {
        let name = item.value.as_str();
        if exact.contains(name) || !seen.insert(name) {
            continue;
        }
        let canonical = noise::canonical_symbol(name);
        let rule = if noise::is_runtime_symbol(name) {
            Some((noise::RUNTIME, None))
        } else {
            plain
                .get(canonical)
                .map(|&o| (noise::ALIAS, Some(o.to_owned())))
        };
        if let Some((rule, old)) = rule.filter(|_| filter) {
            report.noise.push(Dropped {
                kind: "import",
                value: item.value.clone(),
                rule,
                old,
            });
            continue;
        }
        let mut found = finding("import", item);
        if let Some(capability) = capabilities.of(canonical) {
            found.capability = Some(capability.into());
            if !had.contains(capability) {
                report
                    .gained
                    .entry(capability.into())
                    .or_default()
                    .push(item.value.clone());
            }
        }
        report.findings.push(found);
    }
}

/// Strings holding one value beyond this many are not traced.
const MAX_PLACES: usize = 16;

/// Classified values of a file, with the places each appears.
fn values(facts: &Facts) -> BTreeMap<(Class, String), Vec<&Item>> {
    let mut out: BTreeMap<_, Vec<&Item>> = BTreeMap::new();
    for item in &facts.strings {
        for found in classify(&item.value) {
            let places = out.entry(found).or_default();
            if places.len() < MAX_PLACES {
                places.push(item);
            }
        }
    }
    out
}

fn strings(old: &Facts, new: &Facts, filter: bool, report: &mut Report) {
    let before = values(old);
    let masked: BTreeMap<(Class, String), &str> = before
        .keys()
        .map(|(class, value)| ((*class, noise::normalise(*class, value).0), value.as_str()))
        .collect();
    for ((class, value), items) in values(new) {
        if before.contains_key(&(class, value.clone())) {
            continue;
        }
        let (normal, mut rules) = noise::normalise(class, &value);
        let twin = masked.get(&(class, normal)).copied();
        if let Some(old) = twin {
            // The mask may have applied to the old value only.
            if rules.is_empty() {
                rules = noise::normalise(class, old).1;
            }
        }
        let rule = if class == Class::Path && noise::is_build_path(&value) {
            Some((noise::SOURCE_PATH, None))
        } else {
            twin.zip(rules.first().copied())
                .map(|(old, rule)| (rule, Some(old.to_owned())))
        };
        match rule.filter(|_| filter) {
            Some((rule, old)) => report.noise.push(Dropped {
                kind: class.label(),
                value,
                rule,
                old,
            }),
            None => {
                let Some(&first) = items.first() else {
                    continue;
                };
                let mut found = finding(class.label(), first);
                found.places = items.iter().map(|i| i.offset).collect();
                found.key = identity(class.label(), &value);
                found.value = value;
                report.findings.push(found);
            }
        }
    }
}

/// Report items of `new` that `old` lacks.
fn added(kind: &'static str, old: &[Item], new: &[Item], note: &str, report: &mut Report) {
    let had: BTreeSet<&str> = old.iter().map(|i| i.value.as_str()).collect();
    for item in new {
        if !had.contains(item.value.as_str()) {
            let mut found = finding(kind, item);
            found.note = (!note.is_empty()).then(|| note.into());
            report.findings.push(found);
        }
    }
}

/// Named entries are matched by name. Unnamed ones have no identity that
/// survives a rebuild, so only a rise in their number is reported.
fn load(old: &Facts, new: &Facts, report: &mut Report) {
    let total = |label: &str, name: Option<&str>| {
        new.load
            .iter()
            .filter(|e| e.kind.label() == label && e.name.as_deref() == name)
            .count()
    };
    let describe = |entry: &LoadEntry, note: Option<String>| Finding {
        kind: "load-time-code",
        value: match &entry.name {
            Some(name) => format!("{} {name} at {:#x}", entry.kind.label(), entry.address),
            None => format!(
                "{} unnamed function at {:#x}",
                entry.kind.label(),
                entry.address
            ),
        },
        section: entry.section.clone(),
        offset: entry.offset,
        capability: None,
        note,
        // Accepting one copy, or one count of unnamed functions, accepts no more.
        key: match (
            &entry.name,
            total(entry.kind.label(), entry.name.as_deref()),
        ) {
            (Some(name), 1) => format!("{} {name}", entry.kind.label()),
            (Some(name), count) => format!("{} {name} x{count}", entry.kind.label()),
            (None, count) => format!("{} unnamed, {count} in total", entry.kind.label()),
        },
        status: Status::New,
        fails: false,
        places: vec![],
        usage: None,
        demoted: None,
        wide: false,
    };
    let mut names: BTreeMap<(&str, Option<&str>), usize> = BTreeMap::new();
    for entry in &old.load {
        *names
            .entry((entry.kind.label(), entry.name.as_deref()))
            .or_default() += 1;
    }
    let mut unnamed: BTreeMap<&str, Vec<&LoadEntry>> = BTreeMap::new();
    for entry in &new.load {
        let key = (entry.kind.label(), entry.name.as_deref());
        match names.get_mut(&key) {
            Some(left) if *left > 0 && entry.name.is_some() => *left -= 1,
            _ if entry.name.is_some() => report.findings.push(describe(entry, None)),
            _ => unnamed.entry(entry.kind.label()).or_default().push(entry),
        }
    }
    for (label, entries) in unnamed {
        let before = names.get(&(label, None)).copied().unwrap_or(0);
        if entries.len() > before {
            let note = format!(
                "{before} unnamed before, {} now; which are new cannot be told",
                entries.len()
            );
            for entry in entries {
                report.findings.push(describe(entry, Some(note.clone())));
            }
        }
    }
}

fn hardening(old: &Facts, new: &Facts, report: &mut Report) {
    let (a, b) = (&old.hardening, &new.hardening);
    let mut lost = |value: String, section: &str, offset| {
        report.findings.push(Finding {
            kind: "hardening",
            key: value.clone(),
            status: Status::New,
            fails: false,
            places: vec![],
            usage: None,
            demoted: None,
            wide: false,
            value,
            section: section.into(),
            offset,
            capability: None,
            // Offset 0 with no section to point at: the thing is absent.
            note: None,
        });
    };
    if a.pie.state == Pie::Pie && b.pie.state == Pie::NoPie {
        lost("PIE lost".into(), &b.pie.section, b.pie.offset);
    }
    if b.relro.state < a.relro.state {
        let name = |r| match r {
            Relro::None => "none",
            Relro::Partial => "partial",
            Relro::Full => "full",
        };
        let value = format!("RELRO {} -> {}", name(a.relro.state), name(b.relro.state));
        lost(value, &b.relro.section, b.relro.offset);
    }
    let flags: [(&str, &Setting<bool>, &Setting<bool>); 3] = [
        ("BIND_NOW lost", &a.bind_now, &b.bind_now),
        ("non-executable stack lost", &a.nx_stack, &b.nx_stack),
        (
            "stack protector lost",
            &a.stack_protector,
            &b.stack_protector,
        ),
    ];
    for (value, was, now) in flags {
        if was.state && !now.state {
            lost(value.into(), &now.section, now.offset);
        }
    }
}

fn blind_spots(old: &Facts, new: &Facts, report: &mut Report) {
    for spot in &new.blind {
        let before = old.blind.iter().find(|b| b.key == spot.key);
        report.blind.push(Blind {
            key: spot.key.clone(),
            detail: spot.detail.clone(),
            new: before.is_none_or(|b| spot.count > b.count),
            gates: true,
            status: Status::New,
            fails: false,
        });
    }
    let loaders = |facts: &Facts| -> Vec<String> {
        let names = facts.imports.iter().map(|i| i.value.as_str());
        let mut found: Vec<String> = names
            .filter(|n| ["dlopen", "dlmopen", "dlsym", "dlvsym"].contains(n))
            .map(str::to_owned)
            .collect();
        found.sort();
        found.dedup();
        found
    };
    let (was, now) = (loaders(old), loaders(new));
    if !now.is_empty() {
        report.blind.push(Blind {
            key: "runtime-loading".into(),
            detail: format!(
                "imports {}: what it loads at run time is not analysed",
                now.join(", ")
            ),
            new: was.is_empty(),
            // The import is already a finding.
            gates: false,
            status: Status::New,
            fails: false,
        });
    }
    // Anything the parser could not read in the new file alone could hide a change.
    for message in &new.limitations {
        if !old.limitations.contains(message) {
            report.blind.push(Blind {
                key: format!("unread: {message}"),
                detail: message.clone(),
                new: true,
                gates: true,
                status: Status::New,
                fails: false,
            });
        }
    }
}

/// Findings with a lower rank come first. Ranks 0 to 5 are the things a reviewer
/// should read before anything else; the rest follow. It orders output only: it
/// is not a score and nothing is hidden by it.
pub fn rank(finding: &Finding) -> u8 {
    match finding.kind {
        "import" if finding.capability.is_some() => 0,
        "reach" if !finding.wide => 1,
        "load-time-code" => 2,
        "hardening" => 3,
        "library" => 4,
        "runpath" | "rpath" => 5,
        _ if finding.demoted.is_some() => 7,
        _ => 6,
    }
}

/// Whether a finding is in the group that is read first.
pub fn matters(finding: &Finding) -> bool {
    rank(finding) < 6
}

impl Report {
    /// Put findings that matter first. The sort is stable, so findings of one
    /// rank keep the order they were found in.
    pub fn order(&mut self) {
        self.findings.sort_by_key(rank);
    }

    /// How many findings and blind spots fail the run.
    pub fn failures(&self) -> usize {
        self.findings.iter().filter(|f| f.fails).count()
            + self.blind.iter().filter(|b| b.fails).count()
    }
}

/// A string shaped like a variable name is kept only if code using it reads
/// the environment. Each one dropped is listed as noise.
fn drop_unread_names(report: &mut Report) {
    let (dropped, kept): (Vec<Finding>, Vec<Finding>) = std::mem::take(&mut report.findings)
        .into_iter()
        .partition(|f| {
            f.kind == Class::EnvVar.label()
                && f.usage.as_ref().and_then(|u| u.reads_environment) == Some(false)
        });
    report.findings = kept;
    report.noise.extend(dropped.into_iter().map(|f| Dropped {
        kind: f.kind,
        value: f.value,
        rule: noise::NOT_READ,
        old: None,
    }));
}

/// List a string below the others when the tracing shows that nothing uses it,
/// or that nothing using it reaches a call that takes such a string. Strings
/// stored in data, and files the tracing could not fully read, are left alone.
fn demote(report: &mut Report) {
    for f in &mut report.findings {
        let (Some(class), Some(usage)) = (Class::from_label(f.kind), &f.usage) else {
            continue;
        };
        if usage.from_data {
            continue;
        }
        let matched = match sinks::relevant(class) {
            Some(wanted) => usage
                .reaches
                .map(|r| wanted.iter().any(|&sink| r.get(sink))),
            None => usage.reads_environment,
        };
        f.demoted = match matched {
            None => None,
            Some(_) if usage.total == 0 => Some(Demotion::Unreferenced),
            Some(false) => Some(Demotion::NoMatchingCall),
            Some(true) => None,
        };
    }
}

/// Fill in who references each new import and string. `trace` is given what to
/// look for and answers in the same order.
pub fn locate<E>(
    report: &mut Report,
    filter: bool,
    trace: impl FnOnce(&[Target]) -> Result<Trace, E>,
) -> Result<(), E> {
    let (indexes, targets): (Vec<usize>, Vec<Target>) = report
        .findings
        .iter()
        .enumerate()
        .filter_map(|(i, f)| match f.kind {
            "import" => Some((i, Target::Import(f.value.clone()))),
            _ if Class::from_label(f.kind).is_some() => {
                Some((i, Target::Strings(f.places.clone())))
            }
            _ => None,
        })
        .unzip();
    if targets.is_empty() {
        return Ok(());
    }
    let traced = trace(&targets)?;
    for (index, usage) in indexes.into_iter().zip(traced.usages) {
        report.findings[index].usage = Some(usage);
    }
    if filter {
        drop_unread_names(report);
    }
    demote(report);
    report.order();
    for message in traced.limitations {
        let listed = format!("tracing: {message}");
        if !report.limitations.contains(&listed) {
            // What was not followed could hide who uses something.
            report.blind.push(Blind {
                key: format!("unread: {listed}"),
                detail: listed.clone(),
                new: true,
                gates: true,
                status: Status::New,
                fails: false,
            });
            report.limitations.push(listed);
        }
    }
    Ok(())
}

pub fn diff(old: &Facts, new: &Facts, capabilities: &Capabilities) -> Report {
    compare(old, new, capabilities, true)
}

/// Like [`diff`]; without `filter`, build noise is reported like anything else,
/// which is for measuring what the filter removes.
pub fn compare(old: &Facts, new: &Facts, capabilities: &Capabilities, filter: bool) -> Report {
    let mut report = Report::default();
    if old.arch != new.arch {
        report.limitations.push(format!(
            "the files are for different architectures ({} and {})",
            old.arch, new.arch
        ));
    }
    imports(old, new, capabilities, filter, &mut report);
    added("library", &old.needed, &new.needed, "", &mut report);
    added("rpath", &old.rpath, &new.rpath, "", &mut report);
    added("runpath", &old.runpath, &new.runpath, "", &mut report);
    added(
        "rpath-removed",
        &new.rpath,
        &old.rpath,
        "offset is in the old file",
        &mut report,
    );
    added(
        "runpath-removed",
        &new.runpath,
        &old.runpath,
        "offset is in the old file",
        &mut report,
    );
    hardening(old, new, &mut report);
    load(old, new, &mut report);
    strings(old, new, filter, &mut report);
    report.order();
    blind_spots(old, new, &mut report);
    for (side, facts) in [("old", old), ("new", new)] {
        let listed = facts.limitations.iter().map(|l| format!("{side}: {l}"));
        report.limitations.extend(listed);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::DEFAULT;
    use crate::model::{Hardening, LoadKind};

    fn item(value: &str) -> Item {
        Item {
            value: value.into(),
            section: ".s".into(),
            offset: 1,
        }
    }

    fn items(values: &[&str]) -> Vec<Item> {
        values.iter().map(|v| item(v)).collect()
    }

    fn set<T>(state: T) -> Setting<T> {
        Setting {
            state,
            section: ".s".into(),
            offset: 1,
        }
    }

    fn facts() -> Facts {
        Facts {
            arch: "x86-64",
            imports: vec![],
            needed: vec![],
            rpath: vec![],
            runpath: vec![],
            strings: vec![],
            load: vec![],
            hardening: Hardening {
                pie: set(Pie::Pie),
                relro: set(Relro::Full),
                bind_now: set(true),
                nx_stack: set(true),
                stack_protector: set(true),
            },
            blind: vec![],
            limitations: vec![],
        }
    }

    fn run(old: &Facts, new: &Facts) -> Report {
        let table = Capabilities::parse(DEFAULT).unwrap();
        diff(old, new, &table)
    }

    fn values(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.value.as_str()).collect()
    }

    fn entry(name: Option<&str>, address: u64) -> LoadEntry {
        LoadEntry {
            kind: LoadKind::InitArray,
            name: name.map(str::to_owned),
            address,
            section: ".init_array".into(),
            offset: 0,
        }
    }

    #[test]
    fn a_capability_already_held_is_not_gained() {
        let (mut old, mut new) = (facts(), facts());
        old.imports = items(&["socket"]);
        new.imports = items(&["socket", "connect", "connect", "__gmon_start__"]);
        let report = run(&old, &new);
        assert_eq!(values(&report), ["connect"]);
        assert_eq!(report.findings[0].capability.as_deref(), Some("network"));
        assert!(report.gained.is_empty());
        assert_eq!(report.noise[0].rule, noise::RUNTIME);
    }

    #[test]
    fn additions_and_search_path_removals() {
        let (mut old, mut new) = (facts(), facts());
        old.needed = items(&["libc.so.6"]);
        new.needed = items(&["libc.so.6", "libz.so.1"]);
        old.rpath = items(&["/gone"]);
        new.runpath = items(&["/added"]);
        let report = run(&old, &new);
        let kinds: Vec<_> = report
            .findings
            .iter()
            .map(|f| (f.kind, f.value.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("library", "libz.so.1"),
                ("runpath", "/added"),
                ("rpath-removed", "/gone")
            ]
        );
        assert!(report.findings[0].note.is_none() && report.findings[2].note.is_some());
    }

    #[test]
    fn only_lost_hardening_is_reported() {
        let mut weak = facts();
        weak.hardening = Hardening {
            pie: set(Pie::NoPie),
            relro: set(Relro::None),
            bind_now: set(false),
            nx_stack: set(false),
            stack_protector: set(false),
        };
        assert_eq!(run(&facts(), &weak).findings.len(), 5);
        assert!(run(&weak, &facts()).findings.is_empty());
        assert!(run(&weak, &weak).findings.is_empty());
    }

    #[test]
    fn load_entries_match_by_name_or_by_count() {
        let (mut old, mut new) = (facts(), facts());
        old.load = vec![entry(Some("a"), 1), entry(None, 2)];
        // Everything moved; nothing was added.
        new.load = vec![entry(Some("a"), 9), entry(None, 8)];
        assert!(run(&old, &new).findings.is_empty());
        // A second copy of a known name is new code.
        new.load.push(entry(Some("a"), 10));
        assert_eq!(values(&run(&old, &new)), ["init_array a at 0xa"]);
        // Fewer unnamed entries is not an addition.
        new.load = vec![entry(Some("b"), 1)];
        assert_eq!(values(&run(&old, &new)), ["init_array b at 0x1"]);
    }

    #[test]
    fn blind_spots_are_new_when_absent_or_more_frequent() {
        let spot = |count| crate::model::BlindSpot {
            key: "direct-syscall".into(),
            detail: String::new(),
            count,
        };
        let (mut old, mut new) = (facts(), facts());
        new.blind = vec![spot(2)];
        assert!(run(&old, &new).blind[0].new);
        old.blind = vec![spot(2)];
        assert!(!run(&old, &new).blind[0].new);
        new.blind = vec![spot(3)];
        assert!(run(&old, &new).blind[0].new);

        new.blind = vec![];
        new.imports = items(&["dlsym", "dlopen"]);
        new.limitations = vec!["cut".into()];
        let report = run(&old, &new);
        let keys: Vec<_> = report
            .blind
            .iter()
            .map(|b| (b.key.as_str(), b.gates))
            .collect();
        assert_eq!(keys, [("runtime-loading", false), ("unread: cut", true)]);
    }

    #[test]
    fn what_tracing_could_not_follow_is_reported() {
        let mut new = facts();
        new.imports = items(&["system"]);
        let mut report = run(&facts(), &new);
        let traced: Result<Trace, ()> = Ok(Trace {
            usages: vec![crate::model::Usage::default()],
            limitations: vec!["cut".into()],
        });
        locate(&mut report, true, |_| traced).unwrap();
        assert!(report.findings[0].usage.is_some());
        assert_eq!(report.limitations, ["tracing: cut"]);
        assert!(report.blind[0].gates && report.blind[0].new);
    }

    #[test]
    fn a_name_nothing_reads_is_dropped_only_when_that_can_be_judged() {
        let mut new = facts();
        new.strings = items(&["SOME_NAME"]);
        for (reads, filter, kept) in [
            (Some(false), true, 0),
            (Some(false), false, 1),
            (Some(true), true, 1),
            (None, true, 1),
        ] {
            let mut report = run(&facts(), &new);
            let traced: Result<Trace, ()> = Ok(Trace {
                usages: vec![Usage {
                    reads_environment: reads,
                    ..Usage::default()
                }],
                limitations: vec![],
            });
            locate(&mut report, filter, |_| traced).unwrap();
            assert_eq!(report.findings.len(), kept, "{reads:?} {filter}");
            assert_eq!(report.noise.len(), 1 - kept);
        }
    }

    #[test]
    fn findings_that_matter_come_first_and_nothing_is_hidden() {
        let (mut old, mut new) = (facts(), facts());
        old.needed = items(&["libc.so.6"]);
        new.needed = items(&["libc.so.6", "libz.so.1"]);
        new.runpath = items(&["/added"]);
        new.imports = items(&["puts", "connect"]);
        new.strings = items(&["/etc/passwd"]);
        new.load = vec![entry(Some("a"), 1)];
        new.hardening.relro = set(Relro::None);
        let report = run(&old, &new);
        let kinds: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
        assert_eq!(
            kinds,
            [
                "import",
                "load-time-code",
                "hardening",
                "library",
                "runpath",
                "import",
                "file-path"
            ]
        );
        assert_eq!(report.findings[0].value, "connect");
        assert_eq!(report.findings[5].value, "puts");
        let (first, rest): (Vec<_>, Vec<_>) = report.findings.iter().partition(|f| matters(f));
        assert_eq!((first.len(), rest.len()), (5, 2));
    }

    #[test]
    fn strings_are_demoted_only_when_the_tracing_could_judge() {
        use crate::model::Reaches;
        let none = Reaches::default();
        let file = Reaches { file: true, ..none };
        let usage = |total, from_data, reaches| Usage {
            total,
            from_data,
            reaches,
            ..Usage::default()
        };
        let cases = [
            // Used, and a function using it reaches a file call.
            (usage(1, false, Some(file)), None),
            // Used, and none of its users reaches one.
            (usage(1, false, Some(none)), Some(Demotion::NoMatchingCall)),
            (usage(0, false, Some(none)), Some(Demotion::Unreferenced)),
            // Also stored in data, or a file that could not be judged.
            (usage(1, true, Some(none)), None),
            (usage(0, true, Some(none)), None),
            (usage(0, false, None), None),
        ];
        for (usage, expected) in cases {
            let mut new = facts();
            new.strings = items(&["/var/lib/demo/state"]);
            let mut report = run(&facts(), &new);
            let traced: Result<Trace, ()> = Ok(Trace {
                usages: vec![usage.clone()],
                limitations: vec![],
            });
            locate(&mut report, true, |_| traced).unwrap();
            assert_eq!(report.findings.len(), 1, "{usage:?}");
            assert_eq!(report.findings[0].demoted, expected, "{usage:?}");
            // Nothing is dropped or removed from the failing count.
            assert!(report.noise.is_empty());
        }
    }

    #[test]
    fn a_demoted_string_sorts_after_the_rest() {
        use crate::model::Reaches;
        let mut new = facts();
        new.strings = items(&["/var/lib/demo/state", "SOME_NAME_X"]);
        new.imports = items(&["puts"]);
        let mut report = run(&facts(), &new);
        let quiet = Usage {
            total: 1,
            reaches: Some(Reaches::default()),
            reads_environment: Some(true),
            ..Usage::default()
        };
        let traced: Result<Trace, ()> = Ok(Trace {
            usages: vec![Usage::default(), quiet.clone(), quiet],
            limitations: vec![],
        });
        locate(&mut report, true, |_| traced).unwrap();
        let order: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
        assert_eq!(order, ["import", "env-var", "file-path"]);
        assert!(report.findings[2].demoted.is_some());
        assert!(report.findings[1].demoted.is_none());
    }

    #[test]
    fn architectures_and_limitations_are_stated() {
        let (mut old, mut new) = (facts(), facts());
        old.limitations = vec!["x".into()];
        new.arch = "aarch64";
        let report = run(&old, &new);
        assert_eq!(report.limitations.len(), 2);
        assert_eq!(report.limitations[1], "old: x");
    }
}
