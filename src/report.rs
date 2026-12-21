//! Text and JSON output. Values come from untrusted files and are escaped.

use std::fmt::Write;

use crate::classify::Class;
use crate::diff::{Demotion, Finding, Report, Status, matters};
use crate::model::{Usage, Use};

const EMPTY: &str =
    "No new facts found among those xray compares. That is not a verdict on the new file.";

/// Make control and bidirectional-formatting characters visible.
pub fn printable(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                c.escape_unicode().to_string()
            } else {
                c.into()
            }
        })
        .collect()
}

/// How many names of a long call path are shown at each end.
const PATH_ENDS: usize = 4;

pub(crate) fn chain(path: &[String]) -> String {
    let mut names: Vec<String> = path.iter().map(|n| printable(n)).collect();
    if names.len() > PATH_ENDS * 2 {
        names.splice(PATH_ENDS..names.len() - PATH_ENDS, ["...".into()]);
    }
    names.join(" -> ")
}

fn one_use(found: &Use) -> String {
    let function = printable(&found.function);
    let how = match found.root {
        Some(root) => format!("from {}: {}", root.label(), chain(&found.path)),
        None if found.pointer => format!(
            "only through a pointer (indirect call, unresolved): {}",
            chain(&found.path)
        ),
        None => "no direct call path from a load-time or exported function".into(),
    };
    format!("used by {function}, {how}")
}

/// The lines that say who references a finding.
pub(crate) fn used_by(usage: &Usage) -> Vec<String> {
    let mut lines: Vec<String> = usage.uses.iter().map(one_use).collect();
    if usage.total > usage.uses.len() {
        lines.push(format!(
            "and {} more functions",
            usage.total - usage.uses.len()
        ));
    }
    if usage.from_data {
        lines.push("also stored in data; which code reads it there is not resolved".into());
    } else if usage.total == 0 {
        lines.push("no reference found in the code".into());
    }
    lines
}

fn write_finding(out: &mut String, f: &Finding) {
    // Writing to a String cannot fail, so the results are ignored.
    let _ = write!(
        out,
        "  {:<15} {}  [{} @ {:#x}]",
        f.kind,
        printable(&f.value),
        printable(&f.section),
        f.offset
    );
    if let Some(capability) = &f.capability {
        let _ = write!(out, " ({})", printable(capability));
    }
    if let Some(note) = &f.note {
        let _ = write!(out, " - {note}");
    }
    match &f.status {
        Status::New => {}
        Status::Expected => out.push_str(" - expected"),
        Status::Accepted(reason) => {
            let _ = write!(out, " - accepted: {}", printable(reason));
        }
    }
    out.push('\n');
    if let Some(usage) = &f.usage {
        for line in used_by(usage) {
            let _ = writeln!(out, "      {line}");
        }
    }
    if f.demoted == Some(Demotion::NoMatchingCall) {
        let _ = writeln!(out, "      {}", no_match(f.kind));
    }
}

/// Says what kind of call none of the users reached.
fn no_match(kind: &str) -> &'static str {
    match Class::from_label(kind) {
        Some(Class::EnvVar) => "no function using it reads the environment",
        Some(Class::Url | Class::Ip) => {
            "no direct-call route from its users to a call that takes a network address"
        }
        Some(Class::Command) => "no direct-call route from its users to a call that runs a command",
        _ => {
            "no direct-call route from its users to a call that takes a file name or runs a program"
        }
    }
}

pub fn text(report: &Report, verbose: bool) -> String {
    let mut out = String::new();
    // Writing to a String cannot fail, so the results are ignored.
    if !report.gained.is_empty() {
        out.push_str("Capabilities gained:\n");
        for (name, symbols) in &report.gained {
            let symbols: Vec<String> = symbols.iter().map(|s| printable(s)).collect();
            let _ = writeln!(out, "  {}: {}", printable(name), symbols.join(", "));
        }
        out.push('\n');
    }
    // Covered findings are counted here and listed with `verbose`.
    let shown: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| verbose || f.status == Status::New)
        .collect();
    let covered = report.findings.len() - shown.len();
    // Findings are ordered, so what matters is first and the demoted come last.
    let (low, main): (Vec<&Finding>, Vec<&Finding>) =
        shown.into_iter().partition(|f| f.demoted.is_some());
    if report.findings.is_empty() {
        let _ = writeln!(out, "{EMPTY}");
    }
    if !main.is_empty() || (low.is_empty() && !report.findings.is_empty()) {
        let _ = writeln!(out, "New in the second file ({}):", main.len());
        let first = main.iter().filter(|f| matters(f)).count();
        for (i, f) in main.into_iter().enumerate() {
            if i == first && first > 0 {
                out.push_str("  Also new:\n");
            }
            write_finding(&mut out, f);
        }
    }
    if !low.is_empty() {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        let _ = writeln!(
            out,
            "Unreferenced or not reaching a matching call ({}):",
            low.len()
        );
        for f in low {
            write_finding(&mut out, f);
        }
    }
    if covered > 0 {
        let _ = writeln!(
            out,
            "\n{covered} findings covered by the policy (--verbose lists them)."
        );
    }
    if verbose {
        let _ = writeln!(out, "\nRemoved as noise ({}):", report.noise.len());
        for d in &report.noise {
            let _ = write!(out, "  {:<15} {}  {}", d.kind, printable(&d.value), d.rule);
            if let Some(old) = &d.old {
                let _ = write!(out, " (old: {})", printable(old));
            }
            out.push('\n');
        }
    } else if !report.noise.is_empty() {
        let _ = writeln!(
            out,
            "\n{} values removed as noise (--verbose lists them).",
            report.noise.len()
        );
    }
    if !report.blind.is_empty() {
        out.push_str("\nBlind spots in the new file:\n");
        for b in &report.blind {
            let mark = match (&b.status, b.new) {
                (Status::Accepted(_), _) => " (accepted)",
                (Status::Expected, _) => " (expected)",
                (Status::New, true) => " (new)",
                (Status::New, false) => "",
            };
            let _ = writeln!(
                out,
                "  {}{mark}: {}",
                printable(&b.key),
                printable(&b.detail)
            );
        }
    }
    let failures = report.failures();
    if failures > 0 {
        let _ = writeln!(out, "\n{failures} not covered: the run fails.");
    }
    if !report.limitations.is_empty() {
        out.push_str("\nCould not see:\n");
        for l in &report.limitations {
            let _ = writeln!(out, "  {l}");
        }
    }
    out
}

pub(crate) fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn status(status: &Status) -> String {
    match status {
        Status::New => "\"status\":\"new\",\"reason\":null".into(),
        Status::Expected => "\"status\":\"expected\",\"reason\":null".into(),
        Status::Accepted(reason) => {
            format!("\"status\":\"accepted\",\"reason\":{}", quote(reason))
        }
    }
}

fn usage(usage: Option<&Usage>) -> String {
    let Some(usage) = usage else {
        return "null".into();
    };
    let uses = array(usage.uses.iter().map(|u| {
        format!(
            "{{\"function\":{},\"address\":{},\"from\":{},\"through_pointer\":{},\"path\":{}}}",
            quote(&u.function),
            u.address,
            u.root.map_or_else(|| "null".into(), |r| quote(r.label())),
            u.pointer,
            array(u.path.iter().map(|p| quote(p)))
        )
    }));
    format!(
        "{{\"functions\":{},\"from_data\":{},\"listed\":{uses}}}",
        usage.total, usage.from_data
    )
}

fn optional(value: Option<&String>) -> String {
    value.map_or_else(|| "null".into(), |v| quote(v))
}

fn array(items: impl Iterator<Item = String>) -> String {
    format!("[{}]", items.collect::<Vec<_>>().join(","))
}

/// One JSON object. `noise` is listed only with `verbose`; its count always is.
pub fn json(report: &Report, verbose: bool) -> String {
    let findings = array(report.findings.iter().map(|f| {
        format!(
            "{{\"kind\":{},\"value\":{},\"section\":{},\"offset\":{},\"capability\":{},\"note\":{},\"key\":{},{},\"fails\":{},\"usage\":{},\"demoted\":{},\"wide\":{}}}",
            quote(f.kind),
            quote(&f.value),
            quote(&f.section),
            f.offset,
            optional(f.capability.as_ref()),
            optional(f.note.as_ref()),
            quote(&f.key),
            status(&f.status),
            f.fails,
            usage(f.usage.as_ref()),
            f.demoted.map_or_else(|| "null".into(), |d| quote(d.label())),
            f.wide,
        )
    }));
    let gained: Vec<String> = report
        .gained
        .iter()
        .map(|(name, symbols)| {
            format!(
                "{}:{}",
                quote(name),
                array(symbols.iter().map(|s| quote(s)))
            )
        })
        .collect();
    let mut out = format!(
        "{{\"findings\":{findings},\"capabilities_gained\":{{{}}},\"noise_count\":{}",
        gained.join(","),
        report.noise.len()
    );
    if verbose {
        let noise = array(report.noise.iter().map(|d| {
            format!(
                "{{\"kind\":{},\"value\":{},\"rule\":{},\"old\":{}}}",
                quote(d.kind),
                quote(&d.value),
                quote(d.rule),
                optional(d.old.as_ref()),
            )
        }));
        let _ = write!(out, ",\"noise\":{noise}");
    }
    let blind = array(report.blind.iter().map(|b| {
        format!(
            "{{\"key\":{},\"detail\":{},\"new\":{},{},\"fails\":{}}}",
            quote(&b.key),
            quote(&b.detail),
            b.new,
            status(&b.status),
            b.fails
        )
    }));
    let _ = write!(out, ",\"blind_spots\":{blind}");
    let limitations = array(report.limitations.iter().map(|l| quote(l)));
    let _ = write!(out, ",\"limitations\":{limitations}}}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_values_are_escaped() {
        assert_eq!(printable("a\x1b[2J\u{202e}b"), "a\\u{1b}[2J\\u{202e}b");
        assert_eq!(quote("a\"\\\n\x01"), "\"a\\\"\\\\\\n\\u0001\"");
    }

    #[test]
    fn an_empty_report_gives_no_verdict() {
        let out = text(&Report::default(), false).to_lowercase();
        assert!(!out.contains("safe") && !out.contains("clean"), "{out}");
    }

    #[test]
    fn every_part_of_a_report_is_printed() {
        let mut report = Report::default();
        report.findings.push(crate::diff::Finding {
            kind: "import",
            value: "connect".into(),
            section: ".dynsym".into(),
            offset: 16,
            capability: Some("network".into()),
            note: None,
            key: "connect".into(),
            status: Status::New,
            fails: true,
            places: vec![],
            usage: None,
            demoted: None,
            wide: false,
        });
        report
            .gained
            .insert("network".into(), vec!["connect".into()]);
        report.noise.push(crate::diff::Dropped {
            kind: "import",
            value: "open64".into(),
            rule: "libc-alias",
            old: Some("open".into()),
        });
        report.limitations.push("stripped".into());

        let short = text(&report, false);
        for part in [
            "Capabilities gained:\n  network: connect",
            "New in the second file (1):",
            "[.dynsym @ 0x10] (network)",
            "1 values removed",
            "Could not see:\n  stripped",
        ] {
            assert!(short.contains(part), "{part}: {short}");
        }
        assert!(!short.contains("open64") && !short.contains(EMPTY));
        assert!(text(&report, true).contains("open64  libc-alias (old: open)"));

        let long = json(&report, true);
        for part in [
            "\"capability\":\"network\",\"note\":null",
            "\"capabilities_gained\":{\"network\":[\"connect\"]}",
            "\"noise_count\":1",
            "\"old\":\"open\"",
            "\"limitations\":[\"stripped\"]",
        ] {
            assert!(long.contains(part), "{part}: {long}");
        }
        assert!(!json(&report, false).contains("open64"));
        assert_eq!(quote("a b"), "\"a b\"");
    }

    #[test]
    fn findings_that_matter_are_printed_first() {
        let make = |kind, value: &str, capability: Option<&str>| crate::diff::Finding {
            kind,
            value: value.into(),
            section: ".s".into(),
            offset: 1,
            capability: capability.map(str::to_owned),
            note: None,
            key: value.into(),
            status: Status::New,
            fails: false,
            places: vec![],
            usage: None,
            demoted: None,
            wide: false,
        };
        let mut report = Report {
            findings: vec![
                make("file-path", "/etc/x", None),
                make("import", "puts", None),
                make("library", "libz.so.1", None),
                make("import", "connect", Some("network")),
            ],
            ..Report::default()
        };
        report.order();
        let out = text(&report, false);
        let at = |needle: &str| {
            out.find(needle)
                .unwrap_or_else(|| panic!("{needle}: {out}"))
        };
        assert!(at("connect") < at("libz.so.1"));
        assert!(at("libz.so.1") < at("Also new:"));
        assert!(at("Also new:") < at("puts") && at("Also new:") < at("/etc/x"));
        // A report with only one group has no divider.
        report.findings.truncate(1);
        assert!(!text(&report, false).contains("Also new:"));
    }

    #[test]
    fn use_lines_say_how_much_is_known() {
        let names: Vec<String> = (0..10).map(|i| format!("f{i}")).collect();
        assert_eq!(
            chain(&names[..8]),
            "f0 -> f1 -> f2 -> f3 -> f4 -> f5 -> f6 -> f7"
        );
        assert_eq!(
            chain(&names),
            "f0 -> f1 -> f2 -> f3 -> ... -> f6 -> f7 -> f8 -> f9"
        );

        let unreached = Use {
            function: "g\x1b".into(),
            address: 1,
            root: None,
            path: vec![],
            pointer: false,
        };
        let mut usage = Usage {
            reads_environment: None,
            uses: vec![unreached],
            total: 3,
            from_data: false,
            reaches: None,
        };
        assert_eq!(
            used_by(&usage),
            [
                "used by g\\u{1b}, no direct call path from a load-time or exported function",
                "and 2 more functions"
            ]
        );
        usage = Usage::default();
        assert_eq!(used_by(&usage), ["no reference found in the code"]);
        usage.from_data = true;
        assert_eq!(used_by(&usage).len(), 1);
    }
}
