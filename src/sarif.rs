//! SARIF 2.1.0, for code scanning tools. Levels say what failed the run; they
//! are not a judgement of risk.

use std::fmt::Write;

use crate::diff::{Finding, Report, Status};
use crate::policy::{KINDS, quote as policy_quote};
use crate::report::{quote, used_by};

/// A file path as a relative or absolute URI reference.
fn uri(path: &str) -> String {
    let mut out = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

struct Entry<'a> {
    kind: &'a str,
    key: &'a str,
    message: String,
    fails: bool,
    status: &'a Status,
    /// File, byte offset and section.
    place: (&'a str, Option<u64>, Option<&'a str>),
}

fn result(entry: &Entry) -> String {
    let (file, offset, section) = entry.place;
    let region = offset.map_or_else(String::new, |o| {
        format!(",\"region\":{{\"byteOffset\":{o}}}")
    });
    let logical = section.map_or_else(String::new, |s| {
        format!(",\"logicalLocations\":[{{\"name\":{}}}]", quote(s))
    });
    let suppressions = match entry.status {
        Status::New => String::new(),
        Status::Expected => ",\"suppressions\":[{\"kind\":\"external\"}]".into(),
        Status::Accepted(reason) => format!(
            ",\"suppressions\":[{{\"kind\":\"external\",\"justification\":{}}}]",
            quote(reason)
        ),
    };
    format!(
        "{{\"ruleId\":{},\"level\":\"{}\",\"message\":{{\"text\":{}}},\
         \"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}}{region}}}{logical}}}],\
         \"partialFingerprints\":{{\"xray/v1\":{}}}{suppressions}}}",
        quote(entry.kind),
        if entry.fails { "error" } else { "note" },
        quote(&entry.message),
        quote(&uri(file)),
        quote(&format!("{} {}", entry.kind, policy_quote(entry.key))),
    )
}

fn message(finding: &Finding) -> String {
    let mut out = format!("New {}: {}", finding.kind, finding.value);
    if let Some(capability) = &finding.capability {
        let _ = write!(out, " (capability: {capability})");
    }
    if let Some(note) = &finding.note {
        let _ = write!(out, " - {note}");
    }
    for line in finding.usage.iter().flat_map(used_by) {
        let _ = write!(out, "\n{line}");
    }
    out
}

/// `old` and `new` are the paths as given on the command line.
pub fn sarif(report: &Report, old: &str, new: &str) -> String {
    let rules: Vec<String> = KINDS
        .iter()
        .map(|k| format!("{{\"id\":{}}}", quote(k)))
        .collect();
    let findings = report.findings.iter().map(|f| {
        // Removals are located in the file that had them.
        let file = if f.kind.ends_with("-removed") {
            old
        } else {
            new
        };
        result(&Entry {
            kind: f.kind,
            key: &f.key,
            message: message(f),
            fails: f.fails,
            status: &f.status,
            place: (file, Some(f.offset), Some(&f.section)),
        })
    });
    // A blind spot the old file already had is not news.
    let spots = report.blind.iter().filter(|b| b.new).map(|b| {
        result(&Entry {
            kind: "blind-spot",
            key: &b.key,
            message: format!("New blind spot: {}", b.detail),
            fails: b.fails,
            status: &b.status,
            place: (new, None, None),
        })
    });
    let results: Vec<String> = findings.chain(spots).collect();
    let notes: Vec<String> = report
        .limitations
        .iter()
        .map(|l| {
            format!(
                "{{\"level\":\"warning\",\"message\":{{\"text\":{}}}}}",
                quote(l)
            )
        })
        .collect();
    format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\
         \"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"xray\",\"version\":{},\"rules\":[{}]}}}},\
         \"invocations\":[{{\"executionSuccessful\":true,\"toolExecutionNotifications\":[{}]}}],\
         \"results\":[{}]}}]}}\n",
        quote(env!("CARGO_PKG_VERSION")),
        rules.join(","),
        notes.join(","),
        results.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::Blind;

    #[test]
    fn levels_places_and_suppressions() {
        let finding = |kind, fails, status| Finding {
            kind,
            value: "v".into(),
            section: ".rodata".into(),
            offset: 9,
            capability: Some("network".into()),
            note: Some("n".into()),
            key: "v".into(),
            status,
            fails,
            places: vec![],
            usage: None,
            demoted: None,
            wide: false,
        };
        let spot = |new| Blind {
            key: "stripped".into(),
            detail: "no symbols".into(),
            new,
            gates: true,
            status: Status::Expected,
            fails: false,
        };
        let report = Report {
            findings: vec![
                finding("url", true, Status::New),
                finding("rpath-removed", false, Status::Accepted("why".into())),
            ],
            blind: vec![spot(true), spot(false)],
            limitations: vec!["cut".into()],
            ..Report::default()
        };
        let out = sarif(&report, "a b/old", "new");
        for part in [
            "\"level\":\"error\"",
            "\"uri\":\"a%20b/old\"},\"region\":{\"byteOffset\":9}",
            "\"justification\":\"why\"",
            "New url: v (capability: network) - n",
            "\"xray/v1\":\"url \\\"v\\\"\"",
            "\"text\":\"cut\"",
        ] {
            assert!(out.contains(part), "{part}: {out}");
        }
        assert_eq!(out.matches("New blind spot").count(), 1);
    }
}
