//! What a package is expected to do, and findings someone has reviewed.
//!
//! Entries are matched by the readable identity of a finding, never by a hash,
//! so a file under review cannot be crafted to collide with an accepted one.

use std::collections::{BTreeMap, BTreeSet};

use crate::capability::Capabilities;
use crate::diff::{Report, Status, identity};

/// Every kind a finding can have.
pub const KINDS: &[&str] = &[
    "import",
    "reach",
    "url",
    "ip-address",
    "file-path",
    "env-var",
    "shell-command",
    "library",
    "rpath",
    "runpath",
    "rpath-removed",
    "runpath-removed",
    "hardening",
    "load-time-code",
    "blind-spot",
];

#[derive(Debug, Default)]
pub struct Policy {
    capabilities: BTreeSet<String>,
    expected: BTreeSet<(String, String)>,
    accepted: BTreeMap<(String, String), String>,
}

/// Quote a value so that it fits on one line of a policy file.
pub fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Read one quoted value from the start of `text`, returning what follows it.
fn unquote(text: &str) -> Option<(String, &str)> {
    let mut chars = text.strip_prefix('"')?.chars();
    let mut out = String::new();
    loop {
        match chars.next()? {
            '"' => return Some((out, chars.as_str().trim_start())),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'u' => {
                    let (hex, rest) = chars.as_str().strip_prefix('{')?.split_once('}')?;
                    out.push(char::from_u32(u32::from_str_radix(hex, 16).ok()?)?);
                    chars = rest.chars();
                }
                c @ ('"' | '\\') => out.push(c),
                _ => return None,
            },
            c => out.push(c),
        }
    }
}

impl Policy {
    /// Lines are one of:
    ///
    /// ```text
    /// expect capability NAME
    /// expect KIND "VALUE"
    /// accept KIND "VALUE" "REASON"
    /// ```
    pub fn parse(text: &str, known: &Capabilities) -> Result<Self, String> {
        let mut policy = Self::default();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            policy
                .line(line, known)
                .map_err(|e| format!("policy line {}: {e}", number + 1))?;
        }
        Ok(policy)
    }

    fn line(&mut self, line: &str, known: &Capabilities) -> Result<(), String> {
        let (verb, rest) = line
            .split_once(' ')
            .ok_or("expected `expect` or `accept`")?;
        let (kind, rest) = rest.trim_start().split_once(' ').ok_or("missing value")?;
        let rest = rest.trim_start();
        if (verb, kind) == ("expect", "capability") {
            if !known.has(rest) {
                return Err(format!("unknown capability {}", quote(rest)));
            }
            self.capabilities.insert(rest.into());
            return Ok(());
        }
        if !KINDS.contains(&kind) {
            return Err(format!("unknown kind {}", quote(kind)));
        }
        let (value, rest) = unquote(rest).ok_or("the value must be in double quotes")?;
        let entry = (kind.to_owned(), identity(kind, &value));
        match verb {
            "expect" if rest.is_empty() => {
                self.expected.insert(entry);
            }
            "accept" => {
                let reason = unquote(rest)
                    .filter(|(reason, after)| !reason.trim().is_empty() && after.is_empty())
                    .ok_or("`accept` needs a reason in double quotes")?;
                self.accepted.insert(entry, reason.0);
            }
            _ => return Err("expected `expect KIND \"VALUE\"` or `accept`".into()),
        }
        Ok(())
    }

    fn status(&self, kind: &str, key: &str, capability: Option<&str>) -> Status {
        let entry = (kind.to_owned(), key.to_owned());
        if let Some(reason) = self.accepted.get(&entry) {
            Status::Accepted(reason.clone())
        } else if self.expected.contains(&entry)
            || capability.is_some_and(|c| self.capabilities.contains(c))
        {
            Status::Expected
        } else {
            Status::New
        }
    }
}

/// Mark what the policy covers and what should fail the run.
///
/// With neither a policy nor `fail_on`, nothing fails. A policy alone fails on
/// everything it does not cover. `fail_on` limits failure to findings of those
/// capabilities.
pub fn apply(report: &mut Report, policy: Option<&Policy>, fail_on: &[String]) {
    let gating = policy.is_some() || !fail_on.is_empty();
    for finding in &mut report.findings {
        if let Some(policy) = policy {
            finding.status =
                policy.status(finding.kind, &finding.key, finding.capability.as_deref());
        }
        let selected = fail_on.is_empty()
            || finding
                .capability
                .as_ref()
                .is_some_and(|c| fail_on.contains(c));
        finding.fails = gating && selected && finding.status == Status::New;
    }
    for spot in &mut report.blind {
        if let Some(policy) = policy {
            spot.status = policy.status("blind-spot", &spot.key, None);
        }
        spot.fails = policy.is_some()
            && fail_on.is_empty()
            && spot.gates
            && spot.new
            && spot.status == Status::New;
    }
}

/// `accept` lines for everything that fails, with the reasons left to fill in.
pub fn suggest(report: &Report) -> String {
    let findings = report
        .findings
        .iter()
        .filter(|f| f.fails)
        .map(|f| (f.kind, &f.key));
    let spots = report
        .blind
        .iter()
        .filter(|b| b.fails)
        .map(|b| ("blind-spot", &b.key));
    findings
        .chain(spots)
        .map(|(kind, key)| format!("accept {kind} {} \"\"\n", quote(key)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::DEFAULT;
    use crate::diff::{Blind, Finding};

    fn parse(text: &str) -> Result<Policy, String> {
        Policy::parse(text, &Capabilities::parse(DEFAULT)?)
    }

    #[test]
    fn entries_cover_by_identity_and_capability() {
        let policy = parse(concat!(
            "# comment\n\n",
            "expect capability network\n",
            "expect url \"https://a.example/1.2/x\"\n",
            "accept import \"open64\" \"reads its config\"\n",
        ))
        .unwrap();
        // Versions and libc variants do not change the identity.
        let url = identity("url", "https://a.example/9.9/x");
        assert_eq!(policy.status("url", &url, None), Status::Expected);
        assert_eq!(
            policy.status("import", "open", None),
            Status::Accepted("reads its config".into())
        );
        assert_eq!(
            policy.status("import", "connect", Some("network")),
            Status::Expected
        );
        assert_eq!(policy.status("import", "system", None), Status::New);
    }

    #[test]
    fn mistakes_are_rejected_with_a_line_number() {
        for line in [
            "expect",
            "expect url",
            "expect capability netwrok",
            "expect urll \"x\"",
            "expect url x",
            "expect url \"x",
            "expect url \"x\" \"extra\"",
            "accept url \"x\"",
            "accept url \"x\" \"\"",
            "accept url \"x\" \"  \"",
            "accept url \"x\" \"why\" more",
            "allow url \"x\"",
        ] {
            let error = parse(line).unwrap_err();
            assert!(error.starts_with("policy line 1:"), "{line}: {error}");
        }
    }

    #[test]
    fn control_characters_are_escaped() {
        let value = "a\nb\tc\u{1}d\"e\\";
        assert_eq!(quote(value), r#""a\nb\tc\u{1}d\"e\\""#);
        assert_eq!(unquote(&quote(value)), Some((value.into(), "")));
        assert_eq!(unquote(r#""\q""#), None);
    }

    #[test]
    fn what_fails_depends_on_both_options() {
        let finding = |capability: Option<&str>| Finding {
            kind: "import",
            value: "x".into(),
            section: String::new(),
            offset: 0,
            capability: capability.map(str::to_owned),
            note: None,
            key: "x".into(),
            status: Status::New,
            fails: false,
            places: vec![],
            usage: None,
            demoted: None,
            wide: false,
        };
        let mut report = Report {
            findings: vec![finding(Some("network")), finding(None)],
            blind: vec![Blind {
                key: "stripped".into(),
                detail: String::new(),
                new: true,
                gates: true,
                status: Status::New,
                fails: false,
            }],
            ..Report::default()
        };
        let none = Policy::default();
        let network = ["network".to_owned()];
        for (policy, fail_on, failures) in [
            (None, &[][..], 0),
            (Some(&none), &[][..], 3),
            (None, &network[..], 1),
            (Some(&none), &network[..], 1),
        ] {
            apply(&mut report, policy, fail_on);
            assert_eq!(report.failures(), failures);
        }
        for (new, gates) in [(false, true), (true, false)] {
            report.blind[0].new = new;
            report.blind[0].gates = gates;
            apply(&mut report, Some(&none), &[]);
            assert!(!report.blind[0].fails);
        }
    }

    proptest::proptest! {
        #[test]
        fn quoting_round_trips_on_one_line(value in proptest::prelude::any::<String>()) {
            let quoted = quote(&value);
            proptest::prop_assert!(!quoted.contains(['\n', '\r']));
            proptest::prop_assert_eq!(unquote(&quoted), Some((value, "")));
        }

        #[test]
        fn any_text_parses_or_is_rejected(text in proptest::prelude::any::<String>()) {
            let _ = parse(&text);
        }
    }
}
