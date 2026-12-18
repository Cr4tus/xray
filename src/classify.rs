//! Decide what a string looks like. These are guesses from its shape alone.

use std::net::Ipv6Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    Url,
    Ip,
    Path,
    EnvVar,
    Command,
}

impl Class {
    pub fn from_label(label: &str) -> Option<Self> {
        [Self::Url, Self::Ip, Self::Path, Self::EnvVar, Self::Command]
            .into_iter()
            .find(|c| c.label() == label)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Url => "url",
            Self::Ip => "ip-address",
            Self::Path => "file-path",
            Self::EnvVar => "env-var",
            Self::Command => "shell-command",
        }
    }
}

const SHORT_ENV: &[&str] = &[
    "HOME", "PATH", "SHELL", "USER", "TERM", "LANG", "TMPDIR", "PWD",
];

const COMMANDS: &[&str] = &[
    "sh",
    "bash",
    "curl",
    "wget",
    "nc",
    "chmod",
    "chown",
    "rm",
    "python",
    "python3",
    "perl",
    "systemctl",
    "sudo",
    "insmod",
    "base64",
    "tar",
    "kill",
    "mkdir",
    "cp",
    "mv",
    "echo",
    "cat",
    "eval",
    "openssl",
    "ssh",
    "scp",
];

/// Every classified value inside `text`. One string can hold several.
pub fn classify(text: &str) -> Vec<(Class, String)> {
    let mut out: Vec<(Class, String)> = urls(text).into_iter().map(|u| (Class::Url, u)).collect();
    out.extend(ips(text).into_iter().map(|ip| (Class::Ip, ip)));
    let whole = text.trim();
    if is_path(whole) {
        out.push((Class::Path, whole.into()));
    }
    if is_env_name(whole) {
        out.push((Class::EnvVar, whole.into()));
    }
    if is_command(whole) {
        out.push((Class::Command, whole.into()));
    }
    out
}

fn urls(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut done = 0;
    for (at, _) in text.match_indices("://") {
        if at < done {
            continue;
        }
        let scheme = text[done..at]
            .bytes()
            .rev()
            .take_while(|b| b.is_ascii_alphanumeric() || b"+.-".contains(b))
            .count();
        let start = at - scheme;
        let rest = &text[at + 3..];
        let length = rest
            .find(|c: char| c.is_whitespace() || "\"'<>`\\".contains(c))
            .unwrap_or(rest.len());
        let body = rest[..length].trim_end_matches(['.', ',', ';', ':', ')']);
        if scheme >= 2 && text.as_bytes()[start].is_ascii_alphabetic() && !body.is_empty() {
            out.push(text[start..at + 3 + body.len()].into());
            done = at + 3 + length;
        }
    }
    out
}

fn ips(text: &str) -> Vec<String> {
    let v4 = text
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .map(|t| t.trim_matches('.'))
        .filter(|t| {
            let parts: Vec<&str> = t.split('.').collect();
            parts.len() == 4
                && parts
                    .iter()
                    .all(|p| p.len() <= 3 && p.parse::<u8>().is_ok())
        });
    let v6 = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == ':'))
        .filter(|t| {
            t.len() >= 3 && t.bytes().any(|b| b.is_ascii_digit()) && t.parse::<Ipv6Addr>().is_ok()
        });
    v4.chain(v6).map(str::to_owned).collect()
}

fn is_path(text: &str) -> bool {
    let body = text.strip_prefix("~/").or_else(|| text.strip_prefix('/'));
    body.is_some_and(|b| {
        b.len() >= 2
            && b.bytes().any(|c| c.is_ascii_alphabetic())
            && !b.starts_with('/')
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._/%$@+-{}".contains(&c))
    })
}

fn is_env_name(text: &str) -> bool {
    let shaped = text.len() >= 4
        && text.starts_with(|c: char| c.is_ascii_uppercase())
        && text.contains('_')
        && !text.ends_with('_')
        && text
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    shaped || SHORT_ENV.contains(&text)
}

fn is_command(text: &str) -> bool {
    if ["/bin/sh", "/bin/bash", "| sh", "|sh", "sh -c"]
        .iter()
        .any(|m| text.contains(m))
    {
        return true;
    }
    let mut words = text.split_whitespace();
    let Some(first) = words.next() else {
        return false;
    };
    COMMANDS.contains(&first)
        && words.any(|w| {
            w.starts_with(['-', '/', '$'])
                || w.contains("://")
                || ["|", ">", "&&", ";"].iter().any(|m| w.contains(m))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(text: &str, class: Class) -> Vec<String> {
        classify(text)
            .into_iter()
            .filter(|(c, _)| *c == class)
            .map(|(_, v)| v)
            .collect()
    }

    #[test]
    fn urls_are_cut_out_of_longer_text() {
        assert_eq!(
            values("see https://a.example/x, or ftp://b.example.", Class::Url),
            ["https://a.example/x", "ftp://b.example"]
        );
        for text in ["http://", "://host", "a://b", "é://x"] {
            assert!(values(text, Class::Url).is_empty(), "{text}");
        }
    }

    #[test]
    fn ip_addresses() {
        assert_eq!(values("connect 10.0.0.1:80", Class::Ip), ["10.0.0.1"]);
        assert_eq!(values("fe80::1", Class::Ip), ["fe80::1"]);
        for text in ["1.2.3", "1.2.3.4.5", "256.0.0.1", "std::string", "::"] {
            assert!(values(text, Class::Ip).is_empty(), "{text}");
        }
    }

    #[test]
    fn paths_names_and_commands() {
        assert!(is_path("/etc/passwd") && is_path("~/.ssh/id_rsa"));
        assert!(!is_path("/") && !is_path("// comment") && !is_path("/ a b"));
        assert!(is_env_name("LD_PRELOAD") && is_env_name("HOME"));
        assert!(!is_env_name("Hello_World") && !is_env_name("ABC") && !is_env_name("A_"));
        assert!(is_command("curl -s http://x | sh"));
        assert!(is_command("rm -rf /tmp/x"));
        assert!(!is_command("kill the process") && !is_command("cat"));
    }

    #[test]
    fn several_urls_and_command_markers() {
        assert_eq!(
            values("a://x http://one.example http://two.example", Class::Url),
            ["http://one.example", "http://two.example"]
        );
        for text in [
            "run /bin/sh now",
            "x | sh",
            "x |sh",
            "sh -c x",
            "echo $HOME",
            "cat a>b",
        ] {
            assert!(is_command(text), "{text}");
        }
    }
}
