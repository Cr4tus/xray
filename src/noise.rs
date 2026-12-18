//! Differences that come from rebuilding rather than from changing a program.
//!
//! A value is only ever dropped by these rules when the drop is reported.

use crate::classify::Class;

pub const VERSION: &str = "version-number";
pub const DATE: &str = "date";
pub const HASH: &str = "build-hash";
pub const SOURCE_PATH: &str = "build-path";
pub const RUNTIME: &str = "toolchain-symbol";
pub const ALIAS: &str = "libc-alias";
pub const NOT_READ: &str = "environment-not-read";

/// Symbols that compilers and linkers add on their own.
const RUNTIME_SYMBOLS: &[&str] = &[
    "__gmon_start__",
    "__cxa_finalize",
    "_ITM_deregisterTMCloneTable",
    "_ITM_registerTMCloneTable",
];

/// Large-file variants that differ from the plain name only by build flags.
const LARGE_FILE: &[&str] = &[
    "open",
    "openat",
    "fopen",
    "freopen",
    "creat",
    "stat",
    "fstat",
    "lstat",
    "fstatat",
    "lseek",
    "fseeko",
    "ftello",
    "mmap",
    "pread",
    "pwrite",
    "truncate",
    "ftruncate",
    "readdir",
    "mkstemp",
    "tmpfile",
    "fcntl",
    "statvfs",
    "fstatvfs",
    "getrlimit",
    "setrlimit",
];

pub fn is_runtime_symbol(name: &str) -> bool {
    RUNTIME_SYMBOLS.contains(&name)
}

/// The plain name behind fortified, C-standard and large-file variants.
pub fn canonical_symbol(name: &str) -> &str {
    if let Some(inner) = name.strip_prefix("__").and_then(|n| n.strip_suffix("_chk"))
        && inner != "stack"
    {
        return inner;
    }
    for prefix in ["__isoc99_", "__isoc23_"] {
        if let Some(inner) = name.strip_prefix(prefix) {
            return inner;
        }
    }
    match name.strip_suffix("64") {
        Some(plain) if LARGE_FILE.contains(&plain) => plain,
        _ => name,
    }
}

/// Source file names and compiler directories left in by the build.
pub fn is_build_path(path: &str) -> bool {
    let source = [".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".go", ".S"]
        .iter()
        .any(|e| path.ends_with(e));
    source
        || ["/build/", "/builddir/", "/usr/src/", "/rustc/"]
            .iter()
            .any(|p| path.starts_with(p))
}

/// `value` with the changing parts masked, and the rules that masked something.
pub fn normalise(class: Class, value: &str) -> (String, Vec<&'static str>) {
    let (keep, rest) = match class {
        // The scheme and host of a URL are never masked.
        Class::Url => {
            let host = value.find("://").map_or(0, |i| i + 3);
            let end = value[host..].find('/').map_or(value.len(), |i| host + i);
            value.split_at(end)
        }
        Class::Path | Class::Command => ("", value),
        Class::Ip | Class::EnvVar => return (value.into(), Vec::new()),
    };
    let mut rules = Vec::new();
    let mut out = rest.to_owned();
    let mut apply = |rule, masked: String, out: &mut String| {
        if masked != *out {
            rules.push(rule);
            *out = masked;
        }
    };
    apply(DATE, mask_dates(&out), &mut out);
    if class == Class::Path {
        apply(HASH, mask_hashes(&out), &mut out);
    }
    apply(VERSION, mask_versions(&out), &mut out);
    (format!("{keep}{out}"), rules)
}

/// Replace `1.2`, `1.2.3` and so on with a marker.
pub fn mask_versions(text: &str) -> String {
    let bytes = text.as_bytes();
    let digits = |from: usize| {
        bytes[from..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let mut out = String::new();
    let (mut at, mut copied) = (0, 0);
    while at < bytes.len() {
        let mut end = at + digits(at);
        if end == at {
            at += 1;
            continue;
        }
        let mut dotted = false;
        while bytes.get(end) == Some(&b'.') && digits(end + 1) > 0 {
            end += 1 + digits(end + 1);
            dotted = true;
        }
        if dotted {
            out.push_str(&text[copied..at]);
            out.push_str("<version>");
            copied = end;
        }
        at = end;
    }
    out.push_str(&text[copied..]);
    out
}

/// Replace `YYYY-MM-DD` with a marker.
fn mask_dates(text: &str) -> String {
    let is_date = |w: &[u8]| {
        w.starts_with(b"20")
            && w.iter().enumerate().all(|(i, b)| match i {
                4 | 7 => *b == b'-',
                _ => b.is_ascii_digit(),
            })
    };
    let bytes = text.as_bytes();
    let mut out = String::new();
    let (mut at, mut copied) = (0, 0);
    while at + 10 <= bytes.len() {
        if is_date(&bytes[at..at + 10]) {
            out.push_str(&text[copied..at]);
            out.push_str("<date>");
            at += 10;
            copied = at;
        } else {
            at += 1;
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// Replace runs of 16 or more hexadecimal digits with a marker.
fn mask_hashes(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while !rest.is_empty() {
        let run = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        if run >= 16 && rest.as_bytes()[..run].iter().any(u8::is_ascii_digit) {
            out.push_str("<hash>");
            rest = &rest[run..];
        } else {
            let step = run.max(rest.chars().next().map_or(1, char::len_utf8));
            out.push_str(&rest[..step]);
            rest = &rest[step..];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(
            mask_versions("/lib/x-1.2.3/y.so.4"),
            "/lib/x-<version>/y.so.4"
        );
        for text in ["v1", "a.b", "1.", ".5", "é1é", ""] {
            assert_eq!(mask_versions(text), text);
        }
    }

    #[test]
    fn dates_and_hashes() {
        assert_eq!(mask_dates("a/2026-12-18/b"), "a/<date>/b");
        assert_eq!(mask_dates("2026-1-1"), "2026-1-1");
        for text in ["1026-12-18", "2026/12/18", "20xx-12-18", "2026-12-1"] {
            assert_eq!(mask_dates(text), text);
        }
        assert_eq!(mask_hashes("/x/0123456789abcdef0/é"), "/x/<hash>/é");
        assert_eq!(mask_hashes("/x/deadbeef"), "/x/deadbeef");
    }

    #[test]
    fn a_url_host_is_never_masked() {
        let (masked, rules) = normalise(Class::Url, "http://10.0.0.1/v1.2/x");
        assert_eq!(masked, "http://10.0.0.1/v<version>/x");
        assert_eq!(rules, [VERSION]);
        assert_eq!(normalise(Class::Ip, "10.0.0.1").0, "10.0.0.1");
    }

    #[test]
    fn symbol_aliases() {
        assert!(is_runtime_symbol("__cxa_finalize") && !is_runtime_symbol("connect"));
        for (from, to) in [
            ("__memcpy_chk", "memcpy"),
            ("__isoc23_strtol", "strtol"),
            ("open64", "open"),
            ("__stack_chk_fail", "__stack_chk_fail"),
            ("__stack_chk", "__stack_chk"),
            ("base64", "base64"),
        ] {
            assert_eq!(canonical_symbol(from), to, "{from}");
        }
    }

    #[test]
    fn build_paths() {
        assert!(is_build_path("/home/a/x.c") && is_build_path("/build/pkg/lib"));
        assert!(!is_build_path("/etc/ld.so.preload"));
    }
}
