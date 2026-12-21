//! Imports that take a file name, a network address or a command, read from
//! `data/sinks.txt`.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use crate::classify::Class;
use crate::model::Sink;
use crate::noise::canonical_symbol;

const DEFAULT: &str = include_str!("../data/sinks.txt");

type Table = BTreeMap<String, Vec<Sink>>;

/// Lines are `sink: symbol symbol ...`; `#` starts a comment line.
fn parse(text: &str) -> Result<Table, String> {
    let mut map: Table = BTreeMap::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || {
            format!(
                "sink file line {}: expected `file|network|exec: symbols`",
                number + 1
            )
        };
        let (name, symbols) = line.split_once(':').ok_or_else(bad)?;
        let sink = Sink::ALL
            .into_iter()
            .find(|s| s.label() == name.trim())
            .ok_or_else(bad)?;
        for symbol in symbols.split_whitespace() {
            let sinks = map.entry(symbol.to_owned()).or_default();
            if !sinks.contains(&sink) {
                sinks.push(sink);
            }
        }
    }
    Ok(map)
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    // The embedded file is tested to parse, so an error cannot happen.
    TABLE.get_or_init(|| parse(DEFAULT).unwrap_or_default())
}

/// The sinks an import is, after folding its variants into the plain name.
pub fn of(symbol: &str) -> &'static [Sink] {
    table()
        .get(canonical_symbol(symbol))
        .map_or(&[], Vec::as_slice)
}

/// The sinks a string of this kind can be passed to. `None` for names of
/// environment variables, which are judged by whether the environment is read.
pub fn relevant(class: Class) -> Option<&'static [Sink]> {
    match class {
        Class::Url => Some(&[Sink::Network, Sink::Exec]),
        // An address can sit inside a command or a URL passed to one.
        Class::Ip => Some(&[Sink::Network, Sink::Exec]),
        // A path can name a program to run or a socket to connect to.
        Class::Path => Some(&[Sink::File, Sink::Exec, Sink::Network]),
        Class::Command => Some(&[Sink::Exec]),
        Class::EnvVar => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_file_parses_and_folds_variants() {
        let table = parse(DEFAULT).unwrap_or_else(|e| panic!("{e}"));
        assert!(table.len() > 50);
        assert_eq!(of("fopen64"), [Sink::File]);
        assert_eq!(of("__open64_2"), []);
        assert_eq!(of("connect"), [Sink::Network]);
        assert_eq!(of("system"), [Sink::Exec]);
        assert_eq!(of("puts"), []);
    }

    #[test]
    fn bad_lines_are_reported() {
        assert!(parse("nonsense").is_err());
        assert!(parse("files: open").is_err());
        assert_eq!(parse("# c\n\nfile: a a").map(|t| t["a"].len()), Ok(1));
    }

    #[test]
    fn every_kind_of_string_but_names_has_sinks() {
        assert!(relevant(Class::Url).is_some() && relevant(Class::EnvVar).is_none());
    }
}
