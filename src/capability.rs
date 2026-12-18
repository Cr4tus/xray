//! Groups imported symbols into capabilities using a text file.

use std::collections::BTreeMap;

pub const DEFAULT: &str = include_str!("../data/capabilities.txt");

pub struct Capabilities(BTreeMap<String, String>);

impl Capabilities {
    /// Lines are `name: symbol symbol ...`; `#` starts a comment line.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, symbols) = line.split_once(':').ok_or_else(|| {
                format!(
                    "capability file line {}: expected `name: symbols`",
                    number + 1
                )
            })?;
            for symbol in symbols.split_whitespace() {
                map.insert(symbol.to_owned(), name.trim().to_owned());
            }
        }
        Ok(Self(map))
    }

    pub fn has(&self, name: &str) -> bool {
        self.0.values().any(|v| v == name)
    }

    pub fn of(&self, symbol: &str) -> Option<&str> {
        self.0.get(symbol).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_file_parses_and_bad_lines_are_reported() {
        let all = Capabilities::parse(DEFAULT).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(all.of("connect"), Some("network"));
        assert_eq!(all.of("strlen"), None);
        assert!(Capabilities::parse("# ok\n\nnonsense").is_err());
    }
}
