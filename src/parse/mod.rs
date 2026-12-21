//! Parsers for binary formats. Every input is treated as hostile.

pub mod elf;

use std::collections::BTreeSet;

use crate::model::{Facts, Reach, Target, Trace};

#[derive(Debug, PartialEq, Eq)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// One binary format. Mach-O and PE can be added by implementing this.
pub trait BinaryParser {
    fn recognises(&self, data: &[u8]) -> bool;
    fn parse(&self, data: &[u8]) -> Result<Facts, ParseError>;
    /// The users of each target, in the same order.
    fn trace(&self, data: &[u8], targets: &[Target]) -> Result<Trace, ParseError>;
    /// Which exports reach the imports in `wanted` (plain names), by direct
    /// calls. With `baseline`, examples are kept for what it did not reach.
    fn reach(
        &self,
        data: &[u8],
        wanted: &BTreeSet<String>,
        baseline: Option<&Reach>,
    ) -> Result<Reach, ParseError>;
}

fn parser(data: &[u8]) -> Result<&'static dyn BinaryParser, ParseError> {
    let parsers: [&'static dyn BinaryParser; 1] = [&elf::Elf];
    parsers
        .into_iter()
        .find(|p| p.recognises(data))
        .ok_or_else(|| ParseError("unsupported format (only ELF is read)".into()))
}

pub fn parse(data: &[u8]) -> Result<Facts, ParseError> {
    parser(data)?.parse(data)
}

pub fn trace(data: &[u8], targets: &[Target]) -> Result<Trace, ParseError> {
    parser(data)?.trace(data, targets)
}

pub fn reach(
    data: &[u8],
    wanted: &BTreeSet<String>,
    baseline: Option<&Reach>,
) -> Result<Reach, ParseError> {
    parser(data)?.reach(data, wanted, baseline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_other_formats_and_truncated_headers() {
        for data in [&b""[..], b"MZ\0\0", b"\x7fELF", b"\x7fELF\x02\x01\x01"] {
            assert!(parse(data).is_err(), "{data:?}");
        }
    }
}
