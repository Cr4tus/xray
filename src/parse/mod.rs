//! Parsers for binary formats. Every input is treated as hostile.

pub mod elf;

use crate::model::Facts;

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
}

pub fn parse(data: &[u8]) -> Result<Facts, ParseError> {
    let parsers: [&dyn BinaryParser; 1] = [&elf::Elf];
    parsers
        .iter()
        .find(|p| p.recognises(data))
        .ok_or_else(|| ParseError("unsupported format (only ELF is read)".into()))?
        .parse(data)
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
