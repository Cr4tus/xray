//! 64-bit little-endian ELF for x86-64 and AArch64.
//!
//! Dynamic information is read the way the loader reads it, through the
//! program headers, so it survives missing section headers.

mod xref;

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
use object::LittleEndian as LE;
use object::elf;
use object::read::ReadRef;
use object::read::elf::{Dyn, FileHeader, ProgramHeader, Rela, SectionHeader, Sym};

use super::{BinaryParser, ParseError};
use crate::model::{BlindSpot, Facts, Hardening, Item, LoadEntry, LoadKind, Pie, Relro, Setting};
use crate::model::{Reach, Target, Trace};

type Header = elf::FileHeader64<LE>;
type Phdr = elf::ProgramHeader64<LE>;
type Shdr = elf::SectionHeader64<LE>;
type Symbol = elf::Sym64<LE>;

const MAX_DYNAMIC: usize = 65_536;
const MAX_SYMBOLS: u64 = 1 << 19;
const MAX_SECTIONS: usize = 4_096;
const MAX_RELOCATIONS: u64 = 1 << 22;
const MAX_LOAD_ENTRIES: u64 = 4_096;
const MAX_STRINGS: usize = 1 << 20;
const MAX_STRING_LEN: usize = 4_096;
const MAX_NAME_LEN: u64 = 1_024;
const MIN_STRING_LEN: usize = 4;
/// Entropy is not meaningful on less than this.
const MIN_ENTROPY_LEN: usize = 4_096;
/// Bits per byte above which data is taken to be compressed or encrypted.
const HIGH_ENTROPY: f64 = 7.2;

pub struct Elf;

/// Shannon entropy in bits per byte.
fn entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = n as f64 / bytes.len() as f64;
            -p * p.log2()
        })
        .sum()
}

impl BinaryParser for Elf {
    fn recognises(&self, data: &[u8]) -> bool {
        data.starts_with(b"\x7fELF")
    }

    fn parse(&self, data: &[u8]) -> Result<Facts, ParseError> {
        Reader::new(data)?.read()
    }

    fn trace(&self, data: &[u8], targets: &[Target]) -> Result<Trace, ParseError> {
        Ok(Reader::new(data)?.trace(targets))
    }

    fn reach(
        &self,
        data: &[u8],
        wanted: &BTreeSet<String>,
        baseline: Option<&Reach>,
    ) -> Result<Reach, ParseError> {
        Ok(Reader::new(data)?.reach(wanted, baseline))
    }
}

fn error(message: &str) -> ParseError {
    ParseError(message.into())
}

struct Reader<'a> {
    data: &'a [u8],
    header: &'a Header,
    arch: &'static str,
    segments: &'a [Phdr],
    sections: Vec<(String, &'a Shdr)>,
    /// File offset of each section with contents, to (length, index).
    ranges: BTreeMap<u64, (u64, usize)>,
    limitations: BTreeSet<String>,
}

#[derive(Default)]
struct Dynamic {
    /// Tag to (value, file offset of the entry). `DT_NEEDED` is kept apart.
    tags: BTreeMap<i64, (u64, u64)>,
    needed: Vec<(u64, u64)>,
}

impl Dynamic {
    fn value(&self, tag: elf::DynamicTag) -> Option<u64> {
        self.tags.get(&tag.0).map(|&(v, _)| v)
    }
}

/// A relocation reduced to what is needed to resolve a pointer slot.
#[derive(Clone, Copy)]
struct Reloc {
    symbol: u32,
    kind: u32,
    addend: i64,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Result<Self, ParseError> {
        let header = Header::parse(data).map_err(|_| error("not a readable 64-bit ELF file"))?;
        header
            .endian()
            .map_err(|_| error("only little-endian ELF is read"))?;
        if header.e_ident.data != elf::ELFDATA2LSB {
            return Err(error("only little-endian ELF is read"));
        }
        let arch = match header.e_machine(LE) {
            elf::EM_X86_64 => "x86-64",
            elf::EM_AARCH64 => "aarch64",
            _ => return Err(error("only x86-64 and AArch64 are read")),
        };
        if ![elf::ET_EXEC, elf::ET_DYN].contains(&header.e_type(LE)) {
            return Err(error("not an executable or shared object"));
        }
        let segments = header
            .program_headers(LE, data)
            .map_err(|_| error("unreadable program headers"))?;
        let mut limitations = BTreeSet::new();
        let mut sections = Vec::new();
        match header.sections(LE, data) {
            Ok(table) if !table.is_empty() => {
                if table.len() > MAX_SECTIONS {
                    limitations.insert("too many sections: some were not read".into());
                }
                for section in table.iter().take(MAX_SECTIONS) {
                    let name = table.section_name(LE, section).unwrap_or(b"?");
                    let name = &name[..name.len().min(MAX_NAME_LEN as usize)];
                    sections.push((String::from_utf8_lossy(name).into_owned(), section));
                }
            }
            // Reported as a blind spot.
            _ => {}
        }
        let ranges = sections
            .iter()
            .enumerate()
            .filter(|(_, (_, s))| s.sh_type(LE) != elf::SHT_NOBITS && s.sh_size(LE) > 0)
            .map(|(i, (_, s))| (s.sh_offset(LE), (s.sh_size(LE), i)))
            .collect();
        Ok(Self {
            data,
            header,
            arch,
            segments,
            sections,
            ranges,
            limitations,
        })
    }

    fn limit(&mut self, message: &str) {
        self.limitations.insert(message.into());
    }

    /// File offset of a virtual address, if a loaded segment has it on disk.
    fn offset_of(&self, address: u64) -> Option<u64> {
        self.segments
            .iter()
            .filter(|s| s.p_type(LE) == elf::PT_LOAD)
            .find_map(|s| {
                let within = address.checked_sub(s.p_vaddr(LE))?;
                (within < s.p_filesz(LE))
                    .then(|| s.p_offset(LE).checked_add(within))
                    .flatten()
            })
    }

    fn section_at(&self, offset: u64) -> String {
        self.ranges
            .range(..=offset)
            .next_back()
            .filter(|&(&start, &(size, _))| offset - start < size)
            .and_then(|(_, &(_, index))| self.sections.get(index))
            .map_or_else(|| "(no section)".into(), |(name, _)| name.clone())
    }

    fn dynamic(&mut self) -> Dynamic {
        let mut out = Dynamic::default();
        let Some(segment) = self
            .segments
            .iter()
            .find(|s| s.p_type(LE) == elf::PT_DYNAMIC)
        else {
            return out;
        };
        let start = segment.p_offset(LE);
        let size = size_of::<elf::Dyn64<LE>>() as u64;
        for index in 0..MAX_DYNAMIC as u64 {
            if (index + 1).saturating_mul(size) > segment.p_filesz(LE) {
                return out;
            }
            let Some(offset) = start.checked_add(index * size) else {
                break;
            };
            let Ok(entry) = self.data.read_at::<elf::Dyn64<LE>>(offset) else {
                break;
            };
            let tag = entry.d_tag(LE);
            let value = entry.d_val(LE);
            if tag == elf::DT_NULL {
                return out;
            }
            if tag == elf::DT_NEEDED {
                out.needed.push((value, offset));
            } else {
                out.tags.insert(tag.0, (value, offset));
            }
        }
        self.limit("dynamic section is truncated or too large");
        out
    }

    /// A NUL-terminated name at a file offset, cut at `MAX_NAME_LEN`.
    fn name_at(&self, offset: u64) -> Option<String> {
        let rest = self.data.get(usize::try_from(offset).ok()?..)?;
        let rest = &rest[..rest.len().min(MAX_NAME_LEN as usize)];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    }

    fn dynamic_name(&self, dynamic: &Dynamic, index: u64) -> Option<String> {
        let table = self.offset_of(dynamic.value(elf::DT_STRTAB)?)?;
        self.name_at(table.checked_add(index)?)
    }

    fn relocations(&mut self, dynamic: &Dynamic) -> BTreeMap<u64, Reloc> {
        let mut out = BTreeMap::new();
        let size = size_of::<elf::Rela64<LE>>() as u64;
        let tables = [
            (elf::DT_RELA, elf::DT_RELASZ),
            (elf::DT_JMPREL, elf::DT_PLTRELSZ),
        ];
        let mut budget = MAX_RELOCATIONS;
        for (table, length) in tables {
            let (Some(address), Some(length)) = (dynamic.value(table), dynamic.value(length))
            else {
                continue;
            };
            let count = length / size;
            let entries = self.offset_of(address).and_then(|offset| {
                let count = usize::try_from(count.min(budget)).ok()?;
                self.data
                    .read_slice_at::<elf::Rela64<LE>>(offset, count)
                    .ok()
            });
            let Some(entries) = entries else {
                self.limit("a relocation table could not be read");
                continue;
            };
            if count > budget {
                self.limit("too many relocations: some were not read");
            }
            budget -= entries.len() as u64;
            for entry in entries {
                out.insert(
                    entry.r_offset.get(LE),
                    Reloc {
                        symbol: entry.r_sym(LE, false),
                        kind: entry.r_type(LE, false).0,
                        addend: entry.r_addend(LE),
                    },
                );
            }
        }
        if dynamic.value(elf::DT_ANDROID_RELA).is_some() {
            self.limit("Android packed relocations are not read");
        }
        out
    }

    /// The dynamic symbol table, sized by whichever source reports the most.
    fn dynamic_symbols(
        &mut self,
        dynamic: &Dynamic,
        relocations: &BTreeMap<u64, Reloc>,
    ) -> Vec<(&'a Symbol, u64)> {
        let Some(table) = dynamic
            .value(elf::DT_SYMTAB)
            .and_then(|a| self.offset_of(a))
        else {
            return Vec::new();
        };
        let size = size_of::<Symbol>() as u64;
        let by_section = self
            .sections
            .iter()
            .find(|(_, s)| s.sh_type(LE) == elf::SHT_DYNSYM)
            .map_or(0, |(_, s)| s.sh_size(LE) / size);
        let by_relocation = relocations
            .values()
            .map(|r| u64::from(r.symbol) + 1)
            .max()
            .unwrap_or(0);
        let by_hash = dynamic
            .value(elf::DT_HASH)
            .and_then(|a| self.offset_of(a)?.checked_add(4))
            .and_then(|o| self.data.read_at::<object::U32<LE>>(o).ok())
            .map_or(0, |n| u64::from(n.get(LE)));
        let mut count = by_section.max(by_relocation).max(by_hash);
        if count > MAX_SYMBOLS {
            self.limit("too many dynamic symbols: some were not read");
            count = MAX_SYMBOLS;
        }
        let mut out = Vec::new();
        for index in 0..count {
            let entry = table
                .checked_add(index * size)
                .and_then(|o| Some((self.data.read_at::<Symbol>(o).ok()?, o)));
            let Some(entry) = entry else {
                self.limit("dynamic symbol table is truncated");
                break;
            };
            out.push(entry);
        }
        out
    }

    /// Entries of `.symtab`, with their names. Empty in a stripped file.
    fn static_symbols(&mut self) -> Vec<(String, &'a Symbol, u64)> {
        let mut out = Vec::new();
        let Some(&(_, table)) = self
            .sections
            .iter()
            .find(|(_, s)| s.sh_type(LE) == elf::SHT_SYMTAB)
        else {
            return out;
        };
        let strings = self
            .sections
            .get(table.sh_link.get(LE) as usize)
            .map(|(_, s)| s.sh_offset(LE));
        let size = size_of::<Symbol>() as u64;
        let count = table.sh_size(LE) / size;
        if count > MAX_SYMBOLS {
            self.limit("too many symbols: some were not read");
        }
        let entries = usize::try_from(count.min(MAX_SYMBOLS)).ok().and_then(|n| {
            self.data
                .read_slice_at::<Symbol>(table.sh_offset(LE), n)
                .ok()
        });
        let (Some(entries), Some(strings)) = (entries, strings) else {
            self.limit("symbol table could not be read");
            return out;
        };
        for (index, symbol) in entries.iter().enumerate() {
            let name = strings
                .checked_add(u64::from(symbol.st_name(LE)))
                .and_then(|o| self.name_at(o));
            if let Some(name) = name.filter(|n| !n.is_empty()) {
                out.push((name, symbol, table.sh_offset(LE) + index as u64 * size));
            }
        }
        out
    }

    fn load_entries(
        &mut self,
        dynamic: &Dynamic,
        relocations: &BTreeMap<u64, Reloc>,
        symbols: &[(&'a Symbol, u64)],
    ) -> Vec<LoadEntry> {
        let statics = self.static_symbols();
        let mut functions: BTreeMap<u64, String> = BTreeMap::new();
        for (symbol, _) in symbols {
            let kind = symbol.st_info().st_type();
            if symbol.st_shndx(LE) != elf::SHN_UNDEF && kind == elf::STT_FUNC {
                let name = self
                    .dynamic_name(dynamic, u64::from(symbol.st_name(LE)))
                    .filter(|n| !n.is_empty());
                if let Some(name) = name {
                    functions.insert(symbol.st_value(LE), name);
                }
            }
        }
        for (name, symbol, _) in &statics {
            if symbol.st_info().st_type() == elf::STT_FUNC {
                functions.insert(symbol.st_value(LE), name.clone());
            }
        }

        let mut out = Vec::new();
        if let Some(&(address, offset)) = dynamic.tags.get(&elf::DT_INIT.0) {
            out.push(LoadEntry {
                kind: LoadKind::Init,
                name: functions.get(&address).cloned(),
                address,
                section: self.section_at(offset),
                offset,
            });
        }

        let arrays = [
            (
                LoadKind::PreinitArray,
                elf::DT_PREINIT_ARRAY,
                elf::DT_PREINIT_ARRAYSZ,
            ),
            (
                LoadKind::InitArray,
                elf::DT_INIT_ARRAY,
                elf::DT_INIT_ARRAYSZ,
            ),
        ];
        for (kind, array, length) in arrays {
            let (Some(base), Some(length)) = (dynamic.value(array), dynamic.value(length)) else {
                continue;
            };
            if length / 8 > MAX_LOAD_ENTRIES {
                self.limit("load-time array is too large: some entries were not read");
            }
            for index in 0..(length / 8).min(MAX_LOAD_ENTRIES) {
                let slot = base.wrapping_add(index * 8);
                let Some(offset) = self.offset_of(slot) else {
                    self.limit("a load-time array entry is outside the file");
                    continue;
                };
                let stored = self
                    .data
                    .read_at::<object::U64<LE>>(offset)
                    .map_or(0, |v| v.get(LE));
                let (address, name) = match relocations.get(&slot) {
                    // Against a symbol: the loader fills in its address.
                    Some(r) if r.symbol != 0 => {
                        let symbol = symbols.get(r.symbol as usize);
                        let name = symbol.and_then(|(s, _)| {
                            self.dynamic_name(dynamic, u64::from(s.st_name(LE)))
                        });
                        let value = symbol.map_or(0, |(s, _)| s.st_value(LE));
                        (value.wrapping_add_signed(r.addend), name)
                    }
                    // Relative: the addend is the unrelocated address.
                    Some(r) => (r.addend as u64, None),
                    // Fixed address, or packed (RELR) with the value in place.
                    None => (stored, None),
                };
                out.push(LoadEntry {
                    kind,
                    name: name
                        .filter(|n| !n.is_empty())
                        .or_else(|| functions.get(&address).cloned()),
                    address,
                    section: self.section_at(offset),
                    offset,
                });
            }
        }

        // IFUNC: named symbols first, then resolvers known only by relocation.
        let mut seen = BTreeSet::new();
        let exported = symbols.iter().filter_map(|&(symbol, offset)| {
            let name = self.dynamic_name(dynamic, u64::from(symbol.st_name(LE)))?;
            Some((name, symbol, offset))
        });
        for (name, symbol, offset) in exported.chain(statics.iter().cloned()) {
            let address = symbol.st_value(LE);
            if symbol.st_info().st_type() == elf::STT_GNU_IFUNC
                && symbol.st_shndx(LE) != elf::SHN_UNDEF
                && seen.insert(address)
            {
                out.push(LoadEntry {
                    kind: LoadKind::Ifunc,
                    name: Some(name),
                    address,
                    section: self.section_at(offset),
                    offset,
                });
            }
        }
        let irelative = if self.arch == "x86-64" {
            elf::R_X86_64_IRELATIVE.0
        } else {
            elf::R_AARCH64_IRELATIVE.0
        };
        for (&slot, reloc) in relocations.iter().filter(|(_, r)| r.kind == irelative) {
            let address = reloc.addend as u64;
            if seen.insert(address) {
                let offset = self.offset_of(slot).unwrap_or(0);
                out.push(LoadEntry {
                    kind: LoadKind::Ifunc,
                    name: functions.get(&address).cloned(),
                    address,
                    section: self.section_at(offset),
                    offset,
                });
            }
        }
        out
    }

    /// Printable runs in loaded, non-executable data.
    fn strings(&mut self) -> Vec<Item> {
        let mut ranges: Vec<(u64, u64, String)> = self
            .sections
            .iter()
            .filter(|(_, s)| {
                s.sh_type(LE) == elf::SHT_PROGBITS
                    && s.sh_flags(LE).0 & elf::SHF_ALLOC.0 != 0
                    && s.sh_flags(LE).0 & elf::SHF_EXECINSTR.0 == 0
            })
            .filter(|(name, _)| name != ".interp")
            .map(|(name, s)| (s.sh_offset(LE), s.sh_size(LE), name.clone()))
            .collect();
        if self.sections.is_empty() {
            ranges = self
                .segments
                .iter()
                .filter(|s| s.p_type(LE) == elf::PT_LOAD && s.p_flags(LE).0 & elf::PF_X.0 == 0)
                .map(|s| (s.p_offset(LE), s.p_filesz(LE), "(segment)".into()))
                .collect();
        }
        // Overlapping headers must not make the work grow without bound.
        let mut budget = self.data.len() as u64 * 2;
        let mut out = Vec::new();
        for (start, size, section) in ranges {
            let size = size.min(budget);
            budget -= size;
            let bytes = start.checked_add(size).and_then(|end| {
                self.data
                    .get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
            });
            let Some(bytes) = bytes else {
                self.limit("a data section lies outside the file");
                continue;
            };
            let mut offset = start;
            for run in
                bytes.split(|&b| !(b.is_ascii_graphic() || b == b' ' || b == b'\t' || b == b'\n'))
            {
                if run.len() >= MIN_STRING_LEN {
                    if out.len() == MAX_STRINGS {
                        self.limit("too many strings: some were not read");
                        return out;
                    }
                    if run.len() > MAX_STRING_LEN {
                        self.limit("very long strings were cut short");
                    }
                    let kept = &run[..run.len().min(MAX_STRING_LEN)];
                    out.push(Item {
                        value: String::from_utf8_lossy(kept).into_owned(),
                        section: section.clone(),
                        offset,
                    });
                }
                offset += run.len() as u64 + 1;
            }
        }
        out
    }

    /// File ranges to inspect, by section, or by segment without sections.
    fn loaded_ranges(&self, executable: bool) -> Vec<(u64, u64, String)> {
        if self.sections.is_empty() {
            return self
                .segments
                .iter()
                .filter(|s| {
                    s.p_type(LE) == elf::PT_LOAD
                        && (s.p_flags(LE).0 & elf::PF_X.0 != 0) == executable
                })
                .map(|s| (s.p_offset(LE), s.p_filesz(LE), "(segment)".into()))
                .collect();
        }
        self.sections
            .iter()
            .filter(|(_, s)| {
                s.sh_type(LE) == elf::SHT_PROGBITS
                    && s.sh_flags(LE).0 & elf::SHF_ALLOC.0 != 0
                    && (s.sh_flags(LE).0 & elf::SHF_EXECINSTR.0 != 0) == executable
            })
            .map(|(name, s)| (s.sh_offset(LE), s.sh_size(LE), name.clone()))
            .collect()
    }

    fn bytes(&self, start: u64, size: u64) -> Option<&'a [u8]> {
        let end = start.checked_add(size)?;
        self.data
            .get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
    }

    fn blind_spots(&mut self, dynamic: &Dynamic) -> Vec<BlindSpot> {
        let mut out = Vec::new();
        let mut spot = |key: &str, detail: String, count: u64| {
            out.push(BlindSpot {
                key: key.into(),
                detail,
                count,
            });
        };
        let has = |kind| self.segments.iter().any(|s| s.p_type(LE) == kind);
        let static_pie = dynamic.needed.is_empty()
            && !has(elf::PT_INTERP)
            && dynamic.value(elf::DT_FLAGS_1).unwrap_or(0) & elf::DF_1_PIE.0 != 0;
        if !has(elf::PT_DYNAMIC) || static_pie {
            spot(
                "static-linking",
                "statically linked: library calls are not visible as imports".into(),
                1,
            );
        }
        if self.sections.is_empty() {
            spot(
                "no-section-headers",
                "no readable section headers: section names and local symbols are missing".into(),
                1,
            );
        }
        if !self
            .sections
            .iter()
            .any(|(_, s)| s.sh_type(LE) == elf::SHT_SYMTAB)
        {
            spot(
                "stripped",
                "no symbol table: local functions have no names".into(),
                1,
            );
        }
        if self.segments.iter().any(|s| {
            let flags = s.p_flags(LE).0;
            s.p_type(LE) == elf::PT_LOAD && flags & elf::PF_W.0 != 0 && flags & elf::PF_X.0 != 0
        }) {
            spot(
                "writable-code",
                "a segment is both writable and executable: code can change at run time".into(),
                1,
            );
        }

        // Overlapping headers must not make the work grow without bound.
        let mut budget = self.data.len() as u64 * 2;
        let mut syscalls = 0;
        for executable in [true, false] {
            for (start, size, name) in self.loaded_ranges(executable) {
                let size = size.min(budget);
                budget -= size;
                let Some(bytes) = self.bytes(start, size) else {
                    self.limit("a section or segment lies outside the file");
                    continue;
                };
                if executable {
                    syscalls += self.syscalls(bytes);
                }
                if bytes.len() >= MIN_ENTROPY_LEN && entropy(bytes) > HIGH_ENTROPY {
                    out.push(BlindSpot {
                        key: format!("high-entropy:{name}"),
                        detail: format!(
                            "{name} looks packed or encrypted: its contents are not read"
                        ),
                        count: 1,
                    });
                }
            }
        }
        if syscalls > 0 {
            out.push(BlindSpot {
                key: "direct-syscall".into(),
                detail: format!("{syscalls} system call instructions that bypass imports"),
                count: syscalls,
            });
        }
        out
    }

    /// Instructions that enter the kernel, found by reading the code in order.
    fn syscalls(&self, code: &[u8]) -> u64 {
        if self.arch == "aarch64" {
            // `svc #0`; instructions are four bytes and aligned.
            return code
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|w| **w == [0x01, 0x00, 0x00, 0xd4])
                .count() as u64;
        }
        Decoder::new(64, code, DecoderOptions::NONE)
            .into_iter()
            .filter(|i| match i.mnemonic() {
                Mnemonic::Syscall | Mnemonic::Sysenter => true,
                Mnemonic::Int => i.op0_kind() == OpKind::Immediate8 && i.immediate8() == 0x80,
                _ => false,
            })
            .count() as u64
    }

    fn hardening(&self, dynamic: &Dynamic, stack_check: Option<(String, u64)>) -> Hardening {
        let table = self.header.e_phoff(LE);
        let find = |kind| {
            self.segments
                .iter()
                .enumerate()
                .find(|(_, s)| s.p_type(LE) == kind)
                .map(|(i, s)| (s, table.saturating_add((i * size_of::<Phdr>()) as u64)))
        };
        fn setting<T>(state: T, section: &str, offset: u64) -> Setting<T> {
            Setting {
                state,
                section: section.into(),
                offset,
            }
        }
        const HEADERS: &str = "program headers";

        let flags = dynamic.value(elf::DT_FLAGS).unwrap_or(0);
        let flags_1 = dynamic.value(elf::DT_FLAGS_1).unwrap_or(0);
        let bind_now = dynamic.value(elf::DT_BIND_NOW).is_some()
            || flags & elf::DF_BIND_NOW.0 != 0
            || flags_1 & elf::DF_1_NOW.0 != 0;
        let bind_offset = [elf::DT_BIND_NOW, elf::DT_FLAGS, elf::DT_FLAGS_1]
            .iter()
            .find_map(|t| dynamic.tags.get(&t.0).map(|&(_, o)| o))
            .or_else(|| find(elf::PT_DYNAMIC).map(|(s, _)| s.p_offset(LE)))
            .unwrap_or(0);

        let pie = if self.header.e_type(LE) == elf::ET_EXEC {
            Pie::NoPie
        } else if find(elf::PT_INTERP).is_some() || flags_1 & elf::DF_1_PIE.0 != 0 {
            Pie::Pie
        } else {
            Pie::SharedObject
        };
        let relro = match find(elf::PT_GNU_RELRO) {
            None => setting(Relro::None, HEADERS, table),
            Some((_, at)) if bind_now => setting(Relro::Full, HEADERS, at),
            Some((_, at)) => setting(Relro::Partial, HEADERS, at),
        };
        let nx = match find(elf::PT_GNU_STACK) {
            None => setting(false, HEADERS, table),
            Some((s, at)) => setting(s.p_flags(LE).0 & elf::PF_X.0 == 0, HEADERS, at),
        };
        let protector = match stack_check {
            Some((section, offset)) => setting(true, &section, offset),
            None => setting(false, "(no __stack_chk_fail)", 0),
        };
        Hardening {
            pie: setting(pie, "ELF header", 16),
            relro,
            bind_now: setting(bind_now, ".dynamic", bind_offset),
            nx_stack: nx,
            stack_protector: protector,
        }
    }

    fn read(mut self) -> Result<Facts, ParseError> {
        let dynamic = self.dynamic();
        let relocations = self.relocations(&dynamic);
        let symbols = self.dynamic_symbols(&dynamic, &relocations);

        let mut imports = Vec::new();
        let mut stack_check = None;
        for &(symbol, offset) in &symbols {
            let name = self.dynamic_name(&dynamic, u64::from(symbol.st_name(LE)));
            let Some(name) = name.filter(|n| !n.is_empty()) else {
                continue;
            };
            let section = self.section_at(offset);
            if name == "__stack_chk_fail" {
                stack_check = Some((section.clone(), offset));
            }
            if symbol.st_shndx(LE) == elf::SHN_UNDEF {
                imports.push(Item {
                    value: name,
                    section,
                    offset,
                });
            }
        }

        let load = self.load_entries(&dynamic, &relocations, &symbols);
        if stack_check.is_none() {
            // Statically linked files define the handler themselves.
            stack_check = self
                .static_symbols()
                .iter()
                .find(|(name, ..)| name == "__stack_chk_fail")
                .map(|&(_, _, offset)| (self.section_at(offset), offset));
        }

        let mut needed = Vec::new();
        for &(index, offset) in &dynamic.needed {
            if let Some(value) = self.dynamic_name(&dynamic, index) {
                needed.push(Item {
                    value,
                    section: self.section_at(offset),
                    offset,
                });
            } else {
                self.limit("a needed library name could not be read");
            }
        }
        let search_path = |tag: elf::DynamicTag| -> Vec<Item> {
            let Some(&(index, offset)) = dynamic.tags.get(&tag.0) else {
                return Vec::new();
            };
            self.dynamic_name(&dynamic, index)
                .into_iter()
                .flat_map(|all| all.split(':').map(str::to_owned).collect::<Vec<_>>())
                .map(|value| Item {
                    value,
                    section: self.section_at(offset),
                    offset,
                })
                .collect()
        };
        let rpath = search_path(elf::DT_RPATH);
        let runpath = search_path(elf::DT_RUNPATH);

        let strings = self.strings();
        let blind = self.blind_spots(&dynamic);
        let hardening = self.hardening(&dynamic, stack_check);
        Ok(Facts {
            arch: self.arch,
            imports,
            needed,
            rpath,
            runpath,
            strings,
            load,
            hardening,
            blind,
            limitations: self.limitations.into_iter().collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[7; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}
