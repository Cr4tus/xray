//! Format-independent facts read from one binary.

use std::collections::BTreeMap;

/// Something found in a file, with where it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub value: String,
    pub section: String,
    pub offset: u64,
}

/// How a function comes to run without being called by the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadKind {
    Init,
    PreinitArray,
    InitArray,
    Ifunc,
}

impl LoadKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Init => "DT_INIT",
            Self::PreinitArray => "preinit_array",
            Self::InitArray => "init_array",
            Self::Ifunc => "ifunc",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadEntry {
    pub kind: LoadKind,
    /// Symbol name, when the file has one for the address.
    pub name: Option<String>,
    pub address: u64,
    pub section: String,
    pub offset: u64,
}

/// One hardening property: whether it holds and where that was decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting<T> {
    pub state: T,
    pub section: String,
    pub offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Relro {
    None,
    Partial,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pie {
    /// A fixed-address executable.
    NoPie,
    Pie,
    SharedObject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hardening {
    pub pie: Setting<Pie>,
    pub relro: Setting<Relro>,
    pub bind_now: Setting<bool>,
    pub nx_stack: Setting<bool>,
    pub stack_protector: Setting<bool>,
}

/// A property of a file that limits what comparing it can show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindSpot {
    pub key: String,
    pub detail: String,
    /// How often it occurs, where a rise means something new.
    pub count: u64,
}

/// Something to find the users of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Import(String),
    /// File offsets of the strings that hold a value.
    Strings(Vec<u64>),
}

/// The kind of function a call path starts from, in order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    LoadTime,
    Export,
    Entry,
}

impl Root {
    pub fn label(self) -> &'static str {
        match self {
            Self::LoadTime => "load-time",
            Self::Export => "export",
            Self::Entry => "entry point",
        }
    }
}

/// A function that references a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Use {
    pub function: String,
    pub address: u64,
    /// Where `path` starts, if direct calls lead from there.
    pub root: Option<Root>,
    /// Direct calls ending at `function`.
    pub path: Vec<String>,
    /// `path` starts at a function that is only reached through a pointer.
    pub pointer: bool,
}

/// A kind of call that takes a file name, an address or a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sink {
    File,
    Network,
    Exec,
}

impl Sink {
    pub const ALL: [Self; 3] = [Self::File, Self::Network, Self::Exec];

    pub fn label(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Network => "network",
            Self::Exec => "exec",
        }
    }
}

/// Which sinks the functions using something reach, by direct calls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reaches {
    pub file: bool,
    pub network: bool,
    pub exec: bool,
}

impl Reaches {
    pub fn get(&self, sink: Sink) -> bool {
        match sink {
            Sink::File => self.file,
            Sink::Network => self.network,
            Sink::Exec => self.exec,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    pub uses: Vec<Use>,
    /// How many functions reference it, including those not listed.
    pub total: usize,
    /// It is also stored in data, and who reads that is not resolved.
    pub from_data: bool,
    /// Whether a function using it, or one that function calls, reads the
    /// environment. `None` when the file does not let that be judged.
    pub reads_environment: Option<bool>,
    /// Whether a function using it, or any function it calls directly, calls
    /// an import that takes a file name, an address or a command. `None` when
    /// the file does not let that be judged.
    pub reaches: Option<Reaches>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Trace {
    /// One per target, in the order asked.
    pub usages: Vec<Usage>,
    /// What could not be followed, in words.
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub arch: &'static str,
    pub imports: Vec<Item>,
    pub needed: Vec<Item>,
    pub rpath: Vec<Item>,
    pub runpath: Vec<Item>,
    pub strings: Vec<Item>,
    pub load: Vec<LoadEntry>,
    pub hardening: Hardening,
    pub blind: Vec<BlindSpot>,
    /// What could not be read, in words.
    pub limitations: Vec<String>,
}

/// How many exports [`Reach`] gives paths for, for each import.
pub const MAX_EXAMPLES: usize = 3;

/// Which exported functions reach which imports by direct calls only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reach {
    /// Names of the exported functions, sorted.
    pub exports: Vec<String>,
    /// Plain names of the imports that were followed: present, not weak and
    /// not data.
    pub followed: Vec<String>,
    /// Plain import name to the sorted indexes in `exports` that reach it.
    pub reaching: BTreeMap<String, Vec<u32>>,
    /// Plain import name to some exports that reach it but did not in the
    /// baseline file given when this was made, each with its call path. The
    /// path ends at the import. Only exports the baseline also has are listed.
    pub examples: BTreeMap<String, Vec<(u32, Vec<String>)>>,
    /// Whether the file let this be judged: it is linked dynamically and was
    /// read in full.
    pub complete: bool,
    /// What could not be followed, in words.
    pub limitations: Vec<String>,
}
