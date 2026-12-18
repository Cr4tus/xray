//! Format-independent facts read from one binary.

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
