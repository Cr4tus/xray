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
    /// What could not be read, in words.
    pub limitations: Vec<String>,
}
