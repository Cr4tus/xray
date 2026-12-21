//! Which functions reference an import or a string, and how code gets there.
//!
//! Code is decoded in order, and only direct calls and jumps become edges.
//! Anything reached through a pointer is reported as unresolved, not guessed.

mod decode;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use object::LittleEndian as LE;
use object::elf;
use object::read::ReadRef;
use object::read::elf::{FileHeader, ProgramHeader, Sym};

use super::{Dynamic, MAX_STRING_LEN, Reader};
use crate::model::{MAX_EXAMPLES, Reach, Reaches, Root, Sink, Target, Trace, Usage, Use};
use crate::noise::canonical_symbol;
use crate::sinks;
use decode::{Event, Machine};

const MAX_EVENTS: usize = 1 << 22;
const MAX_FUNCTIONS: usize = 1 << 20;
/// Functions listed for one finding; the rest are counted.
const MAX_USES: usize = 3;
/// Function and target pairs remembered in all.
const MAX_PAIRS: usize = 1 << 20;
/// Imports through which a program reads or changes its environment.
const ENVIRONMENT: &[&str] = &[
    "getenv",
    "secure_getenv",
    "setenv",
    "putenv",
    "unsetenv",
    "environ",
    "__environ",
    "_environ",
];
/// Longest call path followed.
const MAX_DEPTH: usize = 64;

/// What reading the code found, for [`Reader::trace`] and [`Reader::reach`].
struct Built {
    dynamic: Dynamic,
    graph: Graph,
    /// Per target, then one for the environment and one per sink, the
    /// functions that use it directly.
    users: Vec<BTreeSet<u64>>,
    exported: BTreeSet<u64>,
    /// Exported functions with their names, in symbol order.
    exports: Vec<(String, u64)>,
    loaded: BTreeSet<u64>,
    fixed: bool,
    in_data: BTreeSet<usize>,
    /// Functions that call through a pointer.
    indirect: BTreeSet<u64>,
}

/// Address ranges being looked for, each pointing at its targets.
#[derive(Default)]
struct Wanted(BTreeMap<u64, (u64, BTreeSet<usize>)>);

impl Wanted {
    fn add(&mut self, start: u64, length: u64, target: usize) {
        let entry = self.0.entry(start).or_insert((length, BTreeSet::new()));
        entry.0 = entry.0.max(length);
        entry.1.insert(target);
    }

    fn at(&self, address: u64) -> Option<&BTreeSet<usize>> {
        let (&start, (length, targets)) = self.0.range(..=address).next_back()?;
        (address - start < *length).then_some(targets)
    }
}

#[derive(Default)]
struct Graph {
    names: BTreeMap<u64, String>,
    /// Function start to the starts it calls or tail-jumps to directly.
    calls: BTreeMap<u64, BTreeSet<u64>>,
    address_taken: BTreeSet<u64>,
}

impl Graph {
    fn name(&self, address: u64) -> String {
        self.names
            .get(&address)
            .cloned()
            .unwrap_or_else(|| format!("fn@{address:#x}"))
    }

    /// Breadth-first from `roots`, giving each function reached its caller.
    fn reach(&self, roots: &BTreeSet<u64>) -> BTreeMap<u64, Option<u64>> {
        let mut parent: BTreeMap<u64, Option<u64>> = roots.iter().map(|&r| (r, None)).collect();
        let mut queue: VecDeque<u64> = roots.iter().copied().collect();
        while let Some(from) = queue.pop_front() {
            for &to in self.calls.get(&from).into_iter().flatten() {
                parent.entry(to).or_insert_with(|| {
                    queue.push_back(to);
                    Some(from)
                });
            }
        }
        parent
    }

    /// Each function with the functions that call it directly.
    fn callers(&self) -> BTreeMap<u64, Vec<u64>> {
        let mut callers: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for (&from, to) in &self.calls {
            for &to in to {
                callers.entry(to).or_default().push(from);
            }
        }
        callers
    }

    /// `seeds` and every function that reaches one of them by direct calls.
    fn closure(callers: &BTreeMap<u64, Vec<u64>>, seeds: &BTreeSet<u64>) -> BTreeSet<u64> {
        let mut seen = seeds.clone();
        let mut queue: VecDeque<u64> = seeds.iter().copied().collect();
        while let Some(at) = queue.pop_front() {
            for &from in callers.get(&at).into_iter().flatten() {
                if seen.insert(from) {
                    queue.push_back(from);
                }
            }
        }
        seen
    }

    /// For `seeds` and every function that reaches one by direct calls, the
    /// next function on a shortest route to a seed (`None` for a seed).
    fn toward(
        callers: &BTreeMap<u64, Vec<u64>>,
        seeds: &BTreeSet<u64>,
    ) -> BTreeMap<u64, Option<u64>> {
        let mut next: BTreeMap<u64, Option<u64>> = seeds.iter().map(|&s| (s, None)).collect();
        let mut queue: VecDeque<u64> = seeds.iter().copied().collect();
        while let Some(at) = queue.pop_front() {
            for &from in callers.get(&at).into_iter().flatten() {
                next.entry(from).or_insert_with(|| {
                    queue.push_back(from);
                    Some(at)
                });
            }
        }
        next
    }

    fn path(&self, parent: &BTreeMap<u64, Option<u64>>, mut at: u64) -> Vec<String> {
        let mut path = vec![self.name(at)];
        while let Some(&Some(up)) = parent.get(&at) {
            if path.len() == MAX_DEPTH {
                path.push("...".into());
                break;
            }
            path.push(self.name(up));
            at = up;
        }
        path.reverse();
        path
    }
}

impl<'a> Reader<'a> {
    fn address_of(&self, offset: u64) -> Option<u64> {
        self.segments
            .iter()
            .filter(|s| s.p_type(LE) == elf::PT_LOAD)
            .find_map(|s| {
                let within = offset.checked_sub(s.p_offset(LE))?;
                (within < s.p_filesz(LE))
                    .then(|| s.p_vaddr(LE).checked_add(within))
                    .flatten()
            })
    }

    /// Function starts from the unwind table, which stripping leaves in place.
    fn unwind_starts(&self) -> Vec<u64> {
        let Some(segment) = self
            .segments
            .iter()
            .find(|s| s.p_type(LE) == elf::PT_GNU_EH_FRAME)
        else {
            return Vec::new();
        };
        let word = |offset: u64| {
            self.data
                .read_at::<object::I32<LE>>(offset)
                .ok()
                .map(|v| i64::from(v.get(LE)))
        };
        let (start, base) = (segment.p_offset(LE), segment.p_vaddr(LE));
        // Only the layout GNU and LLVM linkers write: version 1, a count of
        // four bytes, and a table of 32-bit offsets from the header.
        let header = self.bytes(start, 4);
        if header != Some(&[1, 0x1b, 0x03, 0x3b]) {
            return Vec::new();
        }
        let Some(count) = start.checked_add(8).and_then(word) else {
            return Vec::new();
        };
        let count = usize::try_from(count).unwrap_or(0).min(MAX_FUNCTIONS);
        (0..count as u64)
            .map_while(|i| word(start.checked_add(12 + i * 8)?))
            .map(|delta| base.wrapping_add_signed(delta))
            .collect()
    }

    /// Read the code and find who uses each target, as [`Built`].
    fn build(&mut self, targets: &[Target]) -> Built {
        let dynamic = self.dynamic();
        let relocations = self.relocations(&dynamic);
        let symbols = self.dynamic_symbols(&dynamic, &relocations);
        let load = self.load_entries(&dynamic, &relocations, &symbols);
        let machine = if self.arch == "x86-64" {
            Machine::X86
        } else {
            Machine::Arm
        };
        let mut wanted = Wanted::default();

        // Imports: every slot the loader fills with their address.
        let by_name: BTreeMap<&str, usize> = targets
            .iter()
            .enumerate()
            .filter_map(|(i, t)| match t {
                Target::Import(name) => Some((name.as_str(), i)),
                Target::Strings(_) => None,
            })
            .collect();
        let lazy = [elf::R_X86_64_JUMP_SLOT.0, elf::R_AARCH64_JUMP_SLOT.0];
        let direct = [elf::R_X86_64_GLOB_DAT.0, elf::R_AARCH64_GLOB_DAT.0];
        // Imports whose address is also stored in ordinary data.
        let mut in_data = BTreeSet::new();
        for (&slot, reloc) in relocations.iter().filter(|(_, r)| r.symbol != 0) {
            let name = symbols
                .get(reloc.symbol as usize)
                .and_then(|(s, _)| self.dynamic_name(&dynamic, u64::from(s.st_name(LE))));
            if let Some(&target) = name.as_deref().and_then(|n| by_name.get(n)) {
                wanted.add(slot, 8, target);
                if !lazy.contains(&reloc.kind) && !direct.contains(&reloc.kind) {
                    in_data.insert(target);
                }
            }
        }

        // One target past the asked ones: whoever touches the environment.
        let environment = targets.len();
        for (&slot, reloc) in relocations.iter().filter(|(_, r)| r.symbol != 0) {
            let name = symbols
                .get(reloc.symbol as usize)
                .and_then(|(s, _)| self.dynamic_name(&dynamic, u64::from(s.st_name(LE))));
            if name.is_some_and(|n| ENVIRONMENT.contains(&n.as_str())) {
                wanted.add(slot, 8, environment);
            }
        }

        // Then one for each kind of sink, in the order of `Sink::ALL`.
        for (&slot, reloc) in relocations.iter().filter(|(_, r)| r.symbol != 0) {
            let name = symbols
                .get(reloc.symbol as usize)
                .and_then(|(s, _)| self.dynamic_name(&dynamic, u64::from(s.st_name(LE))));
            for sink in name.iter().flat_map(|n| sinks::of(n)) {
                wanted.add(slot, 8, environment + 1 + *sink as usize);
            }
        }

        // Strings: the bytes from their start to their end.
        for (target, t) in targets.iter().enumerate() {
            let Target::Strings(offsets) = t else {
                continue;
            };
            for &offset in offsets {
                let length = self.name_length(offset).min(MAX_STRING_LEN as u64).max(1);
                if let Some(address) = self.address_of(offset) {
                    wanted.add(address, length, target);
                }
            }
        }

        let code = self.loaded_ranges(true);
        let mut code: Vec<(u64, &'a [u8])> = code
            .iter()
            .filter(|(_, _, name)| !name.starts_with(".plt"))
            .filter_map(|&(start, size, _)| {
                Some((self.address_of(start)?, self.bytes(start, size)?))
            })
            .collect();
        code.sort_unstable_by_key(|&(start, _)| start);
        let is_code = |address: u64| range_of(&code, address).is_some();

        let mut graph = Graph::default();
        let init_slots: BTreeSet<u64> = load
            .iter()
            .filter_map(|e| self.address_of(e.offset))
            .collect();
        // A data word matters if it points at something wanted or at code; the
        // rest are not kept, so large files stay within the limits.
        let mut follow = |slot: u64, value: u64| {
            if init_slots.contains(&slot) {
            } else if let Some(found) = wanted.at(value).cloned() {
                for target in found {
                    wanted.add(slot, 8, target);
                    in_data.insert(target);
                }
            } else if is_code(value) && graph.address_taken.len() < MAX_FUNCTIONS {
                graph.address_taken.insert(value);
            }
        };
        for (&slot, reloc) in relocations.iter().filter(|(_, r)| r.symbol == 0) {
            follow(slot, reloc.addend as u64);
        }
        for (start, size, name) in self.loaded_ranges(false) {
            // Tables the loader reads are not pointers the program follows.
            if [
                ".dynamic",
                ".dynsym",
                ".rela.dyn",
                ".rela.plt",
                ".eh_frame",
                ".eh_frame_hdr",
                ".init_array",
                ".fini_array",
                ".preinit_array",
            ]
            .contains(&name.as_str())
            {
                continue;
            }
            let (Some(address), Some(bytes)) = (self.address_of(start), self.bytes(start, size))
            else {
                continue;
            };
            let skip = (address.wrapping_neg() % 8) as usize;
            let words = bytes.get(skip..).unwrap_or_default().as_chunks::<8>().0;
            for (i, word) in words.iter().enumerate() {
                let value = u64::from_le_bytes(*word);
                follow(address.wrapping_add((skip + i * 8) as u64), value);
            }
        }

        // Names and starts of functions.
        let mut starts: BTreeSet<u64> = self.unwind_starts().into_iter().collect();
        let mut exported = BTreeSet::new();
        let mut exports = Vec::new();
        for (symbol, _) in &symbols {
            if symbol.st_shndx(LE) != elf::SHN_UNDEF && symbol.st_info().st_type() == elf::STT_FUNC
            {
                let address = symbol.st_value(LE);
                exported.insert(address);
                let name = self.dynamic_name(&dynamic, u64::from(symbol.st_name(LE)));
                if let Some(name) = name.filter(|n| !n.is_empty()) {
                    exports.push((name.clone(), address));
                    graph.names.insert(address, name);
                }
            }
        }
        for (name, symbol, _) in self.static_symbols() {
            if symbol.st_info().st_type() == elf::STT_FUNC {
                graph.names.insert(symbol.st_value(LE), name);
            }
        }
        let loaded: BTreeSet<u64> = load.iter().map(|e| e.address).collect();
        let entry = self.header.e_entry(LE);
        starts.extend(graph.names.keys());
        starts.extend(&loaded);
        starts.insert(entry);

        let import_slots: BTreeSet<u64> = relocations
            .iter()
            .filter(|(_, r)| r.symbol != 0)
            .map(|(&slot, _)| slot)
            .collect();
        let fixed = self.header.e_type(LE) == elf::ET_EXEC;
        let mut events = Vec::new();
        for &(address, bytes) in &code {
            let room = MAX_EVENTS - events.len();
            let complete = decode::decode(machine, address, bytes, &starts, room, |event, at| {
                // Only what can matter is kept.
                let keep = match event {
                    Event::Reference(to) => wanted.at(to).is_some() || is_code(to),
                    Event::Immediate(to) => fixed && (wanted.at(to).is_some() || is_code(to)),
                    Event::Call(_) | Event::Jump(_) => true,
                    // A call through an import's slot goes where the import does.
                    Event::Indirect(slot) => slot.is_none_or(|s| !import_slots.contains(&s)),
                };
                if keep {
                    events.push((at, event));
                }
                keep
            });
            if !complete {
                self.limit("too much code: not every reference was followed");
            }
        }

        // A call or jump into a stub is a use of the import behind it.
        let stubs: BTreeMap<u64, u64> = events
            .iter()
            .filter_map(|&(_, e)| match e {
                Event::Call(to) | Event::Jump(to) => Some(to),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|to| {
                let offset = self.offset_of(to)?;
                let bytes = self.data.get(usize::try_from(offset).ok()?..)?;
                let slot = decode::stub(machine, to, &bytes[..bytes.len().min(32)])?;
                Some((to, slot))
            })
            .collect();
        for &(_, event) in &events {
            if let Event::Call(to) = event
                && !stubs.contains_key(&to)
                && is_code(to)
                && starts.len() < MAX_FUNCTIONS
            {
                starts.insert(to);
            }
        }

        let function_at = |address: u64| -> Option<u64> {
            let &start = starts.range(..=address).next_back()?;
            (start >= range_of(&code, address)?).then_some(start)
        };
        // Functions that call through a pointer: where they go is not known.
        let mut indirect = BTreeSet::new();
        let mut users: Vec<BTreeSet<u64>> =
            vec![BTreeSet::new(); targets.len() + 1 + Sink::ALL.len()];
        let mut pairs = 0;
        for &(at, event) in &events {
            let Some(from) = function_at(at) else {
                continue;
            };
            let (to, edge) = match event {
                Event::Indirect(_) => {
                    indirect.insert(from);
                    continue;
                }
                Event::Call(to) => (to, true),
                // A jump inside a function is not a call.
                Event::Jump(to) => (to, starts.contains(&to) && to != from),
                Event::Reference(to) | Event::Immediate(to) => (to, false),
            };
            let resolved = stubs.get(&to).copied().unwrap_or(to);
            for &target in wanted.at(resolved).into_iter().flatten() {
                if pairs == MAX_PAIRS {
                    self.limit("too many references: not all were followed");
                    break;
                }
                pairs += usize::from(users[target].insert(from));
            }
            if edge && !stubs.contains_key(&to) && is_code(to) {
                graph.calls.entry(from).or_default().insert(to);
            } else if matches!(event, Event::Reference(_) | Event::Immediate(_))
                && starts.contains(&to)
            {
                graph.address_taken.insert(to);
            }
        }

        Built {
            dynamic,
            graph,
            users,
            exported,
            exports,
            loaded,
            fixed,
            in_data,
            indirect,
        }
    }

    pub(super) fn trace(mut self, targets: &[Target]) -> Trace {
        let Built {
            dynamic,
            graph,
            mut users,
            exported,
            loaded,
            fixed,
            in_data,
            indirect,
            ..
        } = self.build(targets);
        let entry = self.header.e_entry(LE);
        let has_entry = fixed || dynamic.value(elf::DT_FLAGS_1).unwrap_or(0) & elf::DF_1_PIE.0 != 0;
        let entry: BTreeSet<u64> = has_entry.then_some(entry).into_iter().collect();
        let through_pointer = graph.reach(&graph.address_taken);
        // Listed in the order they are preferred.
        let roots = [
            (Root::LoadTime, graph.reach(&loaded)),
            (Root::Export, graph.reach(&exported)),
            (Root::Entry, graph.reach(&entry)),
        ];

        let sink_users = users.split_off(targets.len() + 1);
        let readers = users.pop().unwrap_or_default();
        // Functions that reach each kind of sink by direct calls, only worked
        // out when a string is being traced.
        let any_string = targets.iter().any(|t| matches!(t, Target::Strings(_)));
        let sink_reach: Vec<BTreeSet<u64>> = if any_string {
            let callers = graph.callers();
            sink_users
                .iter()
                // A call through a pointer could go to any sink.
                .map(|direct| Graph::closure(&callers, &direct.union(&indirect).copied().collect()))
                .collect()
        } else {
            Vec::new()
        };
        // A statically linked file, or one only partly read, cannot be judged.
        let judged = !dynamic.tags.is_empty() && self.limitations.is_empty();
        let reads = |f: &u64| {
            readers.contains(f)
                || graph
                    .calls
                    .get(f)
                    .is_some_and(|callees| callees.iter().any(|c| readers.contains(c)))
        };
        let usages = users
            .into_iter()
            .enumerate()
            .map(|(target, functions)| {
                // Where each one's path starts; code that runs on load first.
                let mut ranked: Vec<(u8, u64)> = functions
                    .iter()
                    .map(|&address| {
                        let rank = roots
                            .iter()
                            .find(|(_, p)| p.contains_key(&address))
                            .map_or(3, |(root, _)| *root as u8);
                        (rank, address)
                    })
                    .collect();
                ranked.sort_unstable();
                let uses = ranked
                    .iter()
                    .take(MAX_USES)
                    .map(|&(_, address)| {
                        let reached = roots.iter().find(|(_, p)| p.contains_key(&address));
                        let pointer = reached.is_none() && through_pointer.contains_key(&address);
                        let path = match reached {
                            Some((_, parent)) => graph.path(parent, address),
                            None if pointer => graph.path(&through_pointer, address),
                            None => Vec::new(),
                        };
                        Use {
                            function: graph.name(address),
                            address,
                            root: reached.map(|(root, _)| *root),
                            path,
                            pointer,
                        }
                    })
                    .collect();
                Usage {
                    uses,
                    total: ranked.len(),
                    from_data: in_data.contains(&target),
                    reads_environment: judged.then(|| functions.iter().any(reads)),
                    reaches: (judged && any_string).then(|| {
                        let any = |i: usize| {
                            sink_reach
                                .get(i)
                                .is_some_and(|set| functions.iter().any(|f| set.contains(f)))
                        };
                        Reaches {
                            file: any(Sink::File as usize),
                            network: any(Sink::Network as usize),
                            exec: any(Sink::Exec as usize),
                        }
                    }),
                }
            })
            .collect();
        Trace {
            usages,
            limitations: self.limitations.into_iter().collect(),
        }
    }

    /// Which exported functions reach each import in `wanted`, by direct calls.
    /// Weak imports and imports that are data are not looked at: whether they
    /// are present at run time is not known, or they are not called.
    pub(super) fn reach(mut self, wanted: &BTreeSet<String>, baseline: Option<&Reach>) -> Reach {
        let dynamic = self.dynamic();
        let relocations = self.relocations(&dynamic);
        let symbols = self.dynamic_symbols(&dynamic, &relocations);
        let mut imports = BTreeSet::new();
        for (symbol, _) in &symbols {
            let callable = [elf::STT_NOTYPE, elf::STT_FUNC, elf::STT_GNU_IFUNC]
                .contains(&symbol.st_info().st_type());
            if symbol.st_shndx(LE) != elf::SHN_UNDEF
                || !callable
                || symbol.st_info().st_bind() == elf::STB_WEAK
            {
                continue;
            }
            let name = self.dynamic_name(&dynamic, u64::from(symbol.st_name(LE)));
            if let Some(name) = name.filter(|n| wanted.contains(canonical_symbol(n))) {
                imports.insert(name);
            }
        }
        let names: Vec<String> = imports.into_iter().collect();
        let targets: Vec<Target> = names.iter().cloned().map(Target::Import).collect();
        let built = self.build(&targets);
        let complete = !built.dynamic.tags.is_empty() && self.limitations.is_empty();

        // Exported names, sorted, one address each.
        let mut exports = built.exports;
        exports.sort();
        exports.dedup_by(|a, b| a.0 == b.0);
        let reach = Reach {
            followed: names
                .iter()
                .map(|n| canonical_symbol(n).to_owned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            exports: exports.iter().map(|(n, _)| n.clone()).collect(),
            complete,
            limitations: self.limitations.into_iter().collect(),
            ..Reach::default()
        };
        if !complete || exports.is_empty() {
            return reach;
        }
        let graph = built.graph;
        let callers = graph.callers();
        let mut reach = reach;
        let before = baseline.map(|b| {
            let had: BTreeSet<&str> = b.exports.iter().map(String::as_str).collect();
            (b, had)
        });
        let plain: BTreeSet<&str> = names.iter().map(|n| canonical_symbol(n)).collect();
        for import in plain {
            let direct: BTreeSet<u64> = names
                .iter()
                .enumerate()
                .filter(|(_, n)| canonical_symbol(n) == import)
                .flat_map(|(i, _)| built.users[i].iter().copied())
                .collect();
            let parent = Graph::toward(&callers, &direct);
            let found: Vec<u32> = exports
                .iter()
                .enumerate()
                .filter(|(_, (_, address))| parent.contains_key(address))
                .map(|(i, _)| i as u32)
                .collect();
            if found.is_empty() {
                continue;
            }
            if let Some((base, had)) = &before {
                let old: BTreeSet<&str> = base
                    .reaching
                    .get(import)
                    .into_iter()
                    .flatten()
                    .filter_map(|&i| base.exports.get(i as usize))
                    .map(String::as_str)
                    .collect();
                let fresh = found
                    .iter()
                    .filter(|&&i| {
                        let name = exports[i as usize].0.as_str();
                        had.contains(name) && !old.contains(name)
                    })
                    .take(MAX_EXAMPLES);
                let examples: Vec<(u32, Vec<String>)> = fresh
                    .map(|&i| {
                        let (name, address) = &exports[i as usize];
                        let mut path = vec![name.clone()];
                        let mut at = *address;
                        while let Some(&Some(next)) = parent.get(&at) {
                            if path.len() == MAX_DEPTH {
                                path.push("...".into());
                                break;
                            }
                            path.push(graph.name(next));
                            at = next;
                        }
                        path.push(import.to_owned());
                        (i, path)
                    })
                    .collect();
                if !examples.is_empty() {
                    reach.examples.insert(import.to_owned(), examples);
                }
            }
            reach.reaching.insert(import.to_owned(), found);
        }
        reach
    }

    fn name_length(&self, offset: u64) -> u64 {
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|o| self.data.get(o..))
            .unwrap_or_default();
        rest.iter()
            .take(MAX_STRING_LEN)
            .position(|&b| b == 0)
            .unwrap_or(rest.len().min(MAX_STRING_LEN)) as u64
    }
}

/// Start of the range holding `address`; `code` is sorted by start.
fn range_of(code: &[(u64, &[u8])], address: u64) -> Option<u64> {
    let after = code.partition_point(|&(start, _)| start <= address);
    let &(start, bytes) = code.get(after.checked_sub(1)?)?;
    (address - start < bytes.len() as u64).then_some(start)
}
