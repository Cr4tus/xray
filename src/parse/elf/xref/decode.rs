//! The few things needed from machine code: calls, jumps and addresses formed.

use std::collections::BTreeSet;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine {
    X86,
    Arm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Call(u64),
    Jump(u64),
    /// A call through a register, or through the memory at the address given.
    /// Where it goes is not known unless that address is an import's slot.
    Indirect(Option<u64>),
    /// An address the code computes or reads from.
    Reference(u64),
    /// A constant that is an address only in a fixed-position executable.
    Immediate(u64),
}

/// Decode `code` in order, handing each event and its address to `sink`, which
/// says whether it kept it. Returns false once `room` have been kept.
pub fn decode(
    machine: Machine,
    base: u64,
    code: &[u8],
    starts: &BTreeSet<u64>,
    room: usize,
    mut sink: impl FnMut(Event, u64) -> bool,
) -> bool {
    let mut kept = 0;
    let mut emit = |event, at| {
        if kept < room && sink(event, at) {
            kept += 1;
        }
        kept < room
    };
    match machine {
        Machine::X86 => x86(base, code, &mut emit),
        Machine::Arm => arm(base, code, starts, &mut emit),
    }
}

fn x86(base: u64, code: &[u8], emit: &mut impl FnMut(Event, u64) -> bool) -> bool {
    let mut decoder = Decoder::with_ip(64, code, base, DecoderOptions::NONE);
    let mut i = Instruction::default();
    while decoder.can_decode() {
        decoder.decode_out(&mut i);
        let at = i.ip();
        let near = i.op_count() > 0 && i.op0_kind() == OpKind::NearBranch64;
        let mut room = true;
        match i.flow_control() {
            FlowControl::Call if near => room = emit(Event::Call(i.near_branch_target()), at),
            FlowControl::IndirectCall => {
                let slot = i
                    .is_ip_rel_memory_operand()
                    .then(|| i.ip_rel_memory_address());
                room = emit(Event::Indirect(slot), at);
            }
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch if near => {
                room = emit(Event::Jump(i.near_branch_target()), at);
            }
            _ => {}
        }
        // Also covers calls and jumps through a slot in the global table.
        if i.is_ip_rel_memory_operand() {
            room = emit(Event::Reference(i.ip_rel_memory_address()), at);
        }
        for operand in 0..i.op_count() {
            if matches!(
                i.op_kind(operand),
                OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64
            ) {
                room = emit(Event::Immediate(i.immediate(operand)), at);
            }
        }
        if !room {
            return false;
        }
    }
    true
}

fn register(operand: &Operand) -> Option<usize> {
    match operand {
        Operand::Register(_, r) | Operand::RegisterOrSP(_, r) => Some(usize::from(*r) % 32),
        _ => None,
    }
}

fn immediate(operand: &Operand) -> Option<u64> {
    match *operand {
        Operand::Immediate(v) => Some(v.into()),
        Operand::Imm64(v) => Some(v),
        Operand::ImmShift(v, shift) => u64::from(v).checked_shl(shift.into()),
        _ => None,
    }
}

/// Follows addresses built from `adrp` and an offset, register by register.
#[derive(Default)]
struct Registers([Option<u64>; 32]);

impl Registers {
    /// Apply one instruction, returning the event it causes.
    fn step(&mut self, at: u64, word: &[u8]) -> Option<Event> {
        let i = InstDecoder::default()
            .decode(&mut U8Reader::new(word))
            .ok()?;
        let [first, second, third, _] = &i.operands;
        let relative = |offset: i64| at.wrapping_add_signed(offset);
        match i.opcode {
            Opcode::BL | Opcode::BLR => {
                // The callee may overwrite these.
                self.0[..19].fill(None);
                match *first {
                    Operand::PCOffset(o) => Some(Event::Call(relative(o))),
                    _ => Some(Event::Indirect(None)),
                }
            }
            Opcode::B | Opcode::Bcc(_) => match *first {
                Operand::PCOffset(o) => Some(Event::Jump(relative(o))),
                _ => None,
            },
            // These read their first operand.
            Opcode::CBZ
            | Opcode::CBNZ
            | Opcode::TBZ
            | Opcode::TBNZ
            | Opcode::BR
            | Opcode::STR
            | Opcode::STP
            | Opcode::STRB
            | Opcode::STRH
            | Opcode::STUR => None,
            Opcode::ADR | Opcode::ADRP => {
                let Operand::PCOffset(o) = *second else {
                    return None;
                };
                let adr = i.opcode == Opcode::ADR;
                let from = if adr { at } else { at & !0xfff };
                let value = from.wrapping_add_signed(o);
                self.0[register(first)?] = Some(value);
                adr.then_some(Event::Reference(value))
            }
            Opcode::ADD => {
                let value = register(second)
                    .and_then(|r| self.0[r])
                    .zip(immediate(third))
                    .map(|(base, add)| base.wrapping_add(add));
                self.0[register(first)?] = value;
                value.map(Event::Reference)
            }
            Opcode::LDR => {
                let address = match *second {
                    Operand::PCOffset(o) => Some(relative(o)),
                    Operand::RegPreIndex(n, o, false) => {
                        self.0[usize::from(n) % 32].map(|b| b.wrapping_add_signed(o.into()))
                    }
                    _ => None,
                };
                if let Some(r) = register(first) {
                    self.0[r] = None;
                }
                address.map(Event::Reference)
            }
            _ => {
                if let Some(r) = register(first) {
                    self.0[r] = None;
                }
                None
            }
        }
    }
}

fn arm(
    base: u64,
    code: &[u8],
    starts: &BTreeSet<u64>,
    emit: &mut impl FnMut(Event, u64) -> bool,
) -> bool {
    let mut registers = Registers::default();
    for (index, word) in code.as_chunks::<4>().0.iter().enumerate() {
        let at = base.wrapping_add(index as u64 * 4);
        if starts.contains(&at) {
            registers = Registers::default();
        }
        if let Some(event) = registers.step(at, word)
            && !emit(event, at)
        {
            return false;
        }
    }
    true
}

/// If the code at `at` only jumps through a slot, as a linkage stub does,
/// return the slot.
pub fn stub(machine: Machine, at: u64, code: &[u8]) -> Option<u64> {
    match machine {
        Machine::X86 => {
            let mut decoder = Decoder::with_ip(64, code, at, DecoderOptions::NONE);
            let mut i = decoder.decode();
            if i.mnemonic() == Mnemonic::Endbr64 {
                i = decoder.decode();
            }
            (i.flow_control() == FlowControl::IndirectBranch && i.is_ip_rel_memory_operand())
                .then(|| i.ip_rel_memory_address())
        }
        Machine::Arm => {
            let mut registers = Registers::default();
            let mut slot = None;
            for (index, word) in code.as_chunks::<4>().0.iter().take(5).enumerate() {
                let opcode = InstDecoder::default()
                    .decode(&mut U8Reader::new(word))
                    .ok()?
                    .opcode;
                let event = registers.step(at.wrapping_add(index as u64 * 4), word);
                match opcode {
                    Opcode::LDR => {
                        let Some(Event::Reference(address)) = event else {
                            return None;
                        };
                        slot = Some(address);
                    }
                    Opcode::BR => return slot,
                    // Landing pad, page and offset.
                    Opcode::ADRP | Opcode::ADD | Opcode::HINT => {}
                    _ => return None,
                }
            }
            None
        }
    }
}
