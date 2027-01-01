//! x86 / x86-64 through iced-x86.

use crate::text::{hex, split_mnemonic, BAD};
use crate::DisassemblyEngine;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter, OpKind};
use omnidecomp_core::{Arch, Context, EngineCapability, Error, ErrorCode, Instruction, Result};

/// Control-flow kind and direct target of one decoded instruction.
fn flow_of(ins: &iced_x86::Instruction) -> (Option<&'static str>, Option<u64>) {
    let direct = matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64);
    let target = if direct { Some(ins.near_branch_target()) } else { None };
    match ins.flow_control() {
        FlowControl::Call | FlowControl::IndirectCall => (Some("call"), target),
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => (Some("jump"), target),
        FlowControl::ConditionalBranch => (Some("branch"), target),
        FlowControl::Return => (Some("return"), None),
        _ => (None, None),
    }
}

pub const ICED_ID: &str = "iced-x86";
// Must match the exact version pinned in the workspace Cargo.toml.
const ICED_VERSION: &str = "1.21.0";

pub struct IcedEngine;

impl DisassemblyEngine for IcedEngine {
    fn id(&self) -> &'static str {
        ICED_ID
    }

    fn version(&self) -> &'static str {
        ICED_VERSION
    }

    fn capability(&self) -> EngineCapability {
        EngineCapability {
            id: ICED_ID.into(),
            name: "iced-x86".into(),
            version: ICED_VERSION.into(),
            kind: "disassembler".into(),
            formats: vec!["pe".into(), "elf".into()],
            architectures: vec!["x86".into(), "x86_64".into()],
            status: "available".into(),
            install_hint: None,
            limitations: vec![
                "linear sweep only; no function or control-flow recovery".into(),
                "data embedded in code sections is decoded as instructions".into(),
                "Intel syntax output only".into(),
            ],
        }
    }

    fn supports(&self, arch: Arch) -> bool {
        matches!(arch, Arch::X86 | Arch::X86_64)
    }

    fn disassemble(
        &self,
        code: &[u8],
        address: u64,
        arch: Arch,
        section: &str,
        max: usize,
        out: &mut Vec<Instruction>,
        ctx: &Context,
    ) -> Result<bool> {
        let bitness = match arch {
            Arch::X86 => 32,
            Arch::X86_64 => 64,
            other => {
                return Err(Error::new(
                    ErrorCode::UnsupportedArch,
                    format!("engine {ICED_ID} does not support {}", other.as_str()),
                ))
            }
        };
        let mut decoder = Decoder::with_ip(bitness, code, address, DecoderOptions::NONE);
        let mut formatter = IntelFormatter::new();
        let mut ins = iced_x86::Instruction::default();
        let mut text = String::new();
        let mut n = 0u32;
        while decoder.can_decode() {
            if out.len() >= max {
                return Ok(true);
            }
            n = n.wrapping_add(1);
            if n.is_multiple_of(1024) {
                ctx.check()?;
            }
            let start = decoder.position();
            decoder.decode_out(&mut ins);
            let end = decoder.position();
            let bytes = hex(&code[start..end]);
            let (mnemonic, operands) = if ins.is_invalid() {
                (BAD.to_string(), String::new())
            } else {
                text.clear();
                formatter.format(&ins, &mut text);
                split_mnemonic(&text)
            };
            let (flow, target) = if ins.is_invalid() { (None, None) } else { flow_of(&ins) };
            out.push(Instruction {
                address: ins.ip(),
                bytes,
                mnemonic,
                operands,
                section: section.to_string(),
                engine: ICED_ID.to_string(),
                flow,
                target,
            });
        }
        Ok(false)
    }
}
