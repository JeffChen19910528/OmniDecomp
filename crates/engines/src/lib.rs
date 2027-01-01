//! Engine adapter layer. Core and app depend only on `DisassemblyEngine`, never on a concrete engine.
//! Each decoder lives in its own module; `all` below is the only list of them.

mod a64;
mod text;
mod x86;

use omnidecomp_core::{Arch, Context, EngineCapability, Error, ErrorCode, Instruction, Result};

pub use a64::{Arm64Engine, YAXPEAX_ARM_ID};
pub use x86::{IcedEngine, ICED_ID};

#[allow(clippy::too_many_arguments)]
pub trait DisassemblyEngine {
    fn id(&self) -> &'static str;
    fn version(&self) -> &'static str;
    fn capability(&self) -> EngineCapability;
    fn supports(&self, arch: Arch) -> bool;

    /// Decode `code` (mapped at `address`) and append to `out` until it holds `max` instructions.
    /// Returns true when decoding stopped early because of `max`.
    fn disassemble(
        &self,
        code: &[u8],
        address: u64,
        arch: Arch,
        section: &str,
        max: usize,
        out: &mut Vec<Instruction>,
        ctx: &Context,
    ) -> Result<bool>;
}

pub fn all() -> Vec<Box<dyn DisassemblyEngine>> {
    vec![Box::new(IcedEngine), Box::new(Arm64Engine)]
}

/// Engine id used when the caller does not name one; `None` when no engine supports `arch`.
pub fn default_for(arch: Arch) -> Option<&'static str> {
    all().iter().find(|e| e.supports(arch)).map(|e| e.id())
}

pub fn find(id: &str) -> Result<Box<dyn DisassemblyEngine>> {
    all().into_iter().find(|e| e.id() == id).ok_or_else(|| {
        let known: Vec<_> = all().iter().map(|e| e.id()).collect();
        Error::new(ErrorCode::UnknownEngine, format!("unknown engine '{id}'; available: {}", known.join(", ")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_engine_by_arch() {
        assert_eq!(default_for(Arch::X86_64), Some(ICED_ID));
        assert_eq!(default_for(Arch::Aarch64), Some(YAXPEAX_ARM_ID));
        assert_eq!(default_for(Arch::Arm), None);
    }
}
