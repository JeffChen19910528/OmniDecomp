//! One pass over the parsed input that gathers what reports and exports both show, so the file is
//! disassembled once however many renderings are made from it.

use omnidecomp_core::{Context, Disassembly, Error, FunctionsResult, Result, SymbolsResult};
use crate::analysis::{symbols, Analysis};
use crate::functions::{full_sweep, functions_with_ranges, soft_ranges};
use crate::soft::{soft, NO_CODE, UNREADABLE};

pub(crate) struct Code {
    pub disassembly: Disassembly,
    pub functions: FunctionsResult,
}

/// Each part is either its result or the reason it is unavailable for this file.
pub(crate) struct Collected {
    pub symbols: std::result::Result<SymbolsResult, Error>,
    pub code: std::result::Result<Code, Error>,
}

pub(crate) fn collect(a: &Analysis, ctx: &Context) -> Result<Collected> {
    let ranges = soft_ranges(a, ctx)?;
    let symbols = soft(symbols(a, ctx), UNREADABLE)?;
    let code = match soft(full_sweep(a, ctx), NO_CODE)? {
        Ok(disassembly) => {
            let syms = symbols.as_ref().map_or(&[][..], |s| &s.symbols);
            let functions = functions_with_ranges(a, &disassembly, syms, &ranges, ctx)?;
            Ok(Code { disassembly, functions })
        }
        Err(e) => Err(e),
    };
    Ok(Collected { symbols, code })
}
