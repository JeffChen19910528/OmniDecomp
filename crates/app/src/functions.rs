//! Function recovery and cross-references from a disassembly.

use omnidecomp_core::{
    Instruction, Context, Disassembly, Format, BinaryFormatInfo,
    CrossReference, FunctionInfo, FunctionsResult, Result, Symbol,
};
use crate::analysis::{symbols, Analysis};
use crate::disasm::{disassemble, DisasmOptions};
use crate::soft::{soft, UNREADABLE};

/// Address ranges of the executable sections, sorted and merged so membership is a binary search.
/// Object files can carry thousands of code sections, and every call target and symbol is tested.
struct CodeRanges(Vec<(u64, u64)>);

impl CodeRanges {
    fn new(info: &BinaryFormatInfo) -> Self {
        let base = info.address_base();
        let mut all: Vec<(u64, u64)> = info
            .sections
            .iter()
            .filter(|s| s.executable && s.file_size > 0)
            .map(|s| {
                let start = base.wrapping_add(s.virtual_address);
                (start, start.saturating_add(s.code_len(info.format)))
            })
            .collect();
        all.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(all.len());
        for (lo, hi) in all {
            match merged.last_mut() {
                Some(last) if lo <= last.1 => last.1 = last.1.max(hi),
                _ => merged.push((lo, hi)),
            }
        }
        CodeRanges(merged)
    }

    fn contains(&self, addr: u64) -> bool {
        let i = self.0.partition_point(|r| r.0 <= addr);
        i.checked_sub(1).is_some_and(|i| addr < self.0[i].1)
    }
}

/// Functions are the union of the entry point, defined function symbols and direct call targets
/// inside executable sections. Sizes are unknown, so none are reported.
pub fn functions_with_ranges(
    a: &Analysis,
    d: &Disassembly,
    syms: &[Symbol],
    ranges: &[(u64, u64)],
    ctx: &Context,
) -> Result<FunctionsResult> {
    let code = CodeRanges::new(&a.info);
    let in_code = |addr: u64| code.contains(addr);

    let mut xrefs = Vec::new();
    for (n, i) in d.instructions.iter().enumerate() {
        if n % 4096 == 0 {
            ctx.check()?;
        }
        if let (Some(kind), Some(to)) = (i.flow, i.target) {
            xrefs.push(CrossReference { from: i.address, to, kind, confidence: "medium" });
        }
    }

    let rank = |source: &str| match source {
        "symbol" => 3,
        "pdata" | "eh_frame" => 2,
        "entry" => 1,
        _ => 0,
    };
    let mut map: std::collections::BTreeMap<u64, FunctionInfo> = std::collections::BTreeMap::new();
    let mut add = |address: u64, name: Option<String>, source: &'static str| {
        let confidence = if source == "call_target" { "medium" } else { "high" };
        let f = map.entry(address).or_insert(FunctionInfo { address, name: None, source, confidence, size: None, callers: 0 });
        if rank(source) > rank(f.source) {
            f.source = source;
            f.confidence = confidence;
        }
        if f.name.is_none() {
            f.name = name;
        }
    };
    if let Some(entry) = a.info.entry_point.filter(|e| in_code(*e)) {
        add(entry, None, "entry");
    }
    let range_source = if a.info.format == Format::Pe { "pdata" } else { "eh_frame" };
    for (lo, _) in ranges.iter().filter(|(lo, _)| in_code(*lo)) {
        add(*lo, None, range_source);
    }
    for s in syms {
        if let Some(addr) = s.address.filter(|x| in_code(*x)) {
            if matches!(s.kind, "function" | "export") {
                add(addr, Some(s.name.clone()), "symbol");
            }
        }
    }
    // With exact ranges, a call into the middle of a known function is not a new function.
    let mid_range = |t: u64| {
        let i = ranges.partition_point(|r| r.0 <= t);
        i.checked_sub(1).is_some_and(|i| t > ranges[i].0 && t < ranges[i].1)
    };
    for x in xrefs.iter().filter(|x| x.kind == "call" && in_code(x.to) && !mid_range(x.to)) {
        add(x.to, None, "call_target");
    }
    for x in xrefs.iter().filter(|x| x.kind == "call") {
        if let Some(f) = map.get_mut(&x.to) {
            f.callers += 1;
        }
    }
    let mut functions: Vec<FunctionInfo> = map.into_values().collect();
    for f in &mut functions {
        if let Ok(i) = ranges.binary_search_by_key(&f.address, |r| r.0) {
            f.size = Some(ranges[i].1 - ranges[i].0);
        }
    }
    let size_note = if ranges.is_empty() {
        "function sizes are unknown"
    } else if a.info.format == Format::Elf {
        "function sizes come from the ELF unwind table (.eh_frame); functions without an FDE have no size"
    } else {
        "function sizes come from the PE exception table (.pdata); functions without a .pdata entry have no size"
    };
    Ok(FunctionsResult {
        functions,
        xrefs,
        truncated: d.truncated,
        notes: vec![
            size_note,
            "derived from linear-sweep disassembly; indirect calls and jump tables are not resolved",
        ],
    })
}

/// Function ranges from the binary; an unreadable table just means "no ranges".
pub fn soft_ranges(a: &Analysis, ctx: &Context) -> Result<Vec<(u64, u64)>> {
    let ranges = soft(omnidecomp_formats::function_ranges(&a.data, &a.info, ctx), UNREADABLE)?;
    Ok(ranges.unwrap_or_default())
}

type CodeModel = (Disassembly, Vec<Symbol>, Vec<(u64, u64)>);

/// The default sweep every whole-program analysis starts from.
pub(crate) fn full_sweep(a: &Analysis, ctx: &Context) -> Result<Disassembly> {
    let opts = DisasmOptions {
        engine: "auto",
        arch: None,
        section: None,
        max_instructions: ctx.limits.max_instructions,
    };
    disassemble(a, &opts, ctx)
}

pub(crate) fn code_model(a: &Analysis, ctx: &Context) -> Result<CodeModel> {
    let d = full_sweep(a, ctx)?;
    let syms = soft(symbols(a, ctx), UNREADABLE)?.map_or_else(|_| Vec::new(), |s| s.symbols);
    Ok((d, syms, soft_ranges(a, ctx)?))
}

pub fn functions(a: &Analysis, ctx: &Context) -> Result<FunctionsResult> {
    let (d, syms, ranges) = code_model(a, ctx)?;
    functions_with_ranges(a, &d, &syms, &ranges, ctx)
}

/// Like `functions`, but reuses a disassembly and symbols the caller already has (no second sweep).
pub fn functions_for(a: &Analysis, d: &Disassembly, symbols: &[Symbol], ctx: &Context) -> Result<FunctionsResult> {
    functions_with_ranges(a, d, symbols, &soft_ranges(a, ctx)?, ctx)
}

pub(crate) fn ins_len(i: &Instruction) -> u64 {
    (i.bytes.len() / 2) as u64
}

#[cfg(test)]
mod tests {
    use super::CodeRanges;

    #[test]
    fn merged_code_ranges_keep_membership() {
        // Already sorted and merged form: touching ranges are one, a gap stays a gap.
        let r = CodeRanges(vec![(10, 30), (40, 50)]);
        let inside: Vec<u64> = (0..60).filter(|a| r.contains(*a)).collect();
        assert_eq!(inside, (10..30).chain(40..50).collect::<Vec<_>>());
    }

    #[test]
    fn overlapping_and_unordered_sections_are_merged() {
        use omnidecomp_core::{Arch, BinaryFormatInfo, Endianness, Format, Section};
        let sec = |at, len| Section { name: String::new(), virtual_address: at, virtual_size: len, file_offset: 0, file_size: len, executable: true };
        let info = BinaryFormatInfo {
            format: Format::Elf,
            bits: 64,
            endianness: Endianness::Little,
            arch: Arch::X86_64,
            machine: 62,
            entry_point: None,
            image_base: None,
            sections: vec![sec(40, 10), sec(10, 15), sec(20, 10), sec(12, 2)],
        };
        assert_eq!(CodeRanges::new(&info).0, vec![(10, 30), (40, 50)]);
    }
}
