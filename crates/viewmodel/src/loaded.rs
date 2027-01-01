//! The loaded model of one file: what the views show, and address / offset / xref lookups on it.

use omnidecomp_app::{self as app, Analysis, DisasmOptions};
use omnidecomp_core::{
    CallGraph, CfgResult, Context, DebugInfo, Disassembly, DotnetInfo, Error, ErrorCode, FunctionsResult, Limits, Symbol,
    StringsResult,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};

/// Everything the front end shows for one file. Parts that the file or the engines cannot provide are
/// `None`/empty and explained in `notes`; nothing is faked.
pub struct Loaded {
    pub name: String,
    pub analysis: Analysis,
    pub disasm: Option<Disassembly>,
    pub functions: Option<FunctionsResult>,
    pub symbols: Vec<Symbol>,
    pub strings: StringsResult,
    pub debug: Option<DebugInfo>,
    pub dotnet: Option<DotnetInfo>,
    pub notes: Vec<String>,
    /// Indices into `disasm.instructions` sorted by address, for binary search.
    pub(crate) by_addr: Vec<usize>,
    /// First symbol at each address (index into `symbols`).
    pub(crate) symbol_at: HashMap<u64, usize>,
    /// Function ranges from the binary's unwind tables, read once at load.
    pub(crate) ranges: Vec<(u64, u64)>,
    pub(crate) xrefs_to: HashMap<u64, Vec<usize>>,
    pub(crate) xrefs_from: HashMap<u64, Vec<usize>>,
    pub(crate) call_graph: OnceLock<CallGraph>,
}

/// Loads `path` with `limits`. `cancel` aborts at the next check; `progress` receives phase names.
pub fn load(path: &Path, limits: Limits, cancel: &Arc<AtomicBool>, progress: &dyn Fn(&str)) -> Result<Loaded, Error> {
    load_gated(path, limits, cancel, progress, None)
}

/// Like `load`, but refuses files whose format or architecture belongs to a disabled built-in plugin
/// when `plugins` is given (the same check the CLI makes).
pub fn load_gated(
    path: &Path,
    limits: Limits,
    cancel: &Arc<AtomicBool>,
    progress: &dyn Fn(&str),
    plugins: Option<&omnidecomp_plugins::Locations>,
) -> Result<Loaded, Error> {
    let ctx = Context::with_cancel(limits, Arc::clone(cancel));
    let ctx_ref = &ctx;

    progress("reading and parsing");
    let analysis = app::analyze(path, ctx_ref)?;
    if let Some(loc) = plugins {
        loc.registry()?.check_analysis(analysis.info.format, analysis.info.arch)?;
    }
    let mut notes = Vec::new();

    progress("disassembling");
    let opts = DisasmOptions { engine: "auto", arch: None, section: None, max_instructions: ctx.limits.max_instructions };
    let disasm = optional(app::disassemble(&analysis, &opts, ctx_ref), "disassembly", &mut notes)?;
    progress("symbols");
    let symbols = optional(app::symbols(&analysis, ctx_ref), "symbols", &mut notes)?.map_or_else(Vec::new, |s| s.symbols);
    progress("recovering functions");
    let mut ranges = Vec::new();
    let functions = match &disasm {
        Some(d) => {
            ranges = app::soft_ranges(&analysis, ctx_ref)?;
            optional(app::functions_with_ranges(&analysis, d, &symbols, &ranges, ctx_ref), "functions", &mut notes)?
        }
        None => None,
    };
    progress("strings");
    let strings = app::extract_strings(&analysis.data, 4, ctx_ref)?;
    let debug = app::debug_info(&analysis, ctx_ref).unwrap_or(None);
    let dotnet = app::dotnet(&analysis, ctx_ref).ok();
    for (what, truncated) in [
        ("disassembly", disasm.as_ref().is_some_and(|d| d.truncated)),
        ("strings", strings.truncated),
        ("functions", functions.as_ref().is_some_and(|f| f.truncated)),
    ] {
        if truncated {
            notes.push(format!("{what} output was cut by a configured limit"));
        }
    }

    let mut by_addr: Vec<usize> = disasm.as_ref().map_or(Vec::new(), |d| (0..d.instructions.len()).collect());
    if let Some(d) = &disasm {
        by_addr.sort_by_key(|i| d.instructions[*i].address);
    }
    let (mut xrefs_to, mut xrefs_from): (HashMap<u64, Vec<usize>>, HashMap<u64, Vec<usize>>) = Default::default();
    if let Some(f) = &functions {
        for (i, x) in f.xrefs.iter().enumerate() {
            xrefs_to.entry(x.to).or_default().push(i);
            xrefs_from.entry(x.from).or_default().push(i);
        }
    }
    let mut symbol_at = HashMap::new();
    for (i, s) in symbols.iter().enumerate() {
        if let Some(a) = s.address {
            symbol_at.entry(a).or_insert(i);
        }
    }
    let name = path.file_name().map_or_else(|| "(unnamed)".to_string(), |n| n.to_string_lossy().into_owned());
    Ok(Loaded { name, analysis, disasm, functions, symbols, strings, debug, dotnet, notes, by_addr, symbol_at, ranges, xrefs_to, xrefs_from, call_graph: OnceLock::new() })
}

/// `None` plus a note when the error means "this capability is not available for this file";
/// any other error fails the load.
fn optional<T>(r: Result<T, Error>, what: &str, notes: &mut Vec<String>) -> Result<Option<T>, Error> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if matches!(e.code, ErrorCode::UnsupportedArch | ErrorCode::Malformed | ErrorCode::Truncated) => {
            notes.push(format!("{what} unavailable: {}", e.message));
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

impl Loaded {
    /// Start of the recovered function that contains `addr`: the nearest start at or below it, rejected
    /// when the exception table gives a size that ends before `addr`.
    pub fn function_containing(&self, addr: u64) -> Option<u64> {
        let f = &self.functions.as_ref()?.functions;
        let i = f.partition_point(|x| x.address <= addr).checked_sub(1)?;
        let c = &f[i];
        (c.size.is_none_or(|s| addr < c.address + s)).then_some(c.address)
    }

    /// Control-flow graph of `function`, built from the disassembly already in memory.
    pub fn cfg(&self, function: u64, limits: Limits) -> Result<CfgResult, Error> {
        let (Some(d), Some(f)) = (self.disasm.as_ref(), self.functions.as_ref()) else {
            return Err(Error::new(ErrorCode::UnsupportedArch, "no disassembly available for this file"));
        };
        app::cfg_for(d, f, &self.ranges, function, &Context::new(limits))
    }

    /// Whole-program call graph, computed once on first use.
    pub fn call_graph(&self) -> Option<&CallGraph> {
        let f = self.functions.as_ref()?;
        Some(self.call_graph.get_or_init(|| app::call_graph_for(f)))
    }

    pub fn instructions(&self) -> &[omnidecomp_core::Instruction] {
        self.disasm.as_ref().map_or(&[], |d| &d.instructions)
    }

    /// Instruction indices in address order: row `n` of a listing is `instructions()[rows()[n]]`.
    pub fn rows(&self) -> &[usize] {
        &self.by_addr
    }

    /// Row (position in `rows()`) of the first instruction at or after `addr`.
    pub fn row_at_or_after(&self, addr: u64) -> usize {
        let ins = self.instructions();
        self.by_addr.partition_point(|i| ins[*i].address < addr)
    }

    /// Index (in `instructions()`) of the instruction starting exactly at `addr`.
    pub fn instruction_at(&self, addr: u64) -> Option<usize> {
        let ins = self.instructions();
        self.instruction_at_or_after(addr).filter(|i| ins[*i].address == addr)
    }

    /// Index of the instruction at `addr` or the closest one after it (for "go to address").
    pub fn instruction_at_or_after(&self, addr: u64) -> Option<usize> {
        self.by_addr.get(self.row_at_or_after(addr)).copied()
    }

    /// File offset of a virtual address, if a section with file data maps it.
    pub fn file_offset_of(&self, addr: u64) -> Option<u64> {
        let base = self.analysis.info.address_base();
        self.analysis.info.sections.iter().find_map(|s| {
            let start = base.wrapping_add(s.virtual_address);
            let delta = addr.checked_sub(start)?;
            (delta < s.file_size).then(|| s.file_offset + delta)
        })
    }

    /// Virtual address that a file offset maps to, if a section covers it.
    pub fn address_of_offset(&self, off: u64) -> Option<u64> {
        let base = self.analysis.info.address_base();
        self.analysis.info.sections.iter().find_map(|s| {
            let delta = off.checked_sub(s.file_offset)?;
            (s.file_size > 0 && delta < s.file_size).then(|| base.wrapping_add(s.virtual_address).wrapping_add(delta))
        })
    }

    /// Up to `width` bytes of the file starting at `offset` (empty past the end).
    pub fn hex_row(&self, offset: u64, width: usize) -> &[u8] {
        let data = &self.analysis.data;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
        &data[start..start.saturating_add(width).min(data.len())]
    }

    pub fn hex_rows(&self, width: usize) -> usize {
        self.analysis.data.len().div_ceil(width.max(1))
    }

    /// Cross-references pointing at / leaving `addr`.
    pub fn xrefs_to(&self, addr: u64) -> Vec<&omnidecomp_core::CrossReference> {
        self.collect_xrefs(self.xrefs_to.get(&addr))
    }

    pub fn xrefs_from(&self, addr: u64) -> Vec<&omnidecomp_core::CrossReference> {
        self.collect_xrefs(self.xrefs_from.get(&addr))
    }

    fn collect_xrefs(&self, idx: Option<&Vec<usize>>) -> Vec<&omnidecomp_core::CrossReference> {
        match (&self.functions, idx) {
            (Some(f), Some(idx)) => idx.iter().map(|i| &f.xrefs[*i]).collect(),
            _ => Vec::new(),
        }
    }

    /// Name of the symbol or function that starts at `addr`, if one is known.
    pub fn name_at(&self, addr: u64) -> Option<&str> {
        self.functions
            .as_ref()
            .and_then(|r| {
                let f = &r.functions; // sorted by address
                f.binary_search_by_key(&addr, |x| x.address).ok().and_then(|i| f[i].name.as_deref())
            })
            .or_else(|| self.symbol_at.get(&addr).and_then(|i| self.symbols.get(*i)).map(|s| s.name.as_str()))
    }
}
