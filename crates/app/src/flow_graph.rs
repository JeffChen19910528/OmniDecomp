//! Control-flow graph of one function and its DOT rendering.

use omnidecomp_core::{
    BasicBlock, CfgEdge, CfgResult, Instruction, Context, Disassembly, Error, ErrorCode, FunctionsResult, Result,
};
use std::collections::{BTreeSet, HashMap};
use crate::analysis::Analysis;
use crate::functions::{code_model, functions_with_ranges, ins_len};

/// Control-flow graph of the code reachable from `function`, split into basic blocks.
/// Calls fall through; direct jumps to other known function starts are treated as tail calls
/// and not followed; indirect jumps end the path.
pub fn cfg(a: &Analysis, function: u64, ctx: &Context) -> Result<CfgResult> {
    let (d, syms, ranges) = code_model(a, ctx)?;
    let known = functions_with_ranges(a, &d, &syms, &ranges, ctx)?;
    cfg_for(&d, &known, &ranges, function, ctx)
}

/// Like `cfg`, but reuses a disassembly and function list the caller already has (no second sweep).
pub fn cfg_for(d: &Disassembly, known: &FunctionsResult, ranges: &[(u64, u64)], function: u64, ctx: &Context) -> Result<CfgResult> {
    // `known.functions` is sorted by address, so no per-call set of starts is built.
    let is_start = |t: u64| known.functions.binary_search_by_key(&t, |f| f.address).is_ok();
    let map = InsIndex::new(&d.instructions);
    if !map.contains_key(&function) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("no decoded instruction at address {function:#x}"),
        ));
    }

    let limit = ctx.limits.max_instructions;
    let mut visited = BTreeSet::new();
    let mut leaders = BTreeSet::from([function]);
    let mut stack = vec![function];
    let mut truncated = false;
    // Exact range when .pdata knows this function; otherwise treat jumps to other known starts as tail calls.
    let range = ranges.binary_search_by_key(&function, |r| r.0).ok().map(|i| ranges[i]);
    let follow = |t: u64| {
        map.contains_key(&t)
            && match range {
                Some((lo, hi)) => t >= lo && t < hi,
                None => t == function || !is_start(t),
            }
    };
    while let Some(addr) = stack.pop() {
        let Some(ins) = map.get(&addr) else { continue };
        if visited.contains(&addr) {
            continue;
        }
        if visited.len() >= limit {
            truncated = true;
            break;
        }
        if visited.len() % 1024 == 0 {
            ctx.check()?;
        }
        visited.insert(addr);
        let next = addr + ins_len(ins);
        if ins.mnemonic == "(bad)" {
            continue;
        }
        match ins.flow {
            Some("return") => {}
            Some("jump") => {
                if let Some(t) = ins.target.filter(|t| follow(*t)) {
                    leaders.insert(t);
                    stack.push(t);
                }
            }
            Some("branch") => {
                if let Some(t) = ins.target.filter(|t| follow(*t)) {
                    leaders.insert(t);
                    stack.push(t);
                }
                leaders.insert(next);
                stack.push(next);
            }
            _ => stack.push(next),
        }
    }

    let addrs: Vec<u64> = visited.iter().copied().collect();
    let mut blocks = Vec::new();
    let mut i = 0;
    while i < addrs.len() {
        let start = addrs[i];
        let mut count = 0;
        let last = loop {
            let ins = map.at(addrs[i]);
            let cur = addrs[i];
            count += 1;
            i += 1;
            let next = cur + ins_len(ins);
            let terminator = matches!(ins.flow, Some("return" | "jump" | "branch")) || ins.mnemonic == "(bad)";
            if terminator || i >= addrs.len() || addrs[i] != next || leaders.contains(&next) {
                break cur;
            }
        };
        let ins = map.at(last);
        let next = last + ins_len(ins);
        let mut successors = Vec::new();
        let mut exits_graph = false;
        let mut edge = |to: u64, kind: &'static str, exits: &mut bool| {
            if visited.contains(&to) {
                successors.push(CfgEdge { to, kind });
            } else {
                *exits = true;
            }
        };
        match ins.flow {
            Some("return") => {}
            Some("jump") => match ins.target {
                Some(t) => edge(t, "jump", &mut exits_graph),
                None => exits_graph = true,
            },
            Some("branch") => {
                match ins.target {
                    Some(t) => edge(t, "taken", &mut exits_graph),
                    None => exits_graph = true,
                }
                edge(next, "fallthrough", &mut exits_graph);
            }
            _ if ins.mnemonic == "(bad)" => exits_graph = true,
            _ => edge(next, "fallthrough", &mut exits_graph),
        }
        blocks.push(BasicBlock { start, end: next, instruction_count: count, successors, exits_graph });
    }
    Ok(CfgResult {
        function,
        blocks,
        truncated: truncated || d.truncated,
        notes: vec!["derived from linear-sweep disassembly; indirect jumps and jump tables are not resolved"],
    })
}

/// Address lookup over a disassembly. Instructions come out of a sweep already ordered by address, so a
/// binary search needs no per-call O(n) hash map; a hash map is built only for unordered input.
struct InsIndex<'a> {
    list: &'a [Instruction],
    map: Option<HashMap<u64, &'a Instruction>>,
}

impl<'a> InsIndex<'a> {
    fn new(list: &'a [Instruction]) -> Self {
        let sorted = list.windows(2).all(|w| w[0].address < w[1].address);
        let map = (!sorted).then(|| list.iter().map(|i| (i.address, i)).collect());
        InsIndex { list, map }
    }
    fn get(&self, a: &u64) -> Option<&'a Instruction> {
        match &self.map {
            Some(m) => m.get(a).copied(),
            None => self.list.binary_search_by_key(a, |i| i.address).ok().map(|i| &self.list[i]),
        }
    }
    fn contains_key(&self, a: &u64) -> bool {
        self.get(a).is_some()
    }
    fn at(&self, a: u64) -> &'a Instruction {
        self.get(&a).expect("address was visited")
    }
}

pub fn cfg_to_dot(r: &CfgResult) -> String {
    let mut out = String::from("digraph cfg {\n  node [shape=box, fontname=\"monospace\"];\n");
    for b in &r.blocks {
        let exit = if b.exits_graph { " (exits)" } else { "" };
        out.push_str(&format!(
            "  \"{:x}\" [label=\"{:#x}\\n{} instr{}\"];\n",
            b.start, b.start, b.instruction_count, exit
        ));
        for e in &b.successors {
            out.push_str(&format!("  \"{:x}\" -> \"{:x}\" [label=\"{}\"];\n", b.start, e.to, e.kind));
        }
    }
    out.push_str("}\n");
    out
}
