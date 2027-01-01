//! Function-to-function call graph and its DOT rendering.

use omnidecomp_core::{CallEdge, CallGraph, Context, FunctionsResult, Result};
use std::collections::BTreeMap;
use crate::analysis::Analysis;
use crate::functions::functions;

/// Function-to-function call edges. A call is attributed to the nearest function start at or
/// below the call site, because function sizes are unknown.
pub fn call_graph(a: &Analysis, ctx: &Context) -> Result<CallGraph> {
    Ok(call_graph_for(&functions(a, ctx)?))
}

/// Call graph from an already recovered function list.
pub fn call_graph_for(f: &FunctionsResult) -> CallGraph {
    let mut counts: BTreeMap<(u64, u64), usize> = BTreeMap::new();
    for x in f.xrefs.iter().filter(|x| x.kind == "call") {
        let idx = f.functions.partition_point(|n| n.address <= x.from);
        let Some(cand) = idx.checked_sub(1).map(|i| &f.functions[i]) else { continue };
        if cand.size.is_some_and(|sz| x.from >= cand.address + sz) {
            continue; // the exception table says this address is outside the nearest function
        }
        let caller = cand.address;
        if f.functions.binary_search_by_key(&x.to, |n| n.address).is_ok() {
            *counts.entry((caller, x.to)).or_insert(0) += 1;
        }
    }
    CallGraph {
        nodes: f.functions.clone(),
        edges: counts.into_iter().map(|((from, to), count)| CallEdge { from, to, count }).collect(),
        truncated: f.truncated,
        notes: vec![
            "callers are attributed by function size when known, otherwise to the nearest preceding function start",
            "indirect calls are not resolved",
        ],
    }
}

fn dot_escape(s: &str) -> String {
    s.chars().flat_map(|c| if c == '"' || c == '\\' { vec!['\\', c] } else { vec![c] }).collect()
}

pub fn call_graph_to_dot(g: &CallGraph) -> String {
    let mut out = String::from("digraph callgraph {\n  node [shape=box, fontname=\"monospace\"];\n");
    for n in &g.nodes {
        let label = match &n.name {
            Some(name) => format!("{}\\n{:#x}", dot_escape(name), n.address),
            None => format!("{:#x}", n.address),
        };
        out.push_str(&format!("  \"{:x}\" [label=\"{}\"];\n", n.address, label));
    }
    for e in &g.edges {
        let label = if e.count > 1 { format!(" [label=\"x{}\"]", e.count) } else { String::new() };
        out.push_str(&format!("  \"{:x}\" -> \"{:x}\"{};\n", e.from, e.to, label));
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_escape_handles_quotes() {
        assert_eq!(dot_escape("a\"b\\c"), "a\\\"b\\\\c");
    }
}
