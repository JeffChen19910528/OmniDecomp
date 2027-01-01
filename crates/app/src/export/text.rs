//! Plain-text rendering.

use super::{hex, summary::summary, Tables};
use crate::Analysis;
use serde_json::Value;
use std::fmt::Write;

pub(super) fn render(a: &Analysis, report: &Value, t: &Tables) -> String {
    let mut out = String::from("OmniDecomp report (static analysis only)\n");
    for (k, v) in summary(a, report) {
        let _ = writeln!(out, "{k:<17}{v}");
    }
    let _ = writeln!(out, "Sections:");
    for s in &a.info.sections {
        let _ = writeln!(out, "  {:<12} va={} vsize={} size={}{}", s.name, hex(s.virtual_address), hex(s.virtual_size), hex(s.file_size), if s.executable { " [exec]" } else { "" });
    }
    let _ = writeln!(out, "Functions ({}):", t.functions.len());
    for f in t.functions {
        let _ = writeln!(out, "  {:016x} size={} {} {}", f.address, f.size.map_or("?".into(), hex), f.source, f.name.as_deref().unwrap_or(""));
    }
    for n in &t.notes {
        let _ = writeln!(out, "note: {n}");
    }
    out
}
