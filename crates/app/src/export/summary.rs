//! Summary lines shared by the text and HTML renderings.

use super::hex;
use crate::Analysis;
use serde_json::Value;

fn field<'a>(v: &'a Value, path: &[&str]) -> &'a Value {
    path.iter().fold(v, |v, k| &v[*k])
}

fn show(v: &Value) -> String {
    match v {
        Value::Null => "none".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub(super) fn summary(a: &Analysis, report: &Value) -> Vec<(&'static str, String)> {
    let i = &a.info;
    let mut rows = vec![
        ("Format", format!("{:?}", i.format)),
        ("Architecture", format!("{} ({}-bit)", i.arch.as_str(), i.bits)),
        ("Entry point", i.entry_point.map_or("none".into(), hex)),
        ("Size", format!("{} bytes", a.artifact.size)),
        ("SHA-256", a.artifact.sha256.clone()),
        ("Tool version", show(field(report, &["tool", "version"]))),
        ("Strings", show(field(report, &["strings", "count"]))),
        ("Symbols", show(field(report, &["symbols", "count"]))),
        ("Instructions", show(field(report, &["disassembly", "instruction_count"]))),
        ("Engine", format!("{} {}", show(field(report, &["disassembly", "engine"])), show(field(report, &["disassembly", "engine_version"])))),
        ("Functions", show(field(report, &["functions", "count"]))),
        ("Cross-references", show(field(report, &["functions", "xref_count"]))),
    ];
    let debug = field(report, &["debug"]);
    if !debug.is_null() {
        rows.push(("PDB", format!("{} (guid {}, age {})", show(&debug["pdb_path"]), show(&debug["guid"]), show(&debug["age"]))));
    }
    for part in ["strings", "symbols", "disassembly", "functions"] {
        let limit = field(report, &[part, "limit"]);
        if !limit.is_null() {
            rows.push(("Truncated", format!("{part} output was cut by {}", show(limit))));
        }
    }
    rows
}
