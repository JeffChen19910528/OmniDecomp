//! The combined analysis report.

use omnidecomp_core::{
    Context, Error, Result, StringsResult,
};
use serde_json::{json, Value};
use crate::analysis::{debug_info, Analysis};
use crate::collect::{collect, Collected};
use crate::strings::extract_strings;

/// Name of the limit that cut the output short, or null; lets a reader know which flag to raise.
fn limit_name(truncated: bool, name: &'static str) -> Value {
    if truncated { json!(name) } else { Value::Null }
}

fn unavailable(e: &Error) -> Value {
    json!({ "status": "unavailable", "error": e.code.as_str(), "reason": e.message })
}

pub fn build_report(a: &Analysis, ctx: &Context) -> Result<Value> {
    Ok(build_parts(a, ctx)?.0)
}

/// The report plus the data it was summarized from, for renderings that also list the rows.
pub(crate) fn build_parts(a: &Analysis, ctx: &Context) -> Result<(Value, Collected)> {
    let strings = extract_strings(&a.data, 4, ctx)?;
    let parts = collect(a, ctx)?;
    let report = render(a, ctx, strings, &parts)?;
    Ok((report, parts))
}

fn render(a: &Analysis, ctx: &Context, strings: StringsResult, parts: &Collected) -> Result<Value> {
    let symbols_json = match &parts.symbols {
        Ok(s) => json!({ "status": "ok", "count": s.symbols.len(), "truncated": s.truncated, "limit": limit_name(s.truncated, "max_symbols") }),
        Err(e) => unavailable(e),
    };
    let (disassembly, functions_json) = match &parts.code {
        Ok(code) => {
            let (d, f) = (&code.disassembly, &code.functions);
            (
                json!({
                    "status": "ok",
                    "engine": d.engine,
                    "engine_version": d.engine_version,
                    "instruction_count": d.instructions.len(),
                    "truncated": d.truncated,
                    "limit": limit_name(d.truncated, "max_instructions"),
                }),
                json!({
                    "status": "ok",
                    "count": f.functions.len(),
                    "with_size": f.functions.iter().filter(|x| x.size.is_some()).count(),
                    "xref_count": f.xrefs.len(),
                    "truncated": f.truncated,
                    "limit": limit_name(f.truncated, "max_instructions"),
                }),
            )
        }
        Err(e) => (unavailable(e), unavailable(e)),
    };
    Ok(json!({
        "tool": { "name": "omnidecomp", "version": env!("CARGO_PKG_VERSION") },
        "artifact": a.artifact,
        "info": a.info,
        "strings": {
            "count": strings.strings.len(),
            "truncated": strings.truncated,
            "limit": limit_name(strings.truncated, "max_strings"),
        },
        "debug": debug_info(a, ctx)?,
        "dotnet": omnidecomp_formats::dotnet_info(&a.data, &a.info, ctx)?.map(|d| json!({
            "runtime_version": d.runtime_version,
            "assembly": d.assembly,
            "type_count": d.type_count,
            "method_count": d.method_count,
            "decompilation": "not available: no .NET decompiler engine is installed",
        })),
        "symbols": symbols_json,
        "disassembly": disassembly,
        "functions": functions_json,
    }))
}
