//! Report export: JSON, text, CSV and HTML renderings of one analysis.
//! Names and paths come from untrusted files, so CSV cells are guarded against spreadsheet formulas
//! and HTML output is fully escaped and carries a CSP that forbids scripts.
//!
//! This file gathers the data once; each format has its own renderer module that only formats it.

mod csv;
mod html;
mod summary;
mod text;

use crate::collect::Collected;
use crate::report::build_parts;
use crate::Analysis;
use omnidecomp_core::{Context, FunctionInfo, Result, Symbol};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Text,
    Csv,
    Html,
}

impl ExportFormat {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "json" => Some(Self::Json),
            "text" => Some(Self::Text),
            "csv" => Some(Self::Csv),
            "html" => Some(Self::Html),
            _ => None,
        }
    }
}

/// Rows of the detail tables. A malformed or unsupported part becomes a note, never guessed rows.
struct Tables<'a> {
    symbols: &'a [Symbol],
    functions: &'a [FunctionInfo],
    notes: Vec<String>,
}

impl<'a> Tables<'a> {
    fn new(parts: &'a Collected) -> Self {
        let mut t = Tables { symbols: &[], functions: &[], notes: Vec::new() };
        match &parts.symbols {
            Ok(s) => t.symbols = &s.symbols,
            Err(e) => t.notes.push(format!("symbols unavailable: {}", e.message)),
        }
        match &parts.code {
            Ok(c) => t.functions = &c.functions.functions,
            Err(e) => t.notes.push(format!("functions unavailable: {}", e.message)),
        }
        t
    }
}

pub fn export_report(a: &Analysis, ctx: &Context, format: ExportFormat) -> Result<String> {
    let (report, parts) = build_parts(a, ctx)?;
    let t = Tables::new(&parts);
    Ok(match format {
        ExportFormat::Json => serde_json::to_string_pretty(&report).unwrap_or_default(),
        ExportFormat::Text => text::render(a, &report, &t),
        ExportFormat::Csv => csv::render(a, &t),
        ExportFormat::Html => html::render(a, &report, &t),
    })
}

fn hex(v: u64) -> String {
    format!("{v:#x}")
}

fn opt_hex(v: Option<u64>) -> String {
    v.map(hex).unwrap_or_default()
}
