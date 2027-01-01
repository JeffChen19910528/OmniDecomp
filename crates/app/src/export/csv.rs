//! CSV rendering with spreadsheet-formula guarding.

use super::{hex, opt_hex, Tables};
use crate::Analysis;

/// A cell that starts with a formula character is prefixed with `'` so spreadsheets treat it as text.
fn csv_cell(raw: &str) -> String {
    let mut s = raw.to_string();
    if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        s.insert(0, '\'');
    }
    if s.contains([',', '"', '\n', '\r']) {
        s = format!("\"{}\"", s.replace('"', "\"\""));
    }
    s
}

pub(super) fn render(a: &Analysis, t: &Tables) -> String {
    let mut out = String::from("kind,name,address,size,detail\n");
    let mut row = |cells: [String; 5]| {
        let line: Vec<String> = cells.iter().map(|c| csv_cell(c)).collect();
        out.push_str(&line.join(","));
        out.push('\n');
    };
    for s in &a.info.sections {
        row([
            "section".into(),
            s.name.clone(),
            hex(s.virtual_address),
            hex(s.virtual_size),
            format!("file_offset={};file_size={}{}", hex(s.file_offset), hex(s.file_size), if s.executable { ";exec" } else { "" }),
        ]);
    }
    for s in t.symbols {
        row(["symbol".into(), s.name.clone(), opt_hex(s.address), String::new(), format!("{};{}", s.kind, s.source)]);
    }
    for f in t.functions {
        row([
            "function".into(),
            f.name.clone().unwrap_or_default(),
            hex(f.address),
            opt_hex(f.size),
            format!("{};{};callers={}", f.source, f.confidence, f.callers),
        ]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_cells_guard_formulas_and_quote_specials() {
        assert_eq!(csv_cell("=1+1"), "'=1+1");
        assert_eq!(csv_cell("@x"), "'@x");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("plain"), "plain");
    }
}
