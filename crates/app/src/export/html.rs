//! Self-contained HTML rendering: everything from the file is escaped and scripts are forbidden by CSP.

use super::{hex, opt_hex, summary::summary, Tables};
use crate::Analysis;
use serde_json::Value;
use std::fmt::Write;

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub(super) fn render(a: &Analysis, report: &Value, t: &Tables) -> String {
    let mut o = String::from(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <title>OmniDecomp report</title>\n\
         <style>body{font:14px system-ui,sans-serif;margin:2em;color:#222}table{border-collapse:collapse;margin:1em 0}\
         td,th{border:1px solid #ccc;padding:3px 8px;text-align:left}code{font-family:ui-monospace,monospace}</style>\n\
         </head><body>\n<h1>OmniDecomp report</h1>\n<p>Static analysis only; disassembly is not decompilation.</p>\n<table>\n",
    );
    for (k, v) in summary(a, report) {
        let _ = writeln!(o, "<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(&v));
    }
    o.push_str("</table>\n<h2>Sections</h2>\n<table><tr><th>Name</th><th>VA</th><th>VSize</th><th>File offset</th><th>File size</th><th>Exec</th></tr>\n");
    for s in &a.info.sections {
        let _ = writeln!(
            o,
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&s.name), hex(s.virtual_address), hex(s.virtual_size), hex(s.file_offset), hex(s.file_size), if s.executable { "yes" } else { "" }
        );
    }
    let _ = writeln!(o, "</table>\n<h2>Functions ({})</h2>\n<table><tr><th>Address</th><th>Name</th><th>Size</th><th>Source</th><th>Confidence</th><th>Callers</th></tr>", t.functions.len());
    for f in t.functions {
        let _ = writeln!(
            o,
            "<tr><td><code>{:016x}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            f.address, esc(f.name.as_deref().unwrap_or("")), opt_hex(f.size), f.source, f.confidence, f.callers
        );
    }
    let _ = writeln!(o, "</table>\n<h2>Symbols ({})</h2>\n<table><tr><th>Name</th><th>Address</th><th>Kind</th><th>Source</th></tr>", t.symbols.len());
    for s in t.symbols {
        let _ = writeln!(o, "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>", esc(&s.name), opt_hex(s.address), s.kind, s.source);
    }
    o.push_str("</table>\n");
    for n in &t.notes {
        let _ = writeln!(o, "<p>Note: {}</p>", esc(n));
    }
    o.push_str("</body></html>\n");
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escaping() {
        assert_eq!(esc("<a href=\"x\">&'"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
    }
}
