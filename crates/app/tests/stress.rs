//! Stress / scaling timings. Run: `cargo test --release -p omnidecomp-app --test stress -- --nocapture --ignored`.
use omnidecomp_app::{Analysis, DisasmOptions};
use omnidecomp_core::{Context, InputArtifact, Limits};
use omnidecomp_testsamples as t;
use std::time::{Duration, Instant};

fn ctx() -> Context {
    Context::new(Limits { timeout: Duration::from_secs(600), max_instructions: u64::MAX as _, ..Limits::default() })
}

fn run(name: &str, data: Vec<u8>) {
    let c = ctx();
    let tm = Instant::now();
    let info = omnidecomp_formats::parse(&data, &c).unwrap();
    let a = Analysis { artifact: InputArtifact { size: data.len() as u64, sha256: String::new() }, info, data };
    let p = tm.elapsed();
    let tm = Instant::now();
    let _ = omnidecomp_app::symbols(&a, &c);
    let sy = tm.elapsed();
    let tm = Instant::now();
    let _ = omnidecomp_app::extract_strings(&a.data, 4, &c);
    let st = tm.elapsed();
    let tm = Instant::now();
    let opts = DisasmOptions { engine: "auto", arch: None, section: None, max_instructions: usize::MAX };
    let d = omnidecomp_app::disassemble(&a, &opts, &c);
    let di = tm.elapsed();
    let tm = Instant::now();
    let f = omnidecomp_app::functions(&a, &c);
    let fu = tm.elapsed();
    let nf = f.as_ref().map(|f| f.functions.len()).unwrap_or(0);
    let tm = Instant::now();
    let cg = f.as_ref().map(|f| omnidecomp_app::call_graph_for(f).edges.len()).unwrap_or(0);
    let cgt = tm.elapsed();
    let tm = Instant::now();
    if let Ok(f) = &f { if let Some(x) = f.functions.first() { let _ = omnidecomp_app::cfg(&a, x.address, &c); } }
    let cf = tm.elapsed();
    println!("{name:<22} parse {p:?} sym {sy:?} str {st:?} disasm {di:?}(ok={}) funcs {fu:?}(n={nf}) cg {cgt:?}(e={cg}) cfg {cf:?}", d.is_ok());
}

#[test]
#[ignore]
fn scaling() {
    for mb in [1usize, 4, 16] {
        let n = mb * 1024 * 1024;
        run(&format!("nop {mb}MB"), t::elf64_large(&[0x90], n));
        run(&format!("calls {mb}MB"), t::elf64_large(&[0xE8, 0, 0, 0, 0, 0xC3, 0x74, 0x02, 0xEB, 0xFE], n));
        run(&format!("ascii {mb}MB"), t::elf64_large(b"hello world string\0", n));
    }
}
