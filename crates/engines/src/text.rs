//! Instruction text helpers shared by the engines, so their output stays uniform.

/// Mnemonic of bytes that do not decode.
pub(crate) const BAD: &str = "(bad)";

/// Splits formatted assembly into mnemonic and operands at the first space.
pub(crate) fn split_mnemonic(text: &str) -> (String, String) {
    let (mnemonic, operands) = text.split_once(' ').unwrap_or((text, ""));
    (mnemonic.to_string(), operands.to_string())
}

/// Lower-case hex of `b` with one allocation (no per-byte formatting).
pub(crate) fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}
