//! Which failures mean "this part is not available for this file" rather than "the whole job failed".
//! Each workflow names its own set; cancellation, timeouts and limits are never in one.

use omnidecomp_core::{Error, ErrorCode, Result};

/// A table in the file cannot be read.
pub(crate) const UNREADABLE: &[ErrorCode] = &[ErrorCode::Malformed, ErrorCode::Truncated];

/// The code cannot be disassembled.
pub(crate) const NO_CODE: &[ErrorCode] = &[ErrorCode::UnsupportedArch, ErrorCode::Malformed];

/// `Ok(Err(e))` when `r` failed with one of `codes` (report it and carry on); `Err` for any other failure.
pub(crate) fn soft<T>(r: Result<T>, codes: &[ErrorCode]) -> Result<std::result::Result<T, Error>> {
    match r {
        Ok(v) => Ok(Ok(v)),
        Err(e) if codes.contains(&e.code) => Ok(Err(e)),
        Err(e) => Err(e),
    }
}
