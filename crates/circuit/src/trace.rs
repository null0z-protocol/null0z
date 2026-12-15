//! A record of when cells and bytes pass, for the privacy tests that measure what timing gives away. A node and NLZ
//! Router write it only when built with the feature `privacy-tests` and the environment names a file: it would link a
//! relay's clients to where they go, so it is for a test network of one's own, and no release or server is built with
//! it (audit #157).

use std::fmt::Display;
use std::fs::File;
use std::io::Write;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// Writes the line `microseconds side id direction count` to the file `NLZ_TRACE` names, if it names one. Sides:
/// `link` (id the other end, one cell `in` or `out`), `exit` (id `place/circuit/stream`, bytes `in` from what the
/// stream reaches or `out` to it), and `open` (a stream opened, its destination in place of the direction).
pub fn trace(side: &str, id: impl Display, direction: &str, count: usize) {
    static FILE: OnceLock<Option<Mutex<File>>> = OnceLock::new();
    if !cfg!(feature = "privacy-tests") {
        return;
    }
    let file = FILE.get_or_init(|| {
        let path = std::env::var_os("NLZ_TRACE")?;
        File::options().create(true).append(true).open(path).ok().map(Mutex::new)
    });
    if let Some(file) = file {
        let micros = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_micros());
        let line = format!("{micros} {side} {id} {direction} {count}\n");
        _ = file.lock().unwrap_or_else(PoisonError::into_inner).write_all(line.as_bytes());
    }
}
