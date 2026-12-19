//! A record of when packets pass a relay, for the privacy tests that measure what timing gives away
//! (`docs/network.md`, "A private payment waits at each relay"). Built only with the feature `privacy-tests`, and
//! written only when the environment names a file: it would link a relay's clients to where their packets go, so it is
//! for a test network of one's own, and no release or server is built with it.

use std::fmt::Display;
use std::fs::File;
use std::io::Write;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// Writes the line `microseconds side id direction count` to the file `NLZ_TRACE` names, if it names one. The side
/// is `packet`, the id the packet's mark (`mix::Held::mark`), the direction `client` or `in` as it comes, `out` as it
/// is handed on, `told` as its transaction goes to the network; the count its wait in seconds as it comes, else its
/// bytes.
pub(crate) fn trace(side: &str, id: impl Display, direction: &str, count: impl Display) {
    static FILE: OnceLock<Option<Mutex<File>>> = OnceLock::new();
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
