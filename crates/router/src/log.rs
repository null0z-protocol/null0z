//! Where the client's messages go (`docs/network.md`, section 17, Tor's `Log`): standard error unless the settings
//! say otherwise, from a least severity. No message names a place a stream asks for, as Tor's `SafeLogging` has it.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::sync::{Mutex, OnceLock};

/// How much a message matters, least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// For finding a fault.
    Debug,
    /// What happens, in detail.
    Info,
    /// What a user wants to know: the default.
    Notice,
    /// Something is wrong but the client goes on.
    Warn,
    /// The client stops.
    Err,
}

/// Tor's names for the severities.
#[rustfmt::skip]
const NAMES: [(&str, Severity); 5] = [
    ("debug",  Severity::Debug),
    ("info",   Severity::Info),
    ("notice", Severity::Notice),
    ("warn",   Severity::Warn),
    ("err",    Severity::Err),
];

/// `Log <severity> stderr|stdout|file <path>`.
#[derive(Debug, PartialEq, Eq)]
pub struct Log {
    /// The least severity written.
    pub least: Severity,
    /// Where.
    pub to: To,
}

/// Where a log goes.
#[derive(Debug, PartialEq, Eq)]
pub enum To {
    /// Standard error, the default.
    Stderr,
    /// Standard output.
    Stdout,
    /// A file, appended to.
    File(String),
}

impl Default for Log {
    fn default() -> Self {
        Self { least: Severity::Notice, to: To::Stderr }
    }
}

impl Log {
    /// Reads the value of a `Log` line.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let mut words = text.split_whitespace();
        let word = words.next()?;
        let least = NAMES.iter().find(|(name, _)| *name == word)?.1;
        let to = match (words.next()?, words.next()) {
            ("stderr", None) => To::Stderr,
            ("stdout", None) => To::Stdout,
            ("file", Some(path)) => To::File(path.to_string()),
            _ => return None,
        };
        words.next().is_none().then_some(Self { least, to })
    }
}

/// The open place messages go, once `open` has run.
static SINK: OnceLock<(Severity, Mutex<Box<dyn Write + Send>>)> = OnceLock::new();

/// Sends every later message where `log` says.
///
/// # Errors
/// If the file cannot be opened for appending.
pub fn open(log: &Log) -> io::Result<()> {
    let sink: Box<dyn Write + Send> = match &log.to {
        To::Stderr => Box::new(io::stderr()),
        To::Stdout => Box::new(io::stdout()),
        To::File(path) => Box::new(OpenOptions::new().create(true).append(true).open(path)?),
    };
    _ = SINK.set((log.least, Mutex::new(sink)));
    Ok(())
}

/// Writes `text` at `severity`, if the log takes it; to standard error at notice and above before `open`.
pub fn say(severity: Severity, text: &str) {
    let name = NAMES.iter().find(|(_, each)| *each == severity).map_or("", |(name, _)| *name);
    match SINK.get() {
        Some((least, sink)) if severity >= *least => {
            let mut sink = sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            _ = writeln!(sink, "nlz-router [{name}] {text}").and_then(|()| sink.flush());
        }
        None if severity >= Severity::Notice => eprintln!("nlz-router [{name}] {text}"),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_line_reads_as_tors() {
        assert_eq!(Log::read("warn stderr"), Some(Log { least: Severity::Warn, to: To::Stderr }));
        assert_eq!(Log::read("info stdout"), Some(Log { least: Severity::Info, to: To::Stdout }));
        assert_eq!(
            Log::read("notice file /var/log/nlz-router.log"),
            Some(Log { least: Severity::Notice, to: To::File("/var/log/nlz-router.log".into()) })
        );
        for bad in ["loud stderr", "notice", "notice file", "notice syslog", "notice stderr more"] {
            assert_eq!(Log::read(bad), None, "{bad}");
        }
    }
}
