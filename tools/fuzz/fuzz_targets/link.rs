//! The link's first bytes from a stranger (spec: "Network", the encrypted link): the node that accepts reads
//! any bytes and ends with a link or an error.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::{self, Read, Write};

/// A stranger that says `0` and hears nothing.
struct Stranger<'a>(&'a [u8]);

impl Read for Stranger<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Stranger<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fuzz_target!(|bytes: &[u8]| {
    let mut stranger = Stranger(bytes);
    if let Ok((_, mut open)) = link::accept(&mut stranger, [3; 32]) {
        // What follows the handshake is read as sealed messages.
        while open.receive(&mut stranger).is_ok() {}
    }
});
