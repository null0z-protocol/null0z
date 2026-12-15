//! What a program on this machine asks NLZ Router's proxy (`docs/network.md`, section 19): any bytes give a place
//! asked for or are refused, as SOCKS5 and as an HTTP `CONNECT`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::{self, Read, Write};

/// A program that says the bytes and hears nothing.
struct Program<'a>(&'a [u8]);

impl Read for Program<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Program<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fuzz_target!(|bytes: &[u8]| {
    let _ = router::socks::asked(&mut Program(bytes));
    let _ = router::socks::tunnel(&mut Program(bytes));
});
