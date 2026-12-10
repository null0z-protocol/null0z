//! A machine that merges for a miner (`docs/block.md`, "Many machines"): `merger <address to listen on>`.
//!
//! It takes one job at a time: four bytes of length and the job, and answers the same way with the job's part,
//! or with no bytes if the job is not one. Every core and several gigabytes for seconds a job. Whoever reaches
//! the address can make it work, and the link is in the clear, so it listens on a network of the miner's own.

#![forbid(unsafe_code)]

use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// The longest job taken: two parts of half a megabyte and what they carry, with room.
const JOB: u32 = 1 << 26;
/// How long a miner has to send its job.
const SENT: Duration = Duration::from_secs(60);

/// Takes a job from the link, does it and answers; returns the job's size and the answer's.
fn serve(mut link: TcpStream) -> io::Result<(usize, usize)> {
    link.set_read_timeout(Some(SENT))?;
    let mut len = [0; 4];
    link.read_exact(&mut len)?;
    let len = Some(u32::from_le_bytes(len)).filter(|len| *len <= JOB).ok_or(ErrorKind::InvalidData)?;
    let mut job = vec![0; len as usize];
    link.read_exact(&mut job)?;
    let part = proof::merge::work(&job).unwrap_or_default();
    let len = u32::try_from(part.len()).map_err(|_| ErrorKind::InvalidData)?;
    link.write_all(&[&len.to_le_bytes()[..], &part].concat())?;
    Ok((job.len(), part.len()))
}

fn main() -> io::Result<()> {
    let Some(at) = std::env::args().nth(1) else {
        eprintln!("usage: merger <address to listen on>");
        return Err(ErrorKind::InvalidInput.into());
    };
    let listener = TcpListener::bind(&at)?;
    println!("merging for whoever reaches {at}");
    for link in listener.incoming().flatten() {
        let time = Instant::now();
        match serve(link) {
            Ok((job, 0)) => println!("a job of {job} bytes was not one"),
            Ok((job, part)) => println!("a job of {job} bytes done in {:?}: {part} bytes", time.elapsed()),
            Err(e) => println!("a link failed: {e}"),
        }
    }
    Ok(())
}
