//! A machine that merges for a miner (`docs/block.md`, "Many machines"):
//! `merger <address to listen on> <directory> [<node's name>]...`.
//!
//! It takes one job at a time over an encrypted link on which each end shows who it is, and answers with the
//! job's part, or with no bytes if the job is not one. Every core and several gigabytes for seconds a job. Its
//! identity is kept in the directory and its name printed: a node told that name with the address takes parts
//! from no other machine. With nodes' names it works for those nodes alone; with none, for whoever reaches it.

#![forbid(unsafe_code)]

use std::io::{self, ErrorKind};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

/// How long a miner has to open the link and send its job.
const SENT: Duration = Duration::from_secs(60);

/// Takes a job from one of `nodes`, or from anyone if there are none, does it and answers; returns the job's
/// size and the answer's.
fn serve(mut stream: TcpStream, me: &keys::Identity, nodes: &[String]) -> io::Result<(usize, usize)> {
    stream.set_read_timeout(Some(SENT))?;
    let (mut seal, mut open, node) = node::met(&mut stream, me, false)?;
    if !nodes.is_empty() && !nodes.contains(&node) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let job = open.receive(&mut stream)?;
    let part = proof::merge::work(&job).unwrap_or_default();
    seal.send(&mut stream, &part)?;
    Ok((job.len(), part.len()))
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [at, dir, nodes @ ..] = &args[..] else {
        eprintln!("usage: merger <address to listen on> <directory> [<node's name>]...");
        return Err(ErrorKind::InvalidInput.into());
    };
    std::fs::create_dir_all(dir)?;
    let me = node::identity(Path::new(dir))?;
    let listener = TcpListener::bind(at)?;
    let name = keys::node_name(me.key()).iter().fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
    let whom = if nodes.is_empty() { "whoever reaches it".into() } else { format!("{} nodes named", nodes.len()) };
    println!("merging at {at} for {whom}; this merger is {name}");
    for stream in listener.incoming().flatten() {
        let time = Instant::now();
        match serve(stream, &me, nodes) {
            Ok((job, 0)) => println!("a job of {job} bytes was not one"),
            Ok((job, part)) => println!("a job of {job} bytes done in {:?}: {part} bytes", time.elapsed()),
            Err(e) => println!("a link failed: {e}"),
        }
    }
    Ok(())
}
