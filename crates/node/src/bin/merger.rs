//! A machine that merges for a miner (`docs/block.md`, "Many machines"):
//! `merger <address to listen on> <directory> (<node's name>... | --anyone)`.
//!
//! It takes one job at a time over an encrypted link on which each end shows who it is, and answers with the
//! job's part, or with no bytes if the job is not one. Every core and several gigabytes for seconds a job. Its
//! identity is kept in the directory and its name printed: a node told that name with the address takes parts
//! from no other machine. It works for the nodes named alone, or with `--anyone` for whoever reaches it: a job is
//! bytes from whoever sends it, so serving strangers is a choice made out loud.

#![forbid(unsafe_code)]

use std::io::{self, ErrorKind};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

/// How long a miner has to open the link and send its job.
const SENT: Duration = Duration::from_secs(60);

/// Takes a job from one of `nodes`, or from anyone if `nodes` is `--anyone`, does it and answers; returns the
/// job's size and the answer's.
fn serve(mut stream: TcpStream, me: &keys::Identity, nodes: &[String]) -> io::Result<(usize, usize)> {
    stream.set_read_timeout(Some(SENT))?;
    let (mut seal, mut open, node) = node::met(&mut stream, me, false)?;
    if nodes != ["--anyone"] && !nodes.contains(&node) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let job = open.receive(&mut stream)?;
    let part = proof::merge::work(&job).unwrap_or_default();
    seal.send(&mut stream, &part)?;
    Ok((job.len(), part.len()))
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [at, dir, nodes @ ..] = &args[..] else { return usage() };
    if nodes.is_empty() || nodes.len() > 1 && nodes.iter().any(|node| node == "--anyone") {
        return usage();
    }
    std::fs::create_dir_all(dir)?;
    let me = node::identity(Path::new(dir))?;
    let listener = TcpListener::bind(at)?;
    let name = keys::node_name(me.key()).iter().fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
    let whom = if nodes == ["--anyone"] { "whoever reaches it".into() } else { format!("{} nodes named", nodes.len()) };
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

fn usage<T>() -> io::Result<T> {
    eprintln!("usage: merger <address to listen on> <directory> (<node's name>... | --anyone)");
    Err(ErrorKind::InvalidInput.into())
}
