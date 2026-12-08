//! The program a person starts with one click (spec: "Wallets", "Network"). It runs the `node` and `wallet`
//! programs beside it: makes a wallet the first time, starts a node that mines to it on one thread and prints
//! its log here, and takes a letter for each thing to do.
//!
//! All it keeps is in the directory `data` where it is started: `words` (the 24 words, as plain text: whoever
//! reads that file has the coins), `address`, `store`, `chain`, and `peers` if the person wrote one: the
//! addresses of other computers' nodes to join, one a line. Closing
//! the window stops the node.

use std::env::current_exe;
use std::fs::{self, File};
use std::io::{self, BufRead, Error, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

/// Windows' `BELOW_NORMAL_PRIORITY_CLASS`.
#[cfg(windows)]
const BELOW_NORMAL: u32 = 0x4000;
/// Where the wallet finds the node.
const NODE: &str = "127.0.0.1:18444";
/// Where the node listens: on every network the computer is on, so other computers can join.
const LISTEN: &str = "0.0.0.0:18444";
/// How long the node is given to start listening.
const START: Duration = Duration::from_secs(2);

/// What may be typed.
const HELP: &str = "type a letter and Enter: b balance, a my address, p pay, s sent, r received, q stop and close";

fn main() -> io::Result<()> {
    let data = Path::new("data");
    let (words, address) = (data.join("words"), data.join("address"));
    if !words.exists() {
        fs::create_dir_all(data)?;
        fs::write(&words, wallet(&["new"], None)?)?;
        println!(
            "A new wallet. Its 24 words are in {}: keep a copy, nothing else recovers the coins.",
            words.display()
        );
    }
    fs::write(&address, wallet(&["address", "0"], Some(&words))?)?;
    // The file `peers` names other computers' nodes to join, one a line.
    let peers = fs::read_to_string(data.join("peers")).unwrap_or_default();
    let mut node = beside("node")?;
    // Mining takes the processor time nothing else wants: the computer stays as quick as it was.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut node, BELOW_NORMAL);
    let mut node = node
        .args([&*data.join("chain").to_string_lossy(), LISTEN, "--mine", &*address.to_string_lossy()])
        .args(peers.split_whitespace())
        .spawn()?;
    sleep(START);
    let (store, to) =
        (data.join("store").to_string_lossy().into_owned(), data.join("to").to_string_lossy().into_owned());
    println!("{HELP}");
    loop {
        let shown = match &*asked("")? {
            "b" => wallet(&["balance", &store, NODE], Some(&words)),
            "a" => fs::read_to_string(&address).map(|text| format!("{text}it is in the file {}", address.display())),
            "p" => {
                let their = asked("their address, or the file it is in: ")?;
                let to = if Path::new(&their).is_file() { &their } else { fs::write(&to, &their).map(|()| &to)? };
                let (amount, memo) = (asked("coins to pay: ")?, asked("a note to them, or nothing: ")?);
                println!("proving, about ten seconds");
                wallet(&["pay", &store, NODE, to, &amount, &memo], Some(&words))
            }
            "s" => wallet(&["sent", &store, NODE], Some(&words)),
            "r" => wallet(&["received", &store, NODE], Some(&words)),
            "q" => break,
            _ => Ok(HELP.to_owned()),
        };
        // A command that fails says why and the menu comes back: a mistyped amount must not stop the node.
        println!("{}", shown.unwrap_or_else(|e| format!("that did not work: {e}")).trim_end());
    }
    node.kill()
}

/// The program of that name in the directory this one is in.
fn beside(name: &str) -> io::Result<Command> {
    Ok(Command::new(current_exe()?.with_file_name(name).with_extension(std::env::consts::EXE_EXTENSION)))
}

/// What the wallet program prints for these arguments, given the words in the file if it needs them.
fn wallet(args: &[&str], words: Option<&Path>) -> io::Result<String> {
    let input = words.map_or(Ok(Stdio::null()), |words| File::open(words).map(Stdio::from))?;
    let out = beside("wallet")?.args(args).stdin(input).stderr(Stdio::piped()).output()?;
    if out.status.success() {
        return String::from_utf8(out.stdout).map_err(Error::other);
    }
    Err(Error::other(String::from_utf8_lossy(&out.stderr).into_owned()))
}

/// The line typed in answer to a question; the answer that stops when there is no more input.
fn asked(question: &str) -> io::Result<String> {
    print!("{question}");
    io::stdout().flush()?;
    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line)?;
    Ok(if read == 0 { "q".to_owned() } else { line.trim().to_owned() })
}
