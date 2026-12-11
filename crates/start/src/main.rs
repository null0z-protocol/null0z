//! The program a person starts with one click (spec: "Wallets", "Network"). It runs the `node` and `wallet`
//! programs beside it: makes a wallet the first time, starts a node that mines to it on one thread and prints
//! its log here, and takes a letter for each thing to do.
//!
//! `start [directory [port]]`: all it keeps is in the directory, `data` where it is started unless one is named,
//! and the node listens on the port, 18444 unless one is named, so two networks' programs run side by side: `words` (the 24 words sealed under a passphrase the
//! person chooses; a file from before that holds them as plain text until `l` seals it, and whoever reads such a file
//! has the coins), `address`, `store`, `chain`, and `peers` if the person wrote one: the addresses of other computers'
//! nodes to join, one a line. Closing the window stops the node.

use std::env::current_exe;
use std::fs;
use std::io::{self, BufRead, Error, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

/// Windows' `BELOW_NORMAL_PRIORITY_CLASS`.
#[cfg(windows)]
const BELOW_NORMAL: u32 = 0x4000;
/// How long the node is given to start listening.
const START: Duration = Duration::from_secs(2);

/// What may be typed.
const HELP: &str = "Null0z. Type a letter and Enter: b balance, a my address, p pay, s sent, r received, l lock the words with a passphrase, q stop and close";

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (data, port) = (args.next().unwrap_or_else(|| "data".to_owned()), args.next());
    let (data, port) = (Path::new(&data), port.as_deref().unwrap_or("18444"));
    // The node listens on every network the computer is on, so other computers can join.
    let (node_at, listen) = (&*format!("127.0.0.1:{port}"), &*format!("0.0.0.0:{port}"));
    let (words, address) = (data.join("words"), data.join("address"));
    // The passphrase, once typed, for as long as the window is open.
    let mut passphrase = None;
    if !words.exists() {
        fs::create_dir_all(data)?;
        let new = wallet(&["new"], None)?;
        println!("A new wallet. Write these 24 words down and keep them: nothing else recovers the coins.\n{new}");
        let chosen = chosen()?;
        fs::write(&words, wallet(&["lock"], Some(format!("{chosen}\n{new}")))?)?;
        passphrase = Some(chosen);
    }
    if !address.exists() {
        fs::write(&address, wallet(&["address", "0"], Some(given(&words, &mut passphrase)?))?)?;
    }
    // The file `peers` names other computers' nodes to join, one a line.
    let peers = fs::read_to_string(data.join("peers")).unwrap_or_default();
    let mut node = beside("node")?;
    // Mining takes the processor time nothing else wants: the computer stays as quick as it was.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut node, BELOW_NORMAL);
    let mut node = node
        .args([&*data.join("chain").to_string_lossy(), listen, "--mine", &*address.to_string_lossy()])
        .args(peers.split_whitespace())
        .spawn()?;
    sleep(START);
    let (store, to) =
        (data.join("store").to_string_lossy().into_owned(), data.join("to").to_string_lossy().into_owned());
    println!("{HELP}");
    loop {
        let shown = match &*asked("")? {
            "b" => wallet(&["balance", &store, node_at], Some(given(&words, &mut passphrase)?)),
            "a" => fs::read_to_string(&address).map(|text| format!("{text}it is in the file {}", address.display())),
            "p" => {
                let their = asked("their address, or the file it is in: ")?;
                let to = if Path::new(&their).is_file() { &their } else { fs::write(&to, &their).map(|()| &to)? };
                let (amount, memo) = (asked("NLZ to pay: ")?, asked("a note to them, or nothing: ")?);
                println!("proving, about ten seconds");
                wallet(&["pay", &store, node_at, to, &amount, &memo], Some(given(&words, &mut passphrase)?))
            }
            "s" => wallet(&["sent", &store, node_at], Some(given(&words, &mut passphrase)?)),
            "r" => wallet(&["received", &store, node_at], Some(given(&words, &mut passphrase)?)),
            "l" if sealed(&fs::read_to_string(&words)?) => Ok("the words are sealed already".to_owned()),
            "l" => {
                let (plain, chosen) = (fs::read_to_string(&words)?, chosen()?);
                // By way of a second file, so that a crash leaves the words. The plain text may still lie in
                // the disk's unused space: a disk that held it is best treated as having held the coins.
                let beside = words.with_extension("new");
                fs::write(&beside, wallet(&["lock"], Some(format!("{chosen}\n{plain}")))?)?;
                fs::rename(&beside, &words).map(|()| "the words are sealed: the passphrase opens them".to_owned())
            }
            "q" => break,
            _ => Ok(HELP.to_owned()),
        };
        // A command that fails says why and the menu comes back: a mistyped amount must not stop the node.
        if shown.is_err() {
            // A wrong passphrase is asked for again.
            passphrase = None;
        }
        println!("{}", shown.unwrap_or_else(|e| format!("that did not work: {e}")).trim_end());
    }
    node.kill()
}

/// The program of that name in the directory this one is in.
fn beside(name: &str) -> io::Result<Command> {
    Ok(Command::new(current_exe()?.with_file_name(name).with_extension(std::env::consts::EXE_EXTENSION)))
}

/// Whether the words file's `text` is the sealed kind: one run of letters and digits, not words apart.
fn sealed(text: &str) -> bool {
    !text.trim().contains(char::is_whitespace)
}

/// A passphrase the person chooses. It shows as it is typed.
fn chosen() -> io::Result<String> {
    loop {
        let typed = asked("choose a passphrase to seal the words on this computer (it shows as you type): ")?;
        if !typed.is_empty() {
            return Ok(typed);
        }
    }
}

/// What a wallet command is given to read: the words file, after the passphrase if the file is sealed, which
/// is asked for the first time.
fn given(words: &Path, passphrase: &mut Option<String>) -> io::Result<String> {
    let text = fs::read_to_string(words)?;
    if !sealed(&text) {
        return Ok(text);
    }
    if passphrase.is_none() {
        *passphrase = Some(asked("passphrase (it shows as you type): ")?);
    }
    Ok(format!("{}\n{text}", passphrase.as_deref().unwrap_or_default()))
}

/// What the wallet program prints for these arguments, given `input` to read if it needs the words.
fn wallet(args: &[&str], input: Option<String>) -> io::Result<String> {
    let piped = if input.is_some() { Stdio::piped() } else { Stdio::null() };
    let mut child = beside("wallet")?.args(args).stdin(piped).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    if let (Some(input), Some(mut to)) = (input, child.stdin.take()) {
        to.write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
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
