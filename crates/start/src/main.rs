//! The program a person starts with one click (spec: "Wallets", "Network"). It runs the `node` and `wallet`
//! programs beside it: makes a wallet the first time, starts a node that mines to it on one thread, its log in
//! a window of its own, and takes a letter for each thing to do.
//!
//! `start [directory [port [role]]]`, the role one of `wallet` (the menu alone, reading the chain from the first
//! node in `peers`, through relays once it knows them), `miner` (a node that mines, in this window, no menu) and
//! `node` (a node that does not mine, a relay if the file `relay` holds the place others reach it at); with none,
//! all three. All it keeps is in the directory, `data` where it is started unless one is named,
//! and the node listens on the port, 18444 unless one is named, so two networks' programs run side by side: `words` (the 24 words sealed under a passphrase the
//! person chooses; a file from before that holds them as plain text until `l` seals it, and whoever reads such a file
//! has the coins), `address`, `store`, `chain`, and `peers` if the person wrote one: the addresses of other computers'
//! nodes to join, one a line, and `fast` if the person made one: then the node mines in RandomX's fast mode, with
//! 2 GB more memory and several times the speed; `threads`, a number, for that many mining threads (one if there is
//! none); `listed` to let the network pass this computer's address on. `q` stops the node.

use std::env::current_exe;
use std::fs;
use std::io::{self, BufRead, Error, IsTerminal, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread::sleep;
use std::time::Duration;

/// Windows' `BELOW_NORMAL_PRIORITY_CLASS`: mining takes only the time nothing else wants.
#[cfg(windows)]
const BELOW: u32 = 0x4000;
/// Windows' `CREATE_NEW_CONSOLE`: the node in a window of its own.
#[cfg(windows)]
const APART: u32 = 0x10;
/// How long the node is given to start listening.
const START: Duration = Duration::from_secs(2);

/// Where the node's log is read.
const LOG: &str = if cfg!(windows) { "the other window" } else { "the file node.log beside the wallet's files" };
/// What may be typed.
#[rustfmt::skip]
const HELP: &str = "  balance      what the wallet holds, private and public
  address      where others pay this wallet privately
  pay          send NLZ privately to an address
  transparent  this wallet's public address, for payments in the open
  unshield     send NLZ in the open to a public address
  hide         shield: move the public coins into private notes
  sent         payments made
  received     payments received
  lock         seal the words with a passphrase
  quit         stop the node and close
A word or its first letter, then Enter; anything else shows this list.";

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (data, port, role) = (args.next().unwrap_or_else(|| "data".to_owned()), args.next(), args.next());
    let (data, port, role) = (Path::new(&data), port.as_deref().unwrap_or("18444"), role.unwrap_or_default());
    if !["", "wallet", "miner", "node"].contains(&&*role) {
        return Err(Error::other("the role is wallet, miner or node, or none for all three"));
    }
    made_private(data)?;
    // The file `peers` names other computers' nodes to join, one a line.
    let peers = fs::read_to_string(data.join("peers")).unwrap_or_default();
    // The node listens on every network the computer is on, so other computers can join.
    let listen = &*format!("0.0.0.0:{port}");
    let (words, address, chain) = (data.join("words"), data.join("address"), data.join("chain"));
    let (chain, peers) = (&*chain.to_string_lossy(), peers.split_whitespace());
    // A computer at home keeps its address to itself unless the file `listed` says it is to be found
    // (2026-12-13, provisional): the network learns no place of it, and a relay is listed by its notice anyway.
    let unlisted = (!data.join("listed").exists()).then_some("--unlisted");
    if role == "node" {
        let relay = fs::read_to_string(data.join("relay")).unwrap_or_default();
        let relay = relay.split_whitespace().take(1).flat_map(|place| ["--relay", place]);
        let unlisted = unlisted.filter(|_| relay.clone().next().is_none());
        return beside("node")?.args([chain, listen]).args(unlisted).args(relay).args(peers).status().map(drop);
    }
    // The passphrase, once typed, for as long as the window is open.
    let mut passphrase = None;
    if role == "miner" && !address.exists() && missing(&words) {
        println!("Mining pays to a wallet's address: on the wallet, type a, and paste the address here.");
        fs::write(&address, asked("address: ")?)?;
    }
    if missing(&words) && role != "miner" {
        let new = wallet(&["new"], None)?;
        println!("A new wallet. Write these 24 words down and keep them: nothing else recovers the coins.\n{new}");
        let chosen = chosen()?;
        write_private(&words, &wallet(&["lock"], Some(format!("{chosen}\n{new}")))?)?;
        wipe(new);
        passphrase = Some(chosen);
    }
    if !address.exists() {
        fs::write(&address, wallet(&["address", "0"], Some(given(&words, &mut passphrase)?))?)?;
    }
    // RandomX's fast mode, 2 GB more and several times the speed, if the file `fast` is in the directory.
    let fast = data.join("fast").exists().then_some("--fast");
    // Mining threads, from the file `threads` if the person made one (a number); one otherwise.
    let threads = fs::read_to_string(data.join("threads")).ok().and_then(|n| n.trim().parse::<u16>().ok());
    let threads = threads.filter(|&n| n > 1).map(|n| n.to_string());
    let to = address.to_string_lossy();
    let mine = ["--mine", &*to].into_iter().chain(threads.iter().flat_map(|n| ["--threads", n.as_str()])).chain(fast);
    if role == "miner" {
        let mut node = beside("node")?;
        // Mining takes the processor time nothing else wants: the computer stays as quick as it was.
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut node, BELOW);
        return node.args([chain, listen]).args(unlisted).args(mine.clone()).args(peers).status().map(drop);
    }
    // A wallet alone reads the chain from the first node named, through relays once it knows them; with its own
    // node, from that. A node named with its name, `<address>=<name>`, must show it is that node (audit #56).
    let node_at = if role == "wallet" {
        let first = peers.clone().next().ok_or_else(|| Error::other("no node to read from: name one in peers"))?;
        first.to_owned()
    } else {
        format!("127.0.0.1:{port}")
    };
    let node_at = &*node_at;
    let mut node = None;
    if role.is_empty() {
        let mut command = beside("node")?;
        // The node's log has a window of its own, or a file where there are no windows, so nothing it says breaks
        // into what is typed.
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, BELOW | APART);
        #[cfg(not(windows))]
        command.stdout(fs::File::create(data.join("node.log"))?);
        node = Some(command.args([chain, listen]).args(unlisted).args(mine).args(peers).spawn()?);
        sleep(START);
    }
    if node.is_some() {
        println!("The node and its miner run apart: their log is in {LOG}.");
    } else {
        println!("Reading the chain from {node_at}.");
    }
    menu(data, &words, &address, node_at, passphrase)?;
    node.map_or(Ok(()), |mut node| node.kill())
}

/// The wallet's menu, until `quit`: each word runs the wallet program on the store in `data` and the node at
/// `node_at`.
fn menu(data: &Path, words: &Path, address: &Path, node_at: &str, mut passphrase: Option<String>) -> io::Result<()> {
    let (store, to) =
        (data.join("store").to_string_lossy().into_owned(), data.join("to").to_string_lossy().into_owned());
    let (cyan, red, off) =
        if io::stdout().is_terminal() { ("\x1b[1;36m", "\x1b[31m", "\x1b[0m") } else { ("", "", "") };
    if io::stdout().is_terminal() {
        // The window's name.
        print!("\x1b]0;Null0z wallet\x07");
    }
    if io::stdout().is_terminal() {
        logo("wallet");
    }
    println!("\n{HELP}");
    loop {
        let typed = asked(&format!("\n{cyan}[wallet]:{off} "))?.to_lowercase();
        // A word or its first letter.
        let command =
            ["balance", "address", "pay", "transparent", "unshield", "hide", "sent", "received", "lock", "quit"]
                .into_iter()
                .find(|word| !typed.is_empty() && (typed == *word || typed == word[..1]));
        let shown = match command.map_or("", |word| &word[..1]) {
            "b" => wallet(&["balance", &store, node_at], Some(given(words, &mut passphrase)?)),
            "a" => fs::read_to_string(address).map(|text| format!("{text}it is in the file {}", address.display())),
            "p" => {
                let their = asked("their address, or the file it is in: ")?;
                let to = if Path::new(&their).is_file() { &their } else { fs::write(&to, &their).map(|()| &to)? };
                let (amount, memo) = (asked("NLZ to pay: ")?, asked("a note to them, or nothing: ")?);
                let words = given(words, &mut passphrase)?;
                proving(|| wallet(&["pay", &store, node_at, to, &amount, &memo], Some(words)))
            }
            "t" => wallet(&["public-address", "0"], Some(given(words, &mut passphrase)?)),
            "u" => {
                let their = asked("their public address, or the file it is in: ")?;
                let to = if Path::new(&their).is_file() { &their } else { fs::write(&to, &their).map(|()| &to)? };
                let amount = asked("NLZ to pay in the open: ")?;
                let words = given(words, &mut passphrase)?;
                proving(|| wallet(&["unshield", &store, node_at, to, &amount], Some(words)))
            }
            "h" => {
                let words = given(words, &mut passphrase)?;
                proving(|| wallet(&["shield", &store, node_at], Some(words)))
            }
            "s" => wallet(&["sent", &store, node_at], Some(given(words, &mut passphrase)?)),
            "r" => wallet(&["received", &store, node_at], Some(given(words, &mut passphrase)?)),
            "l" if sealed(&fs::read_to_string(words)?) => Ok("the words are sealed already".to_owned()),
            "l" => {
                let (plain, chosen) = (fs::read_to_string(words)?, chosen()?);
                // The plain text may still lie in the disk's unused space: a disk that held it is best treated
                // as having held the coins.
                write_private(words, &wallet(&["lock"], Some(format!("{chosen}\n{plain}")))?)?;
                wipe(plain);
                wipe(chosen);
                Ok("the words are sealed: the passphrase opens them".to_owned())
            }
            "q" => break,
            _ => Ok(HELP.to_owned()),
        };
        // A command that fails says why and the menu comes back: a mistyped amount must not stop the node.
        if shown.is_err() {
            // A wrong passphrase is asked for again.
            if let Some(old) = passphrase.take() {
                wipe(old);
            }
        }
        println!("{}", shown.unwrap_or_else(|e| format!("{red}that did not work: {e}{off}")).trim_end());
    }
    if let Some(old) = passphrase {
        wipe(old);
    }
    Ok(())
}

/// Overwrites `text`'s bytes before they are freed (audit #25): the passphrase and the words are not left in
/// freed memory. Copies made on the way (the terminal's, the pipe's) are beyond reach.
fn wipe(text: String) {
    let mut bytes = text.into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

/// The program of that name in the directory this one is in.
fn beside(name: &str) -> io::Result<Command> {
    Ok(Command::new(current_exe()?.with_file_name(name).with_extension(std::env::consts::EXE_EXTENSION)))
}

/// Whether the words file's `text` is the sealed kind: one run of letters and digits, not words apart.
fn sealed(text: &str) -> bool {
    !text.trim().contains(char::is_whitespace)
}

/// A passphrase the person chooses, typed twice the same and at least `LEAST` characters (audit #59): a typing
/// error in the one passphrase that opens the words would lock the person out.
fn chosen() -> io::Result<String> {
    loop {
        let typed = secret("choose a passphrase to seal the words on this computer: ")?;
        if typed.chars().count() < LEAST {
            println!("at least {LEAST} characters");
        } else if secret("the same again: ")? == typed {
            return Ok(typed);
        } else {
            println!("the two differ: once more");
        }
    }
}

/// The fewest characters a passphrase has. Provisional.
const LEAST: usize = 8;

/// Whether the words file is not there or is empty, as a crash during its first write left it before.
fn missing(words: &Path) -> bool {
    fs::metadata(words).map_or(true, |file| file.len() == 0)
}

/// Writes `text` to `file` by way of a second file and a rename, so a crash leaves the old file or the new whole
/// (audit #60), readable by its owner alone where the system has such permissions (audit #58).
fn write_private(file: &Path, text: &str) -> io::Result<()> {
    let beside = file.with_extension("new");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut out = options.open(&beside)?;
    out.write_all(text.as_bytes())?;
    out.sync_all()?;
    fs::rename(&beside, file)
}

/// Makes the directory `data` if it is not there, readable by its owner alone where the system has such
/// permissions (audit #58): it holds the words and the node's identity.
fn made_private(data: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(data)
}

/// What a wallet command is given to read: the words file, after the passphrase if the file is sealed, which
/// is asked for the first time.
fn given(words: &Path, passphrase: &mut Option<String>) -> io::Result<String> {
    let text = fs::read_to_string(words)?;
    if !sealed(&text) {
        return Ok(text);
    }
    if passphrase.is_none() {
        *passphrase = Some(secret("passphrase: ")?);
    }
    Ok(format!("{}\n{text}", passphrase.as_deref().unwrap_or_default()))
}

/// What the wallet program prints for these arguments, given `input` to read if it needs the words.
fn wallet(args: &[&str], input: Option<String>) -> io::Result<String> {
    let piped = if input.is_some() { Stdio::piped() } else { Stdio::null() };
    let mut child = beside("wallet")?.args(args).stdin(piped).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    if let (Some(input), Some(mut to)) = (input, child.stdin.take()) {
        let written = to.write_all(input.as_bytes());
        wipe(input);
        written?;
    }
    let out = child.wait_with_output()?;
    if out.status.success() {
        return String::from_utf8(out.stdout).map_err(Error::other);
    }
    Err(Error::other(String::from_utf8_lossy(&out.stderr).into_owned()))
}

/// Runs `pay`, which proves for about ten seconds, with a bar on a terminal that fills over that time and is
/// wiped when the payment is sent.
fn proving(pay: impl FnOnce() -> io::Result<String>) -> io::Result<String> {
    if !io::stdout().is_terminal() {
        println!("proving, about ten seconds");
        return pay();
    }
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for tick in 0.. {
                if done.load(Relaxed) {
                    break;
                }
                let full = (tick / 2).min(CELLS);
                let (full, rest) = ("\u{2588}".repeat(full), "\u{2591}".repeat(CELLS - full));
                print!("\r\x1b[2Kproving \x1b[32m{full}\x1b[90m{rest}\x1b[0m {} s", tick / 4);
                let _ = io::stdout().flush();
                sleep(Duration::from_millis(250));
            }
            print!("\r\x1b[2K");
        });
        let paid = pay();
        done.store(true, Relaxed);
        paid
    })
}

/// The cells of the bar, full after ten seconds.
const CELLS: usize = 20;

/// The coin's name in letters, a line each: `null` and then `0z`, which is drawn in the coin's colour.
#[rustfmt::skip]
const LOGO: [(&str, &str); 5] = [
    ("                     _  _ ", "  ___             "),
    ("       _ __   _   _ | || |", " / _ \\  ____      "),
    ("      | '_ \\ | | | || || |", "| | | ||_  /      "),
    ("      | | | || |_| || || |", "| |_| | / /       "),
    ("      |_| |_| \\__,_||_||_|", " \\___/ /___|      "),
];
/// The frame's top and bottom lines.
const FRAME: [&str; 2] =
    ["+============================================+", "+-- private . post-quantum . proof of work --+"];
/// Draws the coin's name in its frame, and `under` it what the program is.
fn logo(under: &str) {
    let (grey, white, green, off) = ("\x1b[90m", "\x1b[1;97m", "\x1b[1;38;5;48m", "\x1b[0m");
    println!("\n {grey}{}{off}", FRAME[0]);
    for (null, rest) in LOGO {
        println!(" {grey}|{white}{null}{green}{rest}{grey}|{off}");
    }
    println!(" {grey}{}{off}\n   {white}{under}{off}\n", FRAME[1]);
}

/// The line typed in answer to a question that must not stay on the screen: not shown as it is typed where
/// the terminal knows how (the sequence for hidden text), and its line wiped after.
fn secret(question: &str) -> io::Result<String> {
    if !io::stdout().is_terminal() {
        return asked(question);
    }
    let typed = asked(&format!("{question}\x1b[8m"));
    println!("\x1b[28m\x1b[1A\x1b[2K{question}taken");
    typed
}

/// The line typed in answer to a question; the answer that stops when there is no more input.
fn asked(question: &str) -> io::Result<String> {
    print!("{question}");
    io::stdout().flush()?;
    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line)?;
    Ok(if read == 0 { "q".to_owned() } else { line.trim().to_owned() })
}
