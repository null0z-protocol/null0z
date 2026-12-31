//! The program a person starts (spec: "Wallets", "Network"). It is
//! a wallet first: the first run makes or restores one and seals its words under a passphrase, and every run after
//! goes straight to the wallet's list. Run a node, off at first, is a choice in that list: a node, or a node that
//! mines, started beside the wallet with its log in a window of its own.
//!
//! `start [folder [port [role]]]`. All it keeps is in the folder, `data` unless one is named, and a node listens
//! on the port, 18444 unless one is named (the next free one if another program holds it), so two networks'
//! programs run side by side. The role, for the
//! shortcuts from before, runs one thing alone: `wallet` (the list, reading the chain from the first node in
//! `peers`), `miner` (a node that mines, in this window) or `node` (a node that does not mine, a relay if `relay`
//! names its place). The folder holds `words` (the 24 words sealed under the passphrase; a file from before holds
//! them plain until `lock` seals it), `address`, `store`, `chain`, `peers` if the person wrote one (other
//! computers' nodes, one a line), and the settings Run a node writes: `run` (`off`, `node` or `miner`; a folder
//! from before with words and no `run` ran a node that mined, and still does), `rewards` (where mining pays, if
//! not `address`), `threads`, `fast`, `relay` and `listed`; and `port`, the port it last listened on, which tells
//! the desktop app where this computer's node is; `lock`, held while it runs, so one copy at a time uses the folder.

mod first;
mod run;
mod words;

use std::env::current_exe;
use std::fs;
use std::io::{self, Error, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread::sleep;
use std::time::Duration;
use words::{Choice, Leave, answers, asked, left, picked, said, secret, wipe, word};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|first| ["--help", "-h", "help", "/?"].contains(&first.as_str())) {
        for line in ["usage.title", "usage.line", "usage.folder", "usage.port", "usage.role", "usage.keys"] {
            println!("{}", word(line));
        }
        return ExitCode::SUCCESS;
    }
    match started(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if left(&error).is_some() => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", said("error.failed", &[("why", &error.to_string())]));
            ExitCode::FAILURE
        }
    }
}

/// Runs what `args` ask for: the folder, the port and the role.
fn started(args: &[String]) -> io::Result<()> {
    let data = Path::new(args.first().map_or("data", String::as_str));
    let port = args.get(1).map_or("18444", String::as_str);
    let role = args.get(2).map_or("", String::as_str);
    if !["", "wallet", "miner", "node"].contains(&role) {
        return Err(Error::other(word("error.role")));
    }
    made_private(data)?;
    // One copy a folder: a second would run a second node on the first one's chain and store. The lock is the
    // operating system's, so it ends with the program however that ends.
    let lock = fs::File::create(data.join("lock"))?;
    if let Err(fs::TryLockError::WouldBlock) = lock.try_lock() {
        return Err(Error::other(said("error.twice", &[("folder", &data.display().to_string())])));
    }
    // Another program, or a copy of this one in another folder, may hold the port: the node takes the next free one, and
    // `port` says which, so the wallet and the desktop app follow it.
    let port = if role == "wallet" { port.to_owned() } else { free(port) };
    fs::write(data.join("port"), &port)?;
    let mut home = Home { data: data.to_owned(), port, passphrase: None, node: None };
    match role {
        "node" => return home.node(false)?.status().map(drop),
        "miner" => {
            if !home.file("address").exists() && first::missing(&home.file("words")) {
                println!("{}", word("miner.ask"));
                fs::write(home.file("address"), asked(&format!("{}: ", word("miner.address")))?)?;
            }
            home.addressed()?;
            let mut node = home.node(true)?;
            // Mining takes the processor time nothing else wants: the computer stays as quick as it was.
            #[cfg(windows)]
            std::os::windows::process::CommandExt::creation_flags(&mut node, run::BELOW);
            return node.status().map(drop);
        }
        _ => {}
    }
    if io::stdout().is_terminal() {
        // The window's name, and the coin's.
        print!("\x1b]0;{}\x07", word("title.wallet"));
        logo(word("nav.group.wallet"));
    }
    if first::missing(&home.file("words")) {
        first::run(&mut home)?;
    }
    home.addressed()?;
    if role.is_empty() && run::running(&home) != run::Run::Off {
        home.start()?;
    }
    let shown = menu(&mut home, role.is_empty());
    if let Some(old) = home.passphrase.take() {
        wipe(old);
    }
    home.stop()?;
    shown
}

/// `port`, or the next one no program on this computer holds, said in one line if it moved. A port that is not
/// a number is left for the node to refuse.
fn free(port: &str) -> String {
    let Ok(first) = port.parse::<u16>() else { return port.to_owned() };
    let open = |port: &u16| std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, *port)).is_ok();
    match (first..=first.saturating_add(100)).find(open) {
        Some(found) if found != first => {
            let (portno, newport) = (first.to_string(), found.to_string());
            println!("{}", said("node.moved", &[("portno", &portno), ("newport", &newport)]));
            newport
        }
        _ => port.to_owned(),
    }
}

/// The folder everything is kept in, the port its node listens on, the passphrase once typed (for as long as the
/// program runs) and the node this program started.
pub struct Home {
    data: PathBuf,
    port: String,
    passphrase: Option<String>,
    node: Option<Child>,
}

impl Home {
    /// The file of that name in the folder.
    fn file(&self, name: &str) -> PathBuf {
        self.data.join(name)
    }

    /// The nodes named in `peers`, one a line.
    fn peers(&self) -> Vec<String> {
        fs::read_to_string(self.file("peers")).unwrap_or_default().split_whitespace().map(str::to_owned).collect()
    }

    /// The node the wallet reads the chain from: this program's, or else the first in `peers`. A node named with
    /// its name, `<address>=<name>`, must show it is that node.
    fn node_at(&self) -> io::Result<String> {
        if self.node.is_some() {
            return Ok(format!("127.0.0.1:{}", self.port));
        }
        let peers = self.file("peers").display().to_string();
        self.peers().into_iter().next().ok_or_else(|| Error::other(said("error.no_node", &[("peers", &peers)])))
    }

    /// Makes `address` the wallet's first address where the words are here. With no words it is an address
    /// someone pasted to mine to, and stays. Sealed words and an `address` already there wait for the passphrase
    /// (`given`): asking for it here would stop a miner started with no one at the keyboard.
    fn addressed(&mut self) -> io::Result<()> {
        if first::missing(&self.file("words")) {
            return Ok(());
        }
        let waits = sealed(&fs::read_to_string(self.file("words"))?) && self.passphrase.is_none();
        if waits && self.file("address").exists() {
            return Ok(());
        }
        let given = self.given()?;
        if !waits {
            // `given` checks the address itself when it asks for the passphrase.
            let address = wallet(&["address", "0"], Some(given.clone()));
            let readdressed = address.and_then(|address| self.readdressed(&given, &address));
            wipe(given);
            readdressed?;
        }
        Ok(())
    }

    /// Writes the wallet's first address, `first`, to `address`, unless that holds another of the four the wallet
    /// watches. One that is none of them was made before a change to how addresses are made and is no longer this
    /// wallet's: it is said plainly, kept as `address.old`, and a node mining to it is started again.
    fn readdressed(&mut self, given: &str, first: &str) -> io::Result<()> {
        let held = fs::read_to_string(self.file("address")).unwrap_or_default();
        if !held.trim().is_empty() && held.trim() != first.trim() {
            for n in ["1", "2", "3"] {
                if wallet(&["address", n], Some(given.to_owned()))?.trim() == held.trim() {
                    return Ok(());
                }
            }
        }
        if renewed(&self.data, first)? {
            // The old address by its ends: whole, it is thousands of characters.
            let chars: Vec<char> = held.trim().chars().collect();
            let ends = |range: std::ops::Range<usize>| chars.get(range).unwrap_or_default().iter().collect::<String>();
            let old = format!("{}...{}", ends(0..10), ends(chars.len().saturating_sub(5)..chars.len()));
            println!("{}\n{}", word("start.void.title"), said("start.void.text", &[("old", &old)]));
            if self.node.is_some() && run::running(self) == run::Run::Miner {
                self.stop()?;
                self.start()?;
            }
        }
        Ok(())
    }

    /// What a wallet command is given to read: the words file, after the passphrase if the file is sealed, which
    /// is asked for the first time.
    fn given(&mut self) -> io::Result<String> {
        let text = fs::read_to_string(self.file("words"))?;
        if !sealed(&text) {
            return Ok(text);
        }
        if let Some(passphrase) = &self.passphrase {
            return Ok(format!("{passphrase}\n{text}"));
        }
        // Checked once as it is typed, so a command that fails for another reason does not forget it; asked until it
        // opens the wallet, since a typo is no reason to close the program. Back, quit or the input's end leave.
        let (given, address) = loop {
            let given = format!("{}\n{text}", secret(&format!("{}: ", word("first.pass.one")))?);
            if let Ok(address) = wallet(&["address", "0"], Some(given.clone())) {
                break (given, address);
            }
            wipe(given);
            println!("{}", word("locked.wrong"));
        };
        self.passphrase = given.split_once('\n').map(|(passphrase, _)| passphrase.to_owned());
        self.readdressed(&given, &address)?;
        Ok(given)
    }

    /// The wallet program's answer to `command` on this wallet's store and node, with what follows it.
    fn chain(&mut self, command: &str, rest: &[&str]) -> io::Result<String> {
        self.sending(command, rest, "", false)
    }

    /// Moves the wallet's due notes now and every `MOVES` while the program runs, on a thread of its own, once the
    /// words can be read: a miner that never pays keeps its balance as the pools age (spec: "The pool schedule").
    /// Started once; what it says and any failure stay quiet, and the next turn tries again.
    fn keep_moving(&self) {
        let Ok(text) = fs::read_to_string(self.file("words")) else { return };
        let given = match &self.passphrase {
            _ if !sealed(&text) => text,
            Some(passphrase) => format!("{passphrase}\n{text}"),
            None => return,
        };
        // The node first: with none yet, the flag stays down and the next turn tries again.
        let Ok(node_at) = self.node_at() else { return };
        if MOVING.swap(true, Relaxed) {
            return;
        }
        let store = self.file("store").display().to_string();
        std::thread::spawn(move || {
            loop {
                _ = wallet(&["move", &store, &node_at], Some(given.clone()));
                sleep(MOVES);
            }
        });
    }

    /// `chain` for a command that sends: with `direct` to the node itself, unhidden by relays, and with a memo as
    /// the line after the words, never among the arguments, which any program can list.
    fn sending(&mut self, command: &str, rest: &[&str], memo: &str, direct: bool) -> io::Result<String> {
        let (store, node_at) = (self.file("store").display().to_string(), self.node_at()?);
        let memo = memo.replace(['\r', '\n'], " ");
        let asked = !memo.trim().is_empty();
        let args: Vec<&str> = direct
            .then_some("--direct")
            .into_iter()
            .chain([command, &store, &node_at])
            .chain(rest.iter().copied())
            .chain(asked.then_some("-"))
            .collect();
        let words = self.given()?;
        if !asked {
            return wallet(&args, Some(words));
        }
        let given = format!("{words}\n{memo}");
        wipe(words);
        wallet(&args, Some(given))
    }

    /// The node program, given everything but how it is started: this folder's chain, the port, the settings
    /// Run a node keeps, and mining if `mine`. A node keeps its place to itself unless it relays or `listed` says
    /// it may be passed on (2026-12-13, provisional).
    fn node(&self, mine: bool) -> io::Result<Command> {
        let mut node = beside("node")?;
        node.arg(self.file("chain")).arg(format!("0.0.0.0:{}", self.port));
        let relay = fs::read_to_string(self.file("relay")).unwrap_or_default();
        match relay.split_whitespace().next() {
            Some(place) => node.args(["--relay", place]),
            None if !self.file("listed").exists() => node.arg("--unlisted"),
            None => &mut node,
        };
        if mine {
            let rewards = Some(self.file("rewards")).filter(|file| file.exists());
            node.arg("--mine").arg(rewards.unwrap_or_else(|| self.file("address")));
            node.args(
                run::threads(self).filter(|&n| n > 1).map(|n| ["--threads".to_owned(), n.to_string()]).iter().flatten(),
            );
            node.args(self.file("fast").exists().then_some("--fast"));
        }
        node.args(self.peers());
        Ok(node)
    }

    /// Starts the node Run a node asks for, its log in a window of its own where this program has one, or else in
    /// a file, so nothing it says breaks into what is typed.
    fn start(&mut self) -> io::Result<()> {
        let mut node = self.node(run::running(self) == run::Run::Miner)?;
        node.stdin(Stdio::null());
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(
            &mut node,
            run::BELOW | if windowed() { run::APART } else { 0 },
        );
        if !windowed() {
            node.stdout(fs::OpenOptions::new().create(true).append(true).open(self.log())?);
        }
        self.node = Some(node.spawn()?);
        sleep(run::START);
        println!("{}", said("node.started", &[("where", &self.log_place())]));
        Ok(())
    }

    /// Stops the node this program started, if it did.
    fn stop(&mut self) -> io::Result<()> {
        self.node.take().map_or(Ok(()), |mut node| node.kill().and_then(|()| node.wait()).map(drop))
    }

    /// The file of the node's log where there are no windows.
    fn log(&self) -> PathBuf {
        self.file("node").with_extension("log")
    }

    /// Where the node's log is read, in words.
    fn log_place(&self) -> String {
        if windowed() {
            word("node.log.window").to_owned()
        } else {
            said("node.log.file", &[("file", &self.log().display().to_string())])
        }
    }
}

/// Whether the node's log has a window of its own: on Windows, when this program runs in one.
fn windowed() -> bool {
    cfg!(windows) && io::stdout().is_terminal()
}

/// The wallet's list, until `quit`: with `node`, Run a node is one of its choices.
fn menu(home: &mut Home, node: bool) -> io::Result<()> {
    match if home.node.is_some() { Ok(word("settings.reads.own").to_owned()) } else { home.node_at() } {
        Ok(reads) => println!("{}: {reads}", word("settings.reads")),
        Err(missing) => println!("{missing}"),
    }
    home.keep_moving();
    let mut show = true;
    loop {
        let plain = fs::read_to_string(home.file("words")).is_ok_and(|text| !sealed(&text));
        let state = run::state(home);
        let mut choices: Vec<Choice> = [
            ("key.balance", word("menu.balance").to_owned()),
            ("key.receive", word("menu.receive").to_owned()),
            ("key.send", word("menu.send").to_owned()),
            ("key.move", word("menu.move").to_owned()),
            ("key.activity", word("menu.activity").to_owned()),
        ]
        .into();
        if node {
            choices.push(("key.node", said("menu.node", &[("state", &state)])));
        }
        if plain {
            choices.push(("key.lock", word("menu.lock").to_owned()));
        }
        let (key, topic) = match picked(word("nav.group.wallet"), &choices, show) {
            Err(error) if left(&error) == Some(&Leave::Back) => {
                show = true;
                continue;
            }
            picked => picked?,
        };
        show = false;
        let shown = match key {
            "key.balance" => home.chain("balance", &[]),
            "key.receive" => received(home),
            "key.send" => send(home),
            "key.move" => moved(home),
            "key.activity" => activity(home),
            "key.node" => run::menu(home).map(|()| String::new()),
            "key.lock" => lock(home),
            _ => Ok(help(&choices, &topic)),
        };
        home.keep_moving();
        match shown {
            Ok(text) => println!("{}", text.trim_end()),
            Err(error) if left(&error) == Some(&Leave::Back) => show = true,
            Err(error) if left(&error).is_some() => return Ok(()),
            // A mistyped amount must not stop the node.
            Err(error) => {
                let (red, off) = if io::stdout().is_terminal() { ("\x1b[31m", "\x1b[0m") } else { ("", "") };
                println!("{red}{}{off}", said("error.failed", &[("why", error.to_string().trim_end())]));
            }
        }
    }
}

/// The wallet's help: with no topic its list and the questions a newcomer asks, with a choice's word the
/// questions about that one.
fn help(choices: &[Choice], topic: &str) -> String {
    let about: &[(&str, &str)] = match choices.iter().find(|(key, _)| !topic.is_empty() && word(key).starts_with(topic))
    {
        Some(("key.balance", _)) => &[("help.start.q2", "help.start.a2"), ("help.home.q2", "help.home.a2")],
        Some(("key.send", _)) => &[
            ("help.send.q2", "help.send.a2"),
            ("help.send.q3", "help.send.a3"),
            ("help.send.q4", "help.send.a4"),
            ("help.send.q5", "help.send.a5"),
        ],
        Some(("key.move", _)) => &[
            ("help.move.q1", "help.move.a1"),
            ("help.move.q2", "help.move.a2"),
            ("help.move.q3", "help.move.a3"),
            ("help.move.q4", "help.move.a4"),
        ],
        Some(("key.activity", _)) => &[("help.activity.q1", "help.activity.a1")],
        Some(("key.node", _)) => &[("help.run.q1", "help.run.a1"), ("help.run.q2", "help.run.a2")],
        Some(("key.lock", _)) => &[("help.words.q4", "help.words.a4")],
        Some((key, line)) => {
            return format!("\n{}: {}\n  {line}", word("help.topic"), word(key));
        }
        None => {
            words::list(word("nav.group.wallet"), choices);
            &[
                ("help.start.q1", "help.start.a1"),
                ("help.start.q2", "help.start.a2"),
                ("help.start.q3", "help.start.a3"),
                ("help.start.q4", "help.start.a4"),
                ("help.words.q3", "help.words.a3"),
                ("help.words.q4", "help.words.a4"),
                ("help.words.q5", "help.words.a5"),
            ]
        }
    };
    let title = choices.iter().find(|(key, _)| !topic.is_empty() && word(key).starts_with(topic));
    answers(title.map_or(word("nav.group.wallet"), |(key, _)| word(key)), about);
    String::new()
}

/// This wallet's addresses: the private one, which is also in the file `address`, and the public one.
fn received(home: &mut Home) -> io::Result<String> {
    let private = fs::read_to_string(home.file("address"))?;
    let public = wallet(&["public-address", "0"], Some(home.given()?))?;
    let file = home.file("address").display().to_string();
    // The file first: the address is thousands of characters, and copied from the file whole.
    Ok(format!(
        "\n{}\n{}\n{}\n\n{}\n{}\n{}",
        word("receive.private.title"),
        said("receive.file", &[("file", &file)]),
        private.trim(),
        word("receive.public.title"),
        public.trim(),
        word("receive.public.note"),
    ))
}

/// A payment: to a private address with a memo, or to a public one in the open, which the address's text tells.
fn send(home: &mut Home) -> io::Result<String> {
    let their = asked(&format!("{}: ", word("send.to.ask")))?;
    let to = if Path::new(&their).is_file() {
        PathBuf::from(&their)
    } else {
        fs::write(home.file("to"), &their).map(|()| home.file("to"))?
    };
    let public = public(&fs::read_to_string(&to)?);
    if public {
        println!("{}", word("send.public.note"));
    }
    let amount = asked(&format!("{}: ", word("send.amount.ask")));
    let memo = match (&amount, public) {
        (Ok(_), false) => asked(&format!("{}: ", word("send.memo.ask"))),
        _ => Ok(String::new()),
    };
    let named = to.display().to_string();
    let sent =
        amount.and_then(|amount| relayed(home, if public { "unshield" } else { "pay" }, &[&named, &amount], &memo?));
    // Who was paid is no one else's business: a file this program wrote goes once the wallet has read it.
    if to == home.file("to") {
        let _ = fs::remove_file(&to);
    }
    Ok(format!("{}\n{}\n{}", sent?.trim_end(), word("sent.title"), word("sent.next")))
}

/// Sends by the wallet, through three relays; if fewer answered, the person is told the node would see this
/// computer's address, and the payment goes to it directly only if they say so, for this payment alone.
fn relayed(home: &mut Home, command: &str, rest: &[&str], memo: &str) -> io::Result<String> {
    match proving(|| home.sending(command, rest, memo, false)) {
        Err(e) if let Some(said) = ended(&e.to_string()) => Err(Error::other(word(said))),
        Err(e) if e.to_string().contains("relays:") => {
            println!("\n{}\n{}\n{}", word("failed.title"), word("failed.relays.lead"), word("failed.direct.note"));
            picked(word("failed.title"), &[("key.direct", word("failed.direct").to_owned())], true)?;
            proving(|| home.sending(command, rest, memo, true))
        }
        sent => sent,
    }
}

/// The plain line for a payment that ended for the reason `why`, if that is about its first relay: the wallet's own words
/// are for programs. One no relay took may be sent again at once; one that left may be mined yet, and sent again it
/// could pay twice.
fn ended(why: &str) -> Option<&'static str> {
    match () {
        () if why.contains("relays: no first relay") => Some("failed.refused"),
        () if why.contains("relay:") => Some("failed.waits"),
        () => None,
    }
}

/// Whether an address's text is a public (transparent) one: Bech32m under the network's prefix, which a private
/// address's text never is (`tx::address`).
fn public(text: &str) -> bool {
    let text = text.trim().to_lowercase();
    ["nlz1", "tnlz1", "rnlz1"].iter().any(|prefix| text.starts_with(prefix))
}

/// Moves NLZ between the balances: the public NLZ at one address into a private note, or an amount from the
/// private balance to this wallet's public address.
fn moved(home: &mut Home) -> io::Result<String> {
    let choices = [("key.private", word("move.shield").to_owned()), ("key.public", word("move.unshield").to_owned())];
    let (key, _) = picked(word("move.title"), &choices, true)?;
    if key == "key.private" {
        println!("{}\n{}", word("move.shield.seen"), word("move.shield.what"));
        return relayed(home, "shield", &[], "");
    }
    println!("{}", word("move.unshield.seen"));
    let amount = asked(&format!("{}: ", word("send.amount.ask")))?;
    fs::write(home.file("to"), wallet(&["public-address", "0"], Some(home.given()?))?.trim())?;
    let to = home.file("to").display().to_string();
    let sent = relayed(home, "unshield", &[&to, &amount], "");
    let _ = fs::remove_file(&to);
    sent
}

/// The payments sent and those received.
fn activity(home: &mut Home) -> io::Result<String> {
    let sent = home.chain("sent", &[])?;
    let received = home.chain("received", &[])?;
    Ok(format!(
        "\n{}\n{}\n\n{}\n{}",
        word("activity.kind.sent"),
        sent.trim_end(),
        word("activity.kind.received"),
        received.trim_end()
    ))
}

/// Seals a words file from before, which holds the words plain, under a passphrase the person chooses.
fn lock(home: &mut Home) -> io::Result<String> {
    let words = home.file("words");
    let plain = fs::read_to_string(&words)?;
    if sealed(&plain) {
        return Ok(word("lock.already").to_owned());
    }
    let chosen = first::chosen()?;
    // The plain text may still lie in the disk's unused space: a disk that held it is best treated as having held
    // the coins.
    write_private(&words, &wallet(&["lock"], Some(format!("{chosen}\n{plain}")))?)?;
    wipe(plain);
    home.passphrase = Some(chosen);
    Ok(word("lock.done").to_owned())
}

/// The program of that name in the directory this one is in.
fn beside(name: &str) -> io::Result<Command> {
    Ok(Command::new(current_exe()?.with_file_name(name).with_extension(std::env::consts::EXE_EXTENSION)))
}

/// Whether the words file's `text` is the sealed kind: one run of letters and digits, not words apart.
fn sealed(text: &str) -> bool {
    !text.trim().contains(char::is_whitespace)
}

/// Writes `text` to `file` by way of a second file and a rename, so a crash leaves the old file or the new whole
///, readable by its owner alone where the system has such permissions.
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
/// permissions: it holds the words and the node's identity.
fn made_private(data: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(data)?;
    #[cfg(windows)]
    owned(data)?;
    Ok(())
}

/// On Windows a folder outside the user's profile, as one under `C:\` is, takes its parent's permissions, which let
/// every account on the computer change what is in it: such a folder is made the user's own, with the system and
/// the administrators, each named by SID so no other account of the same name and no language's names come in. One
/// in the profile is the user's already, and a drive's root is left as it is.
#[cfg(windows)]
fn owned(data: &Path) -> io::Result<()> {
    let full = fs::canonicalize(data)?;
    let home = std::env::var_os("USERPROFILE").and_then(|home| fs::canonicalize(home).ok());
    if home.is_some_and(|home| full.starts_with(home)) || full.parent().is_none() {
        return Ok(());
    }
    // The system's own programs, by their place: not ones of the same name beside this program or on the path.
    let system = PathBuf::from(std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?).join("System32");
    let who = Command::new(system.join("whoami.exe")).args(["/user", "/fo", "csv", "/nh"]).output()?.stdout;
    let who = String::from_utf8_lossy(&who);
    let sid = who.trim().rsplit(',').next().unwrap_or_default().trim_matches('\u{22}');
    if !sid.starts_with("S-1-") {
        return Ok(());
    }
    let grant = [format!("*{sid}:(OI)(CI)F"), "*S-1-5-18:(OI)(CI)F".into(), "*S-1-5-32-544:(OI)(CI)F".into()];
    // Its result is not judged: on a drive that keeps permissions the folder's owner may always set them,
    // and on one that keeps none (FAT, exFAT, some shares) it fails with nothing to be done.
    Command::new(system.join("icacls.exe"))
        .arg(data)
        .args(["/inheritance:r", "/grant:r"])
        .args(grant)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(drop)
}

/// What the wallet program prints for these arguments, given `input` to read if it needs the words.
fn wallet(args: &[&str], input: Option<String>) -> io::Result<String> {
    // One at a time: the moving thread's and the list's would both write the store.
    let _one = WALLET.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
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

/// Makes the file `address` in `data` hold `address`: written if it is not there; if it holds another, that one
/// is kept as `address.old`. Whether it held another.
fn renewed(data: &Path, address: &str) -> io::Result<bool> {
    let (file, address) = (data.join("address"), address.trim());
    let old = match fs::read_to_string(&file) {
        Ok(old) => Some(old),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if old.as_deref().map(str::trim) == Some(address) {
        return Ok(false);
    }
    if old.is_some() {
        fs::rename(&file, file.with_extension("old"))?;
    }
    fs::write(&file, address)?;
    Ok(old.is_some())
}

/// Runs `pay`, which proves for 5 to 10 seconds, with a bar on a terminal that fills over that time and is wiped
/// when the payment is sent.
fn proving(pay: impl FnOnce() -> io::Result<String>) -> io::Result<String> {
    if !io::stdout().is_terminal() {
        println!("{}, {}", word("send.step.two"), word("send.wait.private"));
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
                let (label, unit) = (word("send.step.two"), word("unit.seconds"));
                print!("\r\x1b[2K{label} \x1b[32m{full}\x1b[90m{rest}\x1b[0m {} {unit}", tick / 4);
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
/// How often the wallet's due notes are moved while the program runs: a few blocks, well inside a pool's span.
const MOVES: Duration = Duration::from_secs(600);
/// Whether the thread that moves due notes is running.
static MOVING: AtomicBool = AtomicBool::new(false);
/// Held while a wallet program runs.
static WALLET: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The coin's name in letters, a line each: `null` and then `0z`, which is drawn in the coin's colour.
#[rustfmt::skip]
const LOGO: [(&str, &str); 5] = [
    ("                     _  _ ", "  ___             "),
    ("       _ __   _   _ | || |", " / _ \\  ____      "),
    ("      | '_ \\ | | | || || |", "| | | ||_  /      "),
    ("      | | | || |_| || || |", "| |_| | / /       "),
    ("      |_| |_| \\__,_||_||_|", " \\___/ /___|      "),
];

/// Draws the coin's name in its frame, the motto in its bottom line, and `under` it what the program is.
fn logo(under: &str) {
    let (grey, white, green, off) = ("\x1b[90m", "\x1b[1;97m", "\x1b[1;38;5;48m", "\x1b[0m");
    let inside = LOGO[0].0.len() + LOGO[0].1.len();
    let motto = word("frame.motto");
    let dashes = "-".repeat(inside.saturating_sub(motto.chars().count() + 4));
    println!("\n {grey}+{}+{off}", "=".repeat(inside));
    for (null, rest) in LOGO {
        println!(" {grey}|{white}{null}{green}{rest}{grey}|{off}");
    }
    println!(" {grey}+-- {motto} {dashes}+{off}\n   {white}{under}{off}\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder outside the profile, as the build's own is on a computer that builds outside it, is left to its
    /// user, the system and the administrators.
    #[cfg(windows)]
    #[test]
    fn a_folder_outside_the_profile_is_made_the_user_s_own() {
        let data = current_exe().unwrap().with_file_name(format!("private-{}", std::process::id()));
        let home = fs::canonicalize(std::env::var_os("USERPROFILE").unwrap()).unwrap();
        made_private(&data).unwrap();
        let listed = Command::new("icacls").arg(&data).output().unwrap().stdout;
        let listed = String::from_utf8_lossy(&listed);
        if !fs::canonicalize(&data).unwrap().starts_with(home) {
            assert!(!listed.contains("S-1-5-11") && !listed.contains("Authenticated") && !listed.contains("(I)"));
        }
        fs::remove_dir_all(data).unwrap();
    }

    /// The words the wallet ends each with, as its program writes them.
    #[test]
    fn a_payment_that_may_have_left_is_never_said_to_be_free_to_send_again() {
        let left = "relay: the first relay did not answer as it should, so the payment may have been sent (timed out)";
        assert_eq!(ended(left), Some("failed.waits"));
        let untaken = "relays: no first relay offered the payment took it, so it was not sent (not connected)";
        assert_eq!(ended(untaken), Some("failed.refused"));
        assert_eq!(
            ended("relays: fewer than three registered relays answered"),
            None,
            "asked whether to send it directly"
        );
        assert_eq!(ended("too little"), None);
    }

    /// An address made before a change to how addresses are made is replaced by the wallet's own, and kept.
    #[test]
    fn an_address_the_wallet_no_longer_makes_is_replaced() {
        let data = std::env::temp_dir().join(format!("start-address-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        fs::create_dir_all(&data).unwrap();
        let file = data.join("address");
        let read = || (fs::read_to_string(&file).ok(), fs::read_to_string(file.with_extension("old")).ok());
        let held = |new: &str, old: Option<&str>| (Some(new.to_owned()), old.map(str::to_owned));
        assert!(!renewed(&data, "s1\n").unwrap());
        assert_eq!(read(), held("s1", None));
        assert!(!renewed(&data, "s1").unwrap());
        assert_eq!(read(), held("s1", None));
        assert!(renewed(&data, "s2").unwrap());
        assert_eq!(read(), held("s2", Some("s1")));
        fs::remove_dir_all(&data).unwrap();
    }

    /// The folder and what is written in it are their owner's alone, a file that stood open to others before too.
    #[cfg(unix)]
    #[test]
    fn the_folder_and_its_private_files_are_read_by_their_owner_alone() {
        let data = std::env::temp_dir().join(format!("start-private-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        let mode =
            |path: &Path| std::os::unix::fs::PermissionsExt::mode(&fs::metadata(path).unwrap().permissions()) & 0o777;
        made_private(&data).unwrap();
        assert_eq!(mode(&data), 0o700);
        let words = data.join("words");
        fs::write(&words, "old").unwrap();
        fs::set_permissions(&words, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        write_private(&words, "new").unwrap();
        assert_eq!((mode(&words), fs::read_to_string(&words).unwrap()), (0o600, "new".to_owned()));
        fs::remove_dir_all(data).unwrap();
    }
}
