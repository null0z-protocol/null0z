//! Run a node (design/usability.md, "What the desktop app is"; the designs' Run a node, Mining and Relay screens):
//! off at first; on, a node or a node that mines, asking where mining rewards go. The settings that were files
//! with nothing to say they were there (`threads`, `fast`, `relay`, `listed`) are choices in its list; they stay
//! files, so a folder from before keeps its settings. A change to a running node restarts it.

use crate::words::{Choice, Leave, answers, asked, left, list, picked, said, word};
use crate::{Home, wallet};
use std::fs;
use std::io;
use std::time::Duration;

/// Windows' `BELOW_NORMAL_PRIORITY_CLASS`: mining takes only the time nothing else wants.
#[cfg(windows)]
pub const BELOW: u32 = 0x4000;
/// Windows' `CREATE_NEW_CONSOLE`: the node in a window of its own.
#[cfg(windows)]
pub const APART: u32 = 0x10;
/// How long the node is given to start listening.
pub const START: Duration = Duration::from_secs(2);
/// What Run a node says this computer does.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Run {
    /// No node: the wallet reads the chain from another.
    Off,
    /// A node that does not mine.
    Node,
    /// A node that mines.
    Miner,
}

/// What Run a node says, from the file `run`. A folder from before the setting, with words and no `run`, ran a
/// node that mined, and still does.
pub fn running(home: &Home) -> Run {
    match fs::read_to_string(home.file("run")).unwrap_or_default().trim() {
        "node" => Run::Node,
        "miner" => Run::Miner,
        "off" => Run::Off,
        _ if home.file("words").exists() => Run::Miner,
        _ => Run::Off,
    }
}

/// What Run a node says, in words; for a miner, the time a block takes it alone, what a block pays and when it may
/// be spent, which its node measures and writes each minute (`alone`: seconds, coins, blocks).
pub fn state(home: &Home) -> String {
    match running(home) {
        Run::Off => word("state.off").to_owned(),
        Run::Node => word("run.state.node").to_owned(),
        Run::Miner => {
            let alone = fs::read_to_string(home.file("chain").join("alone")).unwrap_or_default();
            match alone.split_whitespace().collect::<Vec<_>>()[..] {
                [seconds, reward, maturity] if seconds.parse::<u64>().is_ok() => said(
                    "run.state.mining",
                    &[("time", &took(seconds.parse().unwrap_or(0))), ("reward", reward), ("maturity", maturity)],
                ),
                _ => word("run.state.miner").to_owned(),
            }
        }
    }
}

/// Seconds as a person reads them: minutes up to two hours, hours up to two days, then days.
fn took(seconds: u64) -> String {
    let (name, n) = if seconds < 120 {
        ("time.seconds", seconds)
    } else if seconds < 7_200 {
        ("time.minutes", seconds / 60)
    } else if seconds < 172_800 {
        ("time.hours", seconds / 3_600)
    } else {
        ("time.days", seconds / 86_400)
    };
    said(name, &[("n", &n.to_string())])
}

/// The mining threads the file `threads` asks for, if it holds a number.
pub fn threads(home: &Home) -> Option<u16> {
    fs::read_to_string(home.file("threads")).ok()?.trim().parse().ok()
}

/// Run a node's list, until `back`.
pub fn menu(home: &mut Home) -> io::Result<()> {
    let mut show = true;
    loop {
        if show {
            let (title, text) = match running(home) {
                Run::Off => ("run.is_off", "run.is_off.text"),
                _ => ("run.is_on", "run.node.text"),
            };
            println!("\n{}\n{}", word(title), word(text));
        }
        let on = |file: &str| word(if home.file(file).exists() { "state.on" } else { "state.off" });
        let relay = fs::read_to_string(home.file("relay")).unwrap_or_default();
        let relay = relay.split_whitespace().next().unwrap_or(word("state.off")).to_owned();
        let threads = threads(home).unwrap_or(1).to_string();
        let choices: [Choice; 6] = [
            ("key.on", word("menu.on").to_owned()),
            ("key.off", word("menu.off").to_owned()),
            ("key.threads", said("menu.threads", &[("threads", &threads)])),
            ("key.fast", said("menu.fast", &[("state", on("fast"))])),
            ("key.relay", said("menu.relay", &[("state", &relay)])),
            ("key.listed", said("menu.listed", &[("state", on("listed"))])),
        ];
        let (key, _) = picked(word("nav.run"), &choices, show)?;
        show = false;
        let changed = match key {
            "key.on" => turned_on(home),
            "key.off" => fs::write(home.file("run"), "off").and_then(|()| home.stop()).map(|()| {
                println!("{}\n{}", word("node.stopped"), word("run.is_off.text"));
                false
            }),
            "key.threads" => threads_asked(home),
            "key.fast" => switched(home, "fast"),
            "key.relay" => relay_asked(home),
            "key.listed" => switched(home, "listed").inspect(|_| {
                println!("{}", word(if home.file("listed").exists() { "listed.on" } else { "listed.off" }));
            }),
            _ => {
                help();
                Ok(false)
            }
        };
        match changed {
            // A running node takes a new setting by starting again; a stopped one takes it when it starts.
            Ok(true) if running(home) != Run::Off => {
                home.stop()?;
                home.start()?;
            }
            Ok(_) => {}
            Err(error) if left(&error) == Some(&Leave::Back) => show = true,
            Err(error) => return Err(error),
        }
    }
}

/// Turns Run a node on, as a node or a node that mines; for a miner, says where its rewards go.
fn turned_on(home: &mut Home) -> io::Result<bool> {
    let choices =
        [("key.node", word("first.role.node.text").to_owned()), ("key.miner", word("role.miner.text").to_owned())];
    let (key, _) = picked(word("run.ask.title"), &choices, true)?;
    if key == "key.miner" {
        rewards(home)?;
    }
    fs::write(home.file("run"), if key == "key.miner" { "miner" } else { "node" })?;
    if home.node.is_none() {
        home.start()?;
        return Ok(false);
    }
    Ok(true)
}

/// Where mining rewards go: this wallet's private address, what an empty answer picks, or its public one.
fn rewards(home: &mut Home) -> io::Result<()> {
    let choices = [
        ("key.private", word("first.rewards.private.text").to_owned()),
        ("key.public", word("first.rewards.public.text").to_owned()),
    ];
    list(word("settings.rewards"), &choices);
    let typed = asked(&format!("\n{}> ", word("rewards.enter")))?.trim().to_lowercase();
    if !typed.is_empty() && word("key.public").starts_with(&typed) {
        fs::write(home.file("rewards"), wallet(&["public-address", "0"], Some(home.given()?))?.trim())
    } else {
        fs::remove_file(home.file("rewards"))
            .or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(e) })
    }
}

/// Asks how many threads mine, from one to the processor's count.
fn threads_asked(home: &Home) -> io::Result<bool> {
    let most = std::thread::available_parallelism().map_or(1, usize::from).to_string();
    loop {
        let typed = asked(&format!("{}: ", said("threads.ask", &[("most", &most)])))?;
        match typed.parse::<usize>() {
            Ok(n) if (1..=most.parse().unwrap_or(1)).contains(&n) => {
                fs::write(home.file("threads"), n.to_string())?;
                return Ok(true);
            }
            _ => println!("{}", said("threads.bad", &[("most", &most)])),
        }
    }
}

/// Turns the setting kept as the file `name` on if it is off, off if it is on.
fn switched(home: &Home, name: &str) -> io::Result<bool> {
    let file = home.file(name);
    if file.exists() { fs::remove_file(file) } else { fs::write(file, "") }.map(|()| true)
}

/// Asks the place others reach this computer at, to relay there, or nothing to stop relaying.
fn relay_asked(home: &Home) -> io::Result<bool> {
    println!("\n{}\n{}", word("relay.is_off.text"), word("relay.on_line.text"));
    loop {
        let place = asked(&format!("{}: ", word("relay.ask.place")))?;
        if place.is_empty() {
            let _ = fs::remove_file(home.file("relay"));
            println!("{}", word("relay.is_off"));
            return Ok(true);
        }
        if place.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok()) {
            fs::write(home.file("relay"), &place)?;
            println!("{}\n{}", word("relay.is_on"), word("relay.bond.needed"));
            return Ok(true);
        }
        println!("{}", word("relay.bad"));
    }
}

/// Run a node's help: the questions about a node, mining and relays.
fn help() {
    answers(
        word("nav.run"),
        &[
            ("help.node.q1", "help.node.a1"),
            ("help.node.q2", "help.node.a2"),
            ("help.node.q4", "help.node.a4"),
            ("help.mining.q1", "help.mining.a1"),
            ("help.mining.q3", "help.mining.a3"),
            ("help.mining.q4", "help.mining.a4"),
            ("help.mining.q5", "help.mining.a5"),
            ("help.relay.q1", "help.relay.a1"),
            ("help.relay.q2", "help.relay.a2"),
            ("help.relay.q3", "help.relay.a3"),
        ],
    );
}
