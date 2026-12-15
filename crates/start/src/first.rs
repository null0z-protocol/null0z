//! The first run (spec: "Wallets"): make a wallet,
//! with its 24 words written down and three of them typed back, or restore one from its words; then a passphrase
//! that seals them on this computer. Run a node starts off.

use crate::words::{Leave, asked, left, picked, said, secret, word};
use crate::{Home, wallet, wipe, write_private};
use std::fs;
use std::io::{self, IsTerminal};
use std::path::Path;

/// The words typed back to show they were written down, counted from one.
const CHECKED: [usize; 3] = [4, 11, 19];

/// The fewest characters a passphrase has. Provisional.
const LEAST: usize = 8;

/// Sets up the wallet in `home`: its words sealed in `words` under the passphrase chosen, which `home` keeps for
/// this run.
pub fn run(home: &mut Home) -> io::Result<()> {
    let (words, new) = loop {
        let choices = [
            ("key.new", format!("{}. {}", word("first.wallet.new"), word("first.wallet.new.text"))),
            ("key.restore", format!("{}. {}", word("first.wallet.restore"), word("first.wallet.restore.text"))),
        ];
        println!("\n{}", word("first.wallet.lead"));
        let made = match picked(word("first.wallet.title"), &choices, true)? {
            ("key.new", _) => made().map(|words| (words, true)),
            ("key.restore", _) => restored().map(|words| (words, false)),
            _ => {
                for (question, answer) in [("help.start.q3", "help.start.a3"), ("help.words.q4", "help.words.a4")] {
                    println!("\n  {}\n  {}", word(question), word(answer));
                }
                continue;
            }
        };
        match made {
            Err(error) if left(&error) == Some(&Leave::Back) => {}
            made => break made?,
        }
    };
    println!("\n{}\n{}\n{}", word("first.pass.title"), word("first.pass.lead"), word("first.pass.note"));
    // The words are made: `back` here would lose them, so it asks again.
    let chosen = loop {
        match chosen() {
            Err(error) if left(&error) == Some(&Leave::Back) => {}
            chosen => break chosen?,
        }
    };
    // A new wallet was paid nothing before this program: it reads from the release's checkpoint, and the birthday
    // is kept before the words, so words without it are the only torn state, the slow and safe one.
    // Each wallet made here sets it anew: one left from a wallet before would hide what this one was paid (#199).
    let birthday = home.file("store").with_extension("birthday");
    if new {
        fs::write(&birthday, wallet(&["birthday"], None)?.trim())?;
    } else if let Err(e) = fs::remove_file(&birthday)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e);
    }
    write_private(&home.file("words"), &wallet(&["lock"], Some(format!("{chosen}\n{words}")))?)?;
    wipe(words);
    home.passphrase = Some(chosen);
    // A miner from before with no wallet mined to an address pasted into `address`: it goes on mining there.
    if home.file("address").exists() && !home.file("rewards").exists() {
        fs::rename(home.file("address"), home.file("rewards"))?;
    }
    fs::write(home.file("run"), "off")?;
    let folder = std::path::absolute(&home.data).unwrap_or_else(|_| home.data.clone());
    println!("{}: {}", word("first.pass.folder"), folder.display());
    Ok(())
}

/// A new wallet's words, once the person has written them down and typed three of them back.
fn made() -> io::Result<String> {
    let words = wallet(&["new"], None)?;
    loop {
        println!("\n{}\n{}\n{}\n", word("first.words.title"), word("first.words.lead"), word("first.words.warning"));
        let list: Vec<&str> = words.split_whitespace().collect();
        for row in 0..8 {
            for n in (0..3).map(|column| row + 8 * column) {
                print!("{:>4} {:<12}", n + 1, list[n]);
            }
            println!();
        }
        let read = asked(&format!("\n{} ", word("first.words.enter")));
        // The words are not left on the screen.
        if io::stdout().is_terminal() {
            print!("\x1b[2J\x1b[3J\x1b[H");
        }
        read?;
        match checked(&list) {
            Err(error) if left(&error) == Some(&Leave::Back) => {}
            checked => return checked.map(|()| words),
        }
    }
}

/// Asks for the words `CHECKED` until each is typed as written; `back` shows the words again.
fn checked(list: &[&str]) -> io::Result<()> {
    println!("\n{}\n{}\n{}", word("first.check.title"), word("first.check.lead"), word("first.check.again"));
    for n in CHECKED {
        let number = n.to_string();
        while asked(&format!("{}: ", said("first.check.word", &[("n", &number)])))?.to_lowercase() != list[n - 1] {
            println!("{}", said("first.check.wrong", &[("n", &number)]));
        }
    }
    Ok(())
}

/// A wallet's words as the person types them, on as many lines as they like, each wiped once read; asked again
/// until they are 24 that make a wallet.
fn restored() -> io::Result<String> {
    println!("\n{}\n{}", word("first.restore.title"), word("first.restore.lead"));
    loop {
        let mut typed = String::new();
        while typed.split_whitespace().count() < 24 {
            let line = asked("")?;
            if io::stdout().is_terminal() {
                print!("\x1b[1A\x1b[2K");
            }
            typed = format!("{typed} {}", line.to_lowercase());
        }
        let words = typed.split_whitespace().collect::<Vec<_>>().join(" ");
        let count = typed.split_whitespace().count();
        wipe(typed);
        if count != 24 {
            println!("{}", said("first.restore.count", &[("n", &count.to_string())]));
        } else if wallet(&["address", "0"], Some(words.clone())).is_err() {
            println!("{}", word("first.restore.no_wallet"));
        } else {
            return Ok(words);
        }
        wipe(words);
    }
}

/// A passphrase the person chooses, typed twice the same and at least `LEAST` characters (audit #59): a typing
/// error in the one passphrase that opens the words would lock the person out.
pub fn chosen() -> io::Result<String> {
    loop {
        let typed = secret(&format!("{}: ", word("first.pass.one")))?;
        if typed.chars().count() < LEAST {
            println!("{}", said("first.pass.short", &[("least", &LEAST.to_string())]));
        } else if secret(&format!("{}: ", word("first.pass.two")))? == typed {
            return Ok(typed);
        } else {
            println!("{}", word("first.pass.differ"));
        }
    }
}

/// Whether the words file is not there or is empty, as a crash during its first write left it before.
pub fn missing(words: &Path) -> bool {
    fs::metadata(words).map_or(true, |file| file.len() == 0)
}
