//! Everything a person reads and types (design/usability.md, "All words in one file" and "Help everywhere"): the
//! words file, `name: text` a line, built into the program; the questions, with `back` and `quit` answered the
//! same way at each; and the lists of choices, each picked by its word or its first letters.

use std::fmt;
use std::io::{self, BufRead, Error, IsTerminal, Write};

/// The words file: one entry a line, `name: text`, `{key}` where a value goes.
const WORDS: &str = include_str!("../words.txt");

/// The text of `name`; the name itself if the file has none, which a test rules out.
pub fn word(name: &'static str) -> &'static str {
    WORDS.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": ")).unwrap_or(name)
}

/// The text of `name` with each `{key}` in it replaced by its value.
pub fn said(name: &'static str, values: &[(&str, &str)]) -> String {
    values.iter().fold(word(name).to_owned(), |text, (key, value)| text.replace(&format!("{{{key}}}"), value))
}

/// Why the person left a question or a list: `back` to the list before it, or `quit` (or the end of the input).
#[derive(Debug, PartialEq)]
pub enum Leave {
    /// Back to the list before.
    Back,
    /// Close the program.
    Quit,
}

impl fmt::Display for Leave {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(word(if *self == Leave::Back { "key.back" } else { "key.quit" }))
    }
}

impl std::error::Error for Leave {}

/// Whether `error` is the person leaving, and how.
pub fn left(error: &Error) -> Option<&Leave> {
    error.get_ref()?.downcast_ref()
}

/// The line typed in answer to `question`; `back` and `quit` leave it.
pub fn asked(question: &str) -> io::Result<String> {
    print!("{question}");
    io::stdout().flush()?;
    // Room for any line typed, so the buffer is not moved and copied as it grows: it may hold the passphrase.
    let mut line = String::with_capacity(4096);
    let read = io::stdin().lock().read_line(&mut line);
    let answer = line.trim().to_owned();
    wipe(line);
    if read? == 0 {
        return Err(Error::other(Leave::Quit));
    }
    let lower = answer.to_lowercase();
    let leave = [("key.back", Leave::Back), ("key.quit", Leave::Quit)].into_iter().find(|(key, _)| lower == word(key));
    wipe(lower);
    match leave {
        Some((_, leave)) => {
            wipe(answer);
            Err(Error::other(leave))
        }
        None => Ok(answer),
    }
}

/// Overwrites `text`'s bytes before they are freed (audit #25, #104): the passphrase and the words are not left
/// in freed memory. Copies made on the way (the terminal's, the pipe's) are beyond reach.
pub fn wipe(text: String) {
    let mut bytes = text.into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

/// The answer to a question that must not stay on the screen: not shown as it is typed where the terminal knows
/// how (the sequence for hidden text), and its line wiped after.
pub fn secret(question: &str) -> io::Result<String> {
    if !io::stdout().is_terminal() {
        return asked(question);
    }
    let typed = asked(&format!("{question}\x1b[8m"));
    println!("\x1b[28m\x1b[1A\x1b[2K{question}{}", word("secret.taken"));
    typed
}

/// A choice in a list: the word typed for it and the line saying what it does.
pub type Choice = (&'static str, String);

/// The choices every list has after its own, each with what it does, so that leaving and help are the same
/// everywhere.
const ALWAYS: [(&str, &str); 3] = [("key.help", "menu.help"), ("key.back", "menu.back"), ("key.quit", "menu.quit")];

/// The choice picked from `choices` under `title`, with what was typed after its word (`help send`). The list is
/// shown first if `show`, and again whenever what is typed picks nothing.
pub fn picked(title: &str, choices: &[Choice], mut show: bool) -> io::Result<(&'static str, String)> {
    let (cyan, off) = if io::stdout().is_terminal() { ("\x1b[1;36m", "\x1b[0m") } else { ("", "") };
    loop {
        if show {
            list(title, choices);
        }
        let typed = asked(&format!("\n{cyan}{title}>{off} "))?.to_lowercase();
        let (first, rest) = typed.split_once(' ').unwrap_or((&typed, ""));
        let own: Vec<_> = choices.iter().map(|(key, _)| *key).collect();
        // A choice of the list's own wins over `back`, `help` and `quit` for the same letters.
        match matched(first, &own).or_else(|| matched(first, &ALWAYS.map(|(key, _)| key))) {
            Some("key.back") => return Err(Error::other(Leave::Back)),
            Some("key.quit") => return Err(Error::other(Leave::Quit)),
            Some(key) => return Ok((key, rest.trim().to_owned())),
            None => show = true,
        }
    }
}

/// Prints `title` and each of `choices` with what it does, then the three choices every list has.
pub fn list(title: &str, choices: &[Choice]) {
    println!("\n{title}");
    let always = ALWAYS.map(|(key, line)| (key, word(line).to_owned()));
    for (key, line) in choices.iter().chain(&always) {
        println!("  {:<10} {line}", word(key));
    }
    println!("{}", word("menu.keys"));
}

/// The key whose word is `typed`, or the one key whose word starts with it.
fn matched(typed: &str, keys: &[&'static str]) -> Option<&'static str> {
    if typed.is_empty() {
        return None;
    }
    let exact = keys.iter().find(|key| word(key) == typed);
    let mut starting = keys.iter().filter(|key| word(key).starts_with(typed));
    exact.or(starting.next().filter(|_| starting.next().is_none())).copied()
}

/// Prints each question of `topic` and its answer, under `title`.
pub fn answers(title: &str, topic: &[(&'static str, &'static str)]) {
    println!("\n{}: {title}", word("help.topic"));
    for (question, answer) in topic {
        println!("\n  {}\n  {}", word(question), word(answer));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sources whose names the test reads.
    const SOURCES: [&str; 4] =
        [include_str!("main.rs"), include_str!("first.rs"), include_str!("run.rs"), include_str!("words.rs")];

    /// Every quoted text in the sources shaped like a name: lower-case parts joined by dots, not a file of this
    /// crate.
    fn used() -> Vec<&'static str> {
        let quoted = SOURCES.iter().flat_map(|source| source.split('"').skip(1).step_by(2));
        let named = |text: &&str| {
            text.contains('.')
                && !["rs", "txt"].contains(&text.rsplit('.').next().unwrap_or_default())
                && text.split('.').all(|part| {
                    !part.is_empty() && part.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                })
        };
        quoted.filter(named).collect()
    }

    #[test]
    fn every_name_used_is_in_the_words_file() {
        let names: Vec<_> = WORDS.lines().filter_map(|line| line.split_once(": ").map(|(name, _)| name)).collect();
        let missing: Vec<_> = used().into_iter().filter(|name| !names.contains(name)).collect();
        assert!(missing.is_empty(), "not in words.txt: {missing:?}");
    }

    #[test]
    fn every_entry_in_the_words_file_is_used() {
        let used = used();
        let unused: Vec<_> = WORDS
            .lines()
            .map(|line| line.split_once(": ").map_or(line, |(name, _)| name))
            .filter(|name| !used.contains(name))
            .collect();
        assert!(unused.is_empty(), "in words.txt and not used: {unused:?}");
    }

    #[test]
    fn each_line_is_a_name_and_its_text_once() {
        let names: Vec<_> = WORDS.lines().map(|line| line.split_once(": ").map(|(name, _)| name)).collect();
        assert!(names.iter().all(Option::is_some), "a line without `name: `");
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "a name twice");
    }

    #[test]
    fn a_word_or_its_first_letters_picks_one_choice() {
        let keys = ["key.balance", "key.back", "key.on", "key.off"];
        assert_eq!(matched("balance", &keys), Some("key.balance"));
        assert_eq!(matched("bal", &keys), Some("key.balance"));
        assert_eq!(matched("ba", &keys), None);
        assert_eq!(matched("on", &keys), Some("key.on"));
        assert_eq!(matched("o", &keys), None);
        assert_eq!(matched("", &keys), None);
    }
}
