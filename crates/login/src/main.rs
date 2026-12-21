//! `login check <site> <link>`: reads a wallet's answer to a request to sign in on standard input and prints the
//! address that signed, or fails. What a site's server runs: it needs no keys and no chain.
//!
//! `site` is the site's own name and `link` the link it showed, which it finds in its own store by the nonce the
//! answer names. The site takes the link out of its store before it lets the address in, so an answer counts once.

use login::Answer;
use std::io::Read;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

/// More than an answer's text takes, about 15 kB.
const MOST: u64 = 1 << 16;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [command, site, link] = &args[..] else { return wrong("usage: login check <site> <link>") };
    let mut text = String::new();
    if command != "check" || std::io::stdin().take(MOST).read_to_string(&mut text).is_err() {
        return wrong("usage: login check <site> <link>, the answer on standard input");
    }
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else { return wrong("the clock is before 1970") };
    match Answer::parse(&text) {
        Some(answer) if answer.answers(site, link, now.as_secs()) => {
            answer.request.text().lines().skip(3).take(1).for_each(|line| println!("{line}"));
            ExitCode::SUCCESS
        }
        Some(_) => wrong("not a sign-in to this request: another's, ended, or not signed by its address"),
        None => wrong("not an answer"),
    }
}

fn wrong(why: &str) -> ExitCode {
    eprintln!("{why}");
    ExitCode::FAILURE
}
