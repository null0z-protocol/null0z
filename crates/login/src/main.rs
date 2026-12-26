//! What a site's server runs: it needs no keys and no chain.
//!
//! `login check <site> <link>` reads a wallet's answer to a request on standard input, to sign in or to approve an
//! action, and prints the address that signed, or fails. `site` is the site's own name and `link` the link it showed,
//! which it finds in its own store by the nonce the answer names. The site takes the link out of its store before it
//! does what was asked, so an answer counts once.
//!
//! `login read <link>` prints the request a wallet reads in a link, or fails: for a site to try a link before it shows
//! it. A link to sign in names no address, so one of zeros stands in its place.
//!
//! `login draft` reads on standard input the transaction that goes with an action, as a wallet will, and prints its ID,
//! which the action's link names. `login draft <link> <height> <coin>...` compares the two as a wallet does before it
//! signs, for a block at `height`, and prints what the person is shown. Each coin of the account's that it spends is
//! given as the chain has it: `<transaction>:<output>:<amount>`, and `:<what it carries>`, in hex.
//!
//! `login call <site> <link>` reads on standard input what a wallet sent that was asked for a call to a full contract, and
//! prints the address that calls and the transaction's ID, or fails: the answer is good and the transaction makes the call
//! the link asks for and does nothing else. The site answers the wallet `taken` and the transaction in hex, or the call
//! never goes: what `back` names, or where the site pays the fee what `wallet call-pay` prints.
//!
//! `login serve` does `check`, `call` and `read` one after another for a server that keeps it open, so that an answer
//! starts no program. What it is asked and what it answers are each a length in digits, a line feed and that many bytes,
//! 64 kB at most. It is asked `read <link>`, or `check <site> <link>` or `call <site> <link>` with what the wallet sent
//! from the next line on, and answers `yes` or `no` on a line, then what the command prints. It ends where no more is
//! asked, and at a length that is none.

use hash::Digest;
use keys::T_ADDR;
use login::{Answer, DRAFTED, Draft, Held, Request, bytes, hex};
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use tx::Asset;

/// More than an answer's text takes, about 15 kB.
const MOST: usize = 1 << 16;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let said = match &args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["check", site, link] => input(MOST).and_then(|text| check(site, link, &text, now())),
        ["call", site, link] => input(MOST).and_then(|text| call(site, link, &text, now())),
        ["read", link] => read(link),
        ["serve"] => serve(io::stdin().lock(), io::stdout().lock(), now)
            .map(|()| String::new())
            .map_err(|_| "what it is asked has no length of 64 kB at most, or not that many bytes"),
        ["draft"] => draft().map(|draft| format!("{}\n", hex(&draft.tx.id()))),
        ["draft", link, height, coins @ ..] => compared(link, height, coins),
        _ => Err("usage: login check|call <site> <link>, the answer on standard input | login read <link>\n       \
             login draft [<link> <height> <coin>...], the draft on standard input | login serve"),
    };
    match said {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// Answers on `said` what comes on `asked` until there is no more, each by the time `clock` has then.
fn serve(mut asked: impl BufRead, mut said: impl Write, clock: impl Fn() -> u64) -> io::Result<()> {
    while let Some(whole) = next(&mut asked)? {
        let text = str::from_utf8(&whole).map_err(|_| "not text").and_then(|whole| {
            let (asks, answer) = whole.split_once('\n').unwrap_or((whole, ""));
            match asks.split(' ').collect::<Vec<_>>()[..] {
                ["check", site, link] => check(site, link, answer, clock()),
                ["call", site, link] => call(site, link, answer, clock()),
                ["read", link] => read(link),
                _ => Err("neither check, call nor read"),
            }
        });
        let text = text.map_or_else(|why| format!("no\n{why}"), |text| format!("yes\n{text}"));
        write!(said, "{}\n{text}", text.len())?;
        said.flush()?;
    }
    Ok(())
}

/// The next that `from` has after its length, or `None` at its end.
fn next(from: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut len = vec![];
    // The digits of `MOST` and the line feed: a longer length is none.
    from.by_ref().take(6).read_until(b'\n', &mut len)?;
    if len.is_empty() {
        return Ok(None);
    }
    let digits = len.strip_suffix(b"\n").filter(|digits| digits.iter().all(u8::is_ascii_digit));
    let len = digits.and_then(|digits| str::from_utf8(digits).ok()?.parse().ok()).filter(|len| *len <= MOST);
    let mut whole = vec![0; len.ok_or(ErrorKind::InvalidData)?];
    from.read_exact(&mut whole)?;
    Ok(Some(whole))
}

/// The request a wallet reads in `link`.
fn read(link: &str) -> Result<String, &'static str> {
    let request = Request::asked(link, &[0; T_ADDR]);
    request.map(|(request, _)| request.text()).ok_or("not a link of a form a wallet reads, or not for this network")
}

/// Seconds since 1970, or 0 by a clock before that, at which no answer is good.
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_secs())
}

/// The line that names the address, if `text` is an answer to `link` at the time `now`.
fn check(site: &str, link: &str, text: &str, now: u64) -> Result<String, &'static str> {
    let answer = Answer::parse(text).ok_or("not an answer")?;
    if !answer.answers(site, link, now) {
        return Err("no answer to this request: another's, ended, or not signed by its address");
    }
    Ok(account(&answer))
}

/// The lines that name the address and the transaction, and what goes back where the site does not pay, if `text` makes the
/// call `link` asks for at the time `now`.
fn call(site: &str, link: &str, text: &str, now: u64) -> Result<String, &'static str> {
    let (answer, tx) = login::called(site, link, text, now)?;
    let head = format!("{}transaction: {}\n", account(&answer), hex(&tx.id()));
    Ok(login::back(&answer, tx).map_or(head.clone(), |tx| format!("{head}back: {}\n", hex(&tx.encode()))))
}

/// The line of a request that names the address.
fn account(answer: &Answer) -> String {
    answer.request.text().split_inclusive('\n').skip(3).take(1).collect()
}

fn draft() -> Result<Draft, &'static str> {
    Draft::parse(&input(DRAFTED + 1)?).ok_or("not a draft")
}

/// What the draft on standard input does, a line each, if it is what `link` asks.
fn compared(link: &str, height: &str, coins: &[&str]) -> Result<String, &'static str> {
    let coins: Vec<_> = coins.iter().map(|text| coin(text)).collect::<Option<_>>().ok_or("not a coin")?;
    let own = |id: &Digest, at| coins.iter().find(|(tx, index, _)| (tx, *index) == (id, at)).map(|coin| coin.2.clone());
    let (request, _) = Request::asked(link, &[0; T_ADDR]).ok_or("not a link of a form a wallet reads")?;
    let shown = draft()?.does(&request, own, |_| false, height.parse().map_err(|_| "not a height")?)?;
    let head = format!("leaves: {}\ncomes: {}\nbeside: {}\n", shown.leaves, shown.comes, shown.beside);
    Ok(shown.arrives.iter().fold(head, |text, asset| text + &format!("arrives: {}\n", hex(&asset.encode()))))
}

fn coin(text: &str) -> Option<(Digest, u32, Held)> {
    let mut parts = text.split(':');
    let (tx, index, value) =
        (bytes(parts.next()?)?.try_into().ok()?, parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
    let asset =
        parts.next().map(|asset| Asset::decode(&mut &bytes(asset)?[..])).map_or(Some(None), |it| it.map(Some))?;
    parts.next().is_none().then_some((tx, index, (value, asset)))
}

/// The text on standard input, up to `most` bytes of it.
fn input(most: usize) -> Result<String, &'static str> {
    let mut text = String::new();
    std::io::stdin().take(most as u64).read_to_string(&mut text).map_err(|_| "not text")?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use login::Asks;
    use std::cell::Cell;

    const SITE: &str = "https://play.example";

    /// A request to sign in, and what a server asks to check a good answer to it.
    fn good() -> (Request, Vec<u8>) {
        let keys = keys::transparent(&[7; 32], 0);
        let request = Request {
            site: SITE.into(),
            address: keys::t_address(&keys),
            nonce: [9; 32],
            issued: 1_797_753_600,
            expires: 1_797_753_900,
            asks: Asks::SignIn("Sign in to Example".into()),
        };
        let answer = Answer::sign(&keys, request.clone(), request.issued, [1; 32]).unwrap();
        let asked = format!("check {SITE} {}\n{}", request.link("/in"), answer.text());
        (request, asked.into_bytes())
    }

    fn sized(whole: &[u8]) -> Vec<u8> {
        [format!("{}\n", whole.len()).as_bytes(), whole].concat()
    }

    /// What is answered to `asked`, and whether it was read to its end.
    fn served(asked: &[u8], clock: impl Fn() -> u64) -> (Vec<String>, bool) {
        let mut said = vec![];
        let ended = serve(asked, &mut said, clock).is_ok();
        let (mut rest, mut all) = (&said[..], vec![]);
        while let Some(one) = next(&mut rest).unwrap() {
            all.push(String::from_utf8(one).unwrap());
        }
        (all, ended)
    }

    #[test]
    fn a_good_answer_is_good_after_each_bad_one() {
        let (request, good) = good();
        let (link, yes) = (request.link("/in"), format!("yes\naddress: {}\n", tx::address::t_text(&request.address)));
        let read = format!("yes\n{}", Request { address: [0; T_ADDR], ..request.clone() }.text());
        let both = [sized(format!("read {link}").as_bytes()), sized(&good)].concat();
        assert_eq!(served(&both, || request.issued), (vec![read, yes.clone()], true));

        let text = |text: &str| text.as_bytes().to_vec();
        let mut bad = vec![vec![], vec![b'\n'; 9], vec![0xff; 40], vec![b' '; MOST], good[..good.len() - 1].to_vec()];
        bad.extend(["check", "call", "read", "read nlz:login?v=1", "draft", "serve"].map(text));
        bad.push([b"call", &good[5..]].concat());
        bad.extend([format!("read {link} "), format!("check {SITE} {link}")].iter().map(|one| text(one)));
        bad.push(text(&String::from_utf8(good.clone()).unwrap().replacen(SITE, "https://other.example", 1)));
        bad.push([&good[..], b"more\n"].concat());
        bad.extend((0..good.len()).step_by(61).map(|at| {
            let mut bent = good.clone();
            bent[at] ^= 1;
            bent
        }));
        for bad in bad {
            let (said, ended) = served(&[sized(&bad), sized(&good)].concat(), || request.issued);
            let what = String::from_utf8_lossy(&bad[..bad.len().min(90)]).into_owned();
            assert!(said.len() == 2 && ended && said[0].starts_with("no\n") && said[1] == yes, "{what}: {said:?}");
        }
    }

    #[test]
    fn it_ends_at_a_length_that_is_none() {
        let (request, good) = good();
        for bad in ["65537\n", "100000\n", "000009\n", "x\n", "+5\n", "-1\n", " 5\n", "\n", "5", "50\ncheck"] {
            let long = vec![b' '; if bad.len() < 6 { 0 } else { MOST + 1 }];
            let asked = [&sized(&good)[..], bad.as_bytes(), &long, &sized(&good)[..10]].concat();
            let asked = if bad.starts_with("50") { &asked[..sized(&good).len() + bad.len()] } else { &asked };
            let (said, ended) = served(asked, || request.issued);
            assert!(said.len() == 1 && !ended, "{bad:?}");
        }
    }

    #[test]
    fn each_answer_is_checked_by_the_time_it_comes_at() {
        let (request, good) = good();
        let time = Cell::new(request.expires - 2);
        let clock = || time.replace(time.get() + 1);
        let (said, _) = served(&[sized(&good), sized(&good), sized(&good)].concat(), clock);
        assert_eq!(said.iter().map(|one| &one[..2]).collect::<Vec<_>>(), ["ye", "ye", "no"]);
    }
}
