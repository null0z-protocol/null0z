//! A rule as text, which a wallet shows and makes the program of itself: what a person reads is what decides (spec:
//! "Private contracts").
//!
//! ```text
//! # Whoever calls adds one to the count. What the contract holds stays in it.
//! state count
//! need taken = 1 and goes_on = 1 and taken2 = 0 and goes_on2 = 0
//! need after.count = before.count + 1
//! need out1.value >= in.value and out1.amount = in.amount
//! ```
//!
//! A call may take two notes of a contract, and the rule is asked once for both: one that does not speak of the second
//! lets whoever calls have it.
//!
//! A line names the words of the state (`state`) or of what the caller tells (`told`), or is a condition (`need`): the
//! rule says yes if each holds. One that begins with a space goes on with the line before it, and what follows a `#`
//! is a remark. `name:4` is four words together, which are only equal or not. A sum or a difference that does not fit
//! 64 bits makes the comparison it stands in false.

use crate::{LIST, NUMBERS, ORDERS, Program, STATE};
use std::ops::Range;

/// How a program is made of a text, which a contract is handed on with. A change that makes another program of any text
/// takes the next number: the notes of a contract are of one program, and another's text would not say what it does.
pub const VERSION: u8 = 1;
/// The most bytes of a rule's text.
pub const TEXT: usize = 16_384;
/// How deep parentheses go.
const DEEP: usize = 32;
/// Numbers of an order's own are below this.
const OWN: u64 = 1 << 48;

/// What an order does ([`crate::Program`]).
const AND: u64 = 0;
const XOR: u64 = 1;
const ADD: u64 = 2;
const TAKE: u64 = 3;
const DOWN: u64 = 5;
const COMPARE: u64 = 6;
const COPY: u64 = 7;

/// A rule: its text, read.
#[derive(Clone, Debug)]
pub struct Rule {
    /// The text.
    pub text: String,
    /// The program made of it.
    pub program: Program,
    /// The names of the state's words, in order, each with those it is of.
    pub state: Vec<(String, Range<usize>)>,
    /// The names of the words a caller tells it.
    pub told: Vec<(String, Range<usize>)>,
    needs: Vec<(String, Said)>,
}

/// A part of a condition.
#[derive(Clone, Debug)]
enum Said {
    /// A number of the text's own.
    Own(u64),
    /// Words of the list.
    Words(Range<usize>),
    Two(Box<Said>, Does, Box<Said>),
}

/// What stands between two parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    Add,
    Take,
    Equal,
    Other,
    Less,
    Most,
    More,
    Least,
    And,
    Or,
}

/// What a part is: a truth, or so many words together.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Truth,
    Words(usize),
}

impl Said {
    fn kind(&self) -> Kind {
        match self {
            Said::Own(_) | Said::Two(_, Does::Add | Does::Take, _) => Kind::Words(1),
            Said::Words(words) => Kind::Words(words.len()),
            Said::Two(..) => Kind::Truth,
        }
    }

    /// Its value for `list`: a truth is 0 or 1. `None` for a number that does not fit.
    fn value(&self, list: &[u64; LIST]) -> Option<u64> {
        let Said::Two(a, does, b) = self else {
            return Some(match self {
                Said::Own(own) => *own,
                Said::Words(words) => list[words.start],
                Said::Two(..) => unreachable!("taken above"),
            });
        };
        if let (Said::Words(a), Said::Words(b), Does::Equal | Does::Other) = (&**a, &**b, does) {
            let same = list[a.clone()].iter().zip(&list[b.clone()]).all(|(a, b)| a == b);
            return Some(u64::from(same == (*does == Does::Equal)));
        }
        let (a, b) = (a.value(list), b.value(list));
        let compared = |holds: fn(&u64, &u64) -> bool| Some(u64::from(a.zip(b).is_some_and(|(a, b)| holds(&a, &b))));
        match does {
            Does::Add => a?.checked_add(b?),
            Does::Take => a?.checked_sub(b?),
            Does::Equal => compared(u64::eq),
            Does::Other => compared(u64::ne),
            Does::Less => compared(u64::lt),
            Does::Most => compared(u64::le),
            Does::More => compared(u64::gt),
            Does::Least => compared(u64::ge),
            Does::And => Some(a? & b?),
            Does::Or => Some(a? | b?),
        }
    }
}

impl Rule {
    /// Reads a rule, or says what is wrong with it and where.
    ///
    /// # Errors
    ///
    /// If it is no rule, or asks for more than a program can do.
    pub fn read(text: &str) -> Result<Rule, String> {
        // Letters that look like others, or turn the line around, would show a person another rule.
        let plain = text.bytes().all(|byte| matches!(byte, b' '..=b'~' | b'\n'));
        if text.len() > TEXT || !plain {
            return Err(format!("a rule is at most {TEXT} plain characters, with no tabs"));
        }
        let mut lines: Vec<(usize, String)> = vec![];
        for (at, line) in text.lines().enumerate() {
            let said = line.split('#').next().unwrap_or_default();
            match lines.last_mut() {
                Some((_, before)) if said.starts_with(' ') => before.extend([" ", said.trim()]),
                _ => lines.push((at, said.trim().into())),
            }
        }
        let (mut state, mut told, mut needs) = (vec![], vec![], vec![]);
        for (at, line) in lines {
            let wrong = |why: String| format!("line {}: {why}", at + 1);
            let (first, rest) = line.split_once(' ').unwrap_or((&line, ""));
            match first {
                "" => {}
                "state" => named(&mut state, rest).map_err(wrong)?,
                "told" => named(&mut told, rest).map_err(wrong)?,
                "need" => {
                    let spaced = rest.replace('(', " ( ").replace(')', " ) ");
                    let mut reader =
                        Reader { words: spaced.split_whitespace().collect(), names: [&state, &told], deep: 0 };
                    let said = reader.truths().map_err(wrong)?;
                    if let Some(word) = reader.words.first() {
                        return Err(wrong(format!("'{word}' does not follow from what is before it")));
                    }
                    needs.push((rest.trim().into(), said));
                }
                other => return Err(wrong(format!("begins with '{other}', not state, told, need or #"))),
            }
        }
        if needs.is_empty() {
            return Err("a rule that needs nothing gives everything away".into());
        }
        let program = compiled(&needs).ok_or("the rule asks for more than a program can do")?;
        Ok(Rule { text: text.into(), program, state, told, needs })
    }

    /// Each condition as it is written, and whether it holds for `list`.
    pub fn asked<'a>(&'a self, list: &[u64; LIST]) -> impl Iterator<Item = (&'a str, bool)> {
        self.needs.iter().map(|(line, said)| (line.as_str(), said.value(list) == Some(1)))
    }
}

/// Adds the names of a line to `names`: each takes the words after those before it.
fn named(names: &mut Vec<(String, Range<usize>)>, line: &str) -> Result<(), String> {
    for word in line.split_whitespace() {
        let (name, words) = word.split_once(':').unwrap_or((word, "1"));
        let words = words.parse().ok().filter(|words| (1..=STATE).contains(words));
        let words = words.ok_or_else(|| format!("'{word}' is of no number of words from 1 to {STATE}"))?;
        let from = names.last().map_or(0, |(_, words)| words.end);
        let good = name.starts_with(|c: char| c.is_ascii_lowercase());
        if !good || !name.bytes().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_')) {
            return Err(format!("'{name}' is no name: small letters, digits and _, a letter first"));
        }
        if names.iter().any(|(other, _)| other == name) || from + words > STATE {
            return Err(format!("'{name}' is there twice, or there are more than {STATE} words"));
        }
        names.push((name.into(), from..from + words));
    }
    Ok(())
}

/// What is left of a condition to read, and the names of the state and of what is told.
struct Reader<'a> {
    words: Vec<&'a str>,
    names: [&'a [(String, Range<usize>)]; 2],
    deep: usize,
}

impl Reader<'_> {
    fn next(&mut self) -> Option<String> {
        (!self.words.is_empty()).then(|| self.words.remove(0).into())
    }

    /// The next word, if `among` knows it.
    fn does(&mut self, among: &[(&str, Does)]) -> Option<Does> {
        let word = self.words.first()?;
        let (_, does) = among.iter().find(|(name, _)| name == word)?;
        self.words.remove(0);
        Some(*does)
    }

    /// Conditions with `and` between them all, or `or`.
    fn truths(&mut self) -> Result<Said, String> {
        const BETWEEN: [(&str, Does); 2] = [("and", Does::And), ("or", Does::Or)];
        let (mut said, mut before) = (self.compared()?, None);
        while let Some(does) = self.does(&BETWEEN) {
            if before.is_some_and(|before| before != does) {
                return Err("'and' and 'or' side by side: parentheses say which goes first".into());
            }
            before = Some(does);
            said = Said::Two(said.into(), does, self.compared()?.into());
        }
        if said.kind() == Kind::Truth { Ok(said) } else { Err("a number is no condition".into()) }
    }

    /// Two numbers compared, or a condition.
    fn compared(&mut self) -> Result<Said, String> {
        #[rustfmt::skip]
        const BETWEEN: [(&str, Does); 6] = [
            ("=", Does::Equal), ("!=", Does::Other), ("<", Does::Less), ("<=", Does::Most), (">", Does::More),
            (">=", Does::Least),
        ];
        let said = self.sum()?;
        let Some(does) = self.does(&BETWEEN) else {
            return if said.kind() == Kind::Truth { Ok(said) } else { Err("a number is no condition".into()) };
        };
        let other = self.sum()?;
        let alike = matches!(does, Does::Equal | Does::Other);
        match (said.kind(), other.kind()) {
            (Kind::Words(1), Kind::Words(1)) => {}
            // A name kept short is compared with as much of the whole.
            (Kind::Words(a), Kind::Words(b)) if alike && (a == b || a.min(b) >= 4) => {}
            (Kind::Words(_), Kind::Words(_)) => return Err("the two sides are not of a size to compare".into()),
            _ => return Err("a condition cannot be compared".into()),
        }
        Ok(Said::Two(said.into(), does, other.into()))
    }

    /// Numbers added and taken away, from the left.
    fn sum(&mut self) -> Result<Said, String> {
        const BETWEEN: [(&str, Does); 2] = [("+", Does::Add), ("-", Does::Take)];
        let mut said = self.one()?;
        while let Some(does) = self.does(&BETWEEN) {
            let other = self.one()?;
            if [said.kind(), other.kind()] != [Kind::Words(1); 2] {
                return Err("only single numbers are added and taken away".into());
            }
            said = Said::Two(said.into(), does, other.into());
        }
        Ok(said)
    }

    fn one(&mut self) -> Result<Said, String> {
        let word = self.next().ok_or("it ends too early")?;
        if word == "(" {
            self.deep += 1;
            if self.deep > DEEP {
                return Err("too many parentheses".into());
            }
            let said = self.truths()?;
            self.deep -= 1;
            return match self.next().as_deref() {
                Some(")") => Ok(said),
                _ => Err("a parenthesis is not closed".into()),
            };
        }
        if word.starts_with(|c: char| c.is_ascii_digit()) {
            let own = word.replace('_', "").parse().ok().filter(|own| *own < OWN);
            return own.map(Said::Own).ok_or_else(|| format!("'{word}' is no number below 2^48"));
        }
        self.name(&word).ok_or_else(|| format!("nothing is called '{word}'"))
    }

    /// What `name` stands for in the list ([`crate::Call::list`]).
    fn name(&self, name: &str) -> Option<Said> {
        let [state, told] = self.names;
        let of = |names: &[(String, Range<usize>)], name: &str, from: usize| {
            let (_, words) = names.iter().find(|(other, _)| other == name)?;
            Some(Said::Words(from + words.start..from + words.end))
        };
        let one = |word: usize| Some(Said::Words(word..word + 1));
        // The second place's names end in 2, and lie as far on as a place has words.
        if let Some((of_what, name)) = name.split_once('.') {
            return match (of_what, name) {
                ("before", name) => of(state, name, 0),
                ("after", name) => of(state, name, STATE),
                ("before2", name) => of(state, name, 2 * STATE),
                ("after2", name) => of(state, name, 3 * STATE),
                ("told", name) => of(told, name, 147),
                ("in", "value") => one(65),
                ("in", "amount") => one(66),
                ("in2", "value") => one(78),
                ("in2", "amount") => one(79),
                ("back", "height") => one(68),
                ("back", "person") => Some(Said::Words(69..77)),
                ("back2", "height") => one(81),
                ("back2", "person") => Some(Said::Words(82..90)),
                (out, what) => {
                    let at = out.strip_prefix("out")?.parse::<usize>().ok().filter(|at| (1..=4).contains(at))?;
                    let from = 80 + 10 * at;
                    match what {
                        "value" => one(from),
                        "amount" => one(from + 1),
                        "place" => Some(Said::Words(from + 2..from + 10)),
                        _ => None,
                    }
                }
            };
        }
        match name {
            "taken" => one(64),
            "goes_on" => one(67),
            "taken2" => one(77),
            "goes_on2" => one(80),
            "asset" => Some(Said::Words(130..138)),
            "caller" => Some(Said::Words(138..146)),
            "height" => one(146),
            "secret" => Some(Said::Words(crate::NAME)),
            _ => None,
        }
    }
}

/// One order before it has a place: what it does, the step whose number it takes, if it takes one, and the second
/// number.
struct Step {
    does: u64,
    a: Option<usize>,
    b: Second,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Second {
    Step(usize),
    Own(u64),
    /// This word of the list, when it is at hand.
    Hand(usize),
}

/// The program that says yes when all of `needs` hold, or `None` if they do not fit one.
fn compiled(needs: &[(String, Said)]) -> Option<Program> {
    let mut steps = Steps(vec![]);
    let mut all = None;
    for (_, said) in needs {
        let (holds, _) = steps.of(said);
        all = Some(all.map_or(holds, |all| steps.push(AND, Some(all), Second::Step(holds))));
    }
    // The more numbers may wait for those before them, the fewer times the list goes round, but some have to be left.
    let orders = [2, 4, 8, NUMBERS - 1].into_iter().find_map(|left| steps.placed(left))?;
    Program::new(orders)
}

/// The orders of a program, the last of which gives its answer.
struct Steps(Vec<Step>);

impl Steps {
    fn push(&mut self, does: u64, a: Option<usize>, b: Second) -> usize {
        self.0.push(Step { does, a, b });
        self.0.len() - 1
    }

    /// Does something with the number of step `a` and one of the program's own.
    fn own(&mut self, does: u64, a: usize, own: u64) -> usize {
        self.push(does, Some(a), Second::Own(own))
    }

    /// The step that gives what `said` says, and if that is a number that may not fit, the one that says whether it does.
    fn of(&mut self, said: &Said) -> (usize, Option<usize>) {
        let (a, does, b) = match said {
            Said::Two(a, does, b) => (a, *does, b),
            _ => return (self.push(COPY, None, Self::leaf(said).expect("no two parts")), None),
        };
        match does {
            Does::And | Does::Or => {
                let ((a, _), (b, _)) = (self.of(a), self.of(b));
                let both = |steps: &mut Self| steps.push(AND, Some(a), Second::Step(b));
                if does == Does::And {
                    return (both(self), None);
                }
                let (one, both) = (self.push(XOR, Some(a), Second::Step(b)), both(self));
                (self.push(XOR, Some(one), Second::Step(both)), None)
            }
            Does::Add | Does::Take => {
                let ((a, fits), (b, others)) = (self.of(a), self.of(b));
                let number = self.push(if does == Does::Add { ADD } else { TAKE }, Some(a), Second::Step(b));
                // A sum that does not fit is less than its parts, and so is what is taken from less.
                let (less, than) = if does == Does::Add { (number, a) } else { (a, b) };
                let compared = self.push(COMPARE, Some(less), Second::Step(than));
                let less = self.own(AND, compared, 1);
                let mut fit = self.own(XOR, less, 1);
                for part in [fits, others].into_iter().flatten() {
                    fit = self.push(AND, Some(fit), Second::Step(part));
                }
                (number, Some(fit))
            }
            _ => (self.compared(a, does, b), None),
        }
    }

    /// `said` as an order takes it without a step before it.
    fn leaf(said: &Said) -> Option<Second> {
        match said {
            Said::Own(own) => Some(Second::Own(*own)),
            Said::Words(words) => Some(Second::Hand(words.start)),
            Said::Two(..) => None,
        }
    }

    fn compared(&mut self, a: &Said, does: Does, b: &Said) -> usize {
        let (a, does, b) = match does {
            Does::More => (b, Does::Less, a),
            Does::Least => (b, Does::Most, a),
            _ => (a, does, b),
        };
        // A comparison is 1 for less and 2 for equal: only where every word is equal is there a 2 in all of them.
        let (compared, fits) = match (a, b) {
            (Said::Words(a), Said::Words(b)) if matches!(does, Does::Equal | Does::Other) => {
                let (a, b) = if a.start <= b.start { (a, b) } else { (b, a) };
                let mut all = None;
                for (a, b) in a.clone().zip(b.clone()) {
                    let a = self.push(COPY, None, Second::Hand(a));
                    let one = self.push(COMPARE, Some(a), Second::Hand(b));
                    all = Some(all.map_or(one, |all| self.push(AND, Some(all), Second::Step(one))));
                }
                (all.expect("a word at least"), [None, None])
            }
            _ => {
                let (a, fits) = self.of(a);
                let (b, others) = Self::leaf(b).map_or_else(
                    || {
                        let (b, others) = self.of(b);
                        (Second::Step(b), others)
                    },
                    |leaf| (leaf, None),
                );
                (self.push(COMPARE, Some(a), b), [fits, others])
            }
        };
        let mut holds = match does {
            Does::Less => self.own(AND, compared, 1),
            Does::Most => {
                let more = self.own(ADD, compared, 1);
                self.own(DOWN, more, 1)
            }
            _ => self.own(DOWN, compared, 1),
        };
        if does == Does::Other {
            holds = self.own(XOR, holds, 1);
        }
        for part in fits.into_iter().flatten() {
            holds = self.push(AND, Some(holds), Second::Step(part));
        }
        holds
    }

    /// The steps as orders, each word of the list read when it is at hand. A step out of turn begins no number unless
    /// `left` of the [`NUMBERS`] stay free. `None` if they do not all find a place.
    fn placed(&self, left: usize) -> Option<Vec<u64>> {
        let mut uses = vec![0usize; self.0.len()];
        let taken = |step: &Step| step.a.into_iter().chain(if let Second::Step(b) = step.b { Some(b) } else { None });
        self.0.iter().flat_map(taken).for_each(|step| uses[step] += 1);
        // Which number holds what a step gave, and which are free.
        let (mut holds, mut free) = (vec![None; self.0.len()], [true; NUMBERS]);
        let (mut waiting, mut orders) = ((0..self.0.len()).collect::<Vec<_>>(), vec![]);
        while let Some(&first) = waiting.first() {
            if orders.len() == ORDERS {
                return None;
            }
            let hand = orders.len() % LIST;
            let open = free.iter().filter(|free| **free).count();
            let fits = |&&at: &&usize| {
                let step = &self.0[at];
                let ready = taken(step).all(|step| holds[step].is_some());
                let reused = taken(step).any(|step| uses[step] == 1);
                let room = reused || open > if at == first || step.a.is_some() { 0 } else { left };
                ready && room && !matches!(step.b, Second::Hand(word) if word != hand)
            };
            let reads = |at: &&usize| matches!(self.0[**at].b, Second::Hand(_));
            let fitting = || waiting.iter().filter(fits);
            let Some(&at) = fitting().find(reads).or_else(|| fitting().next()) else {
                orders.push(0);
                continue;
            };
            waiting.retain(|other| *other != at);
            let step = &self.0[at];
            let held = |step: usize| holds[step].expect("ready") as u64;
            let (a, b) = (
                step.a.map_or(0, held),
                match step.b {
                    Second::Step(b) => held(b) << 7,
                    Second::Own(own) => 1 << 15 | own << 16,
                    Second::Hand(_) => 1 << 16,
                },
            );
            for step in taken(step) {
                uses[step] -= 1;
                if uses[step] == 0 {
                    free[holds[step].expect("ready")] = true;
                }
            }
            // The answer goes into the first number: nothing else is left by then.
            let to = if at + 1 == self.0.len() { 0 } else { free.iter().position(|free| *free)? };
            (free[to], holds[at]) = (false, Some(to));
            orders.push(step.does | a << 3 | b | (to as u64) << 11);
        }
        Some(orders)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESCROW: &str = include_str!("../rules/escrow.rule");
    const ALLOWANCE: &str = include_str!("../rules/allowance.rule");
    const PARTS: &str = include_str!("../rules/parts.rule");

    /// A list with `words` set, from the place each begins at.
    fn list(words: &[(usize, &[u64])]) -> [u64; LIST] {
        let mut list = [0; LIST];
        for (at, words) in words {
            list[*at..at + words.len()].copy_from_slice(words);
        }
        list
    }

    /// Whether `rule` allows `list`, which its conditions say too.
    fn says(rule: &Rule, list: &[u64; LIST]) -> bool {
        let yes = rule.program.allows(list);
        assert_eq!(yes, rule.asked(list).all(|(_, holds)| holds));
        yes
    }

    /// The counter at the head of this file, which people copy, keeps all its contract holds.
    #[test]
    fn the_example_gives_nothing_away() {
        let head = include_str!("text.rs").split("```").nth(1).unwrap();
        let lines = head.lines().skip(1).map(|line| format!("{}\n", line.trim_start_matches("//!").trim()));
        let text: String = lines.collect();
        let counter = Rule::read(&text).unwrap();
        // A note of 50 and 7 of a token that counts 3 goes on whole and counts 4.
        let call = |changed: &[(usize, &[u64])]| {
            let kept: [(usize, &[u64]); 4] = [(0, &[3]), (16, &[4]), (64, &[1, 50, 7, 1]), (90, &[50, 7])];
            list(&[&kept[..], changed].concat())
        };
        assert!(says(&counter, &call(&[])) && says(&counter, &call(&[(90, &[60])])));
        #[rustfmt::skip]
        let refused: [(usize, &[u64], &str); 7] = [
            (77, &[1, 70],  "a second note of the contract is taken"),
            (80, &[1],      "one goes on beside it"),
            (90, &[49],     "it holds less"),
            (91, &[6],      "it holds less of the token"),
            (67, &[0],      "it does not go on"),
            (16, &[3],      "nothing is counted"),
            (64, &[0],      "nothing is taken"),
        ];
        for (at, words, why) in refused {
            assert!(!says(&counter, &call(&[(at, words)])), "{why}");
        }
        // What the line on the second note is there for.
        let short = Rule::read(&text.replace(" and taken2 = 0 and goes_on2 = 0", "")).unwrap();
        assert!(says(&short, &call(&[(77, &[1, 70])])), "without it whoever calls has the second note");
    }

    /// Numbers that differ from run to run of the loop, never between two runs of the test.
    fn drawn(seed: &mut u64, below: u64) -> u64 {
        *seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        (*seed >> 33) % below
    }

    /// A condition of any form, `deep` at most.
    fn condition(seed: &mut u64, deep: u64) -> Said {
        const COMPARED: [Does; 6] = [Does::Equal, Does::Other, Does::Less, Does::Most, Does::More, Does::Least];
        let two = |a, does, b| Said::Two(Box::new(a), does, Box::new(b));
        if deep > 0 && drawn(seed, 3) > 0 {
            let does = [Does::And, Does::Or][usize::from(drawn(seed, 2) > 0)];
            return two(condition(seed, deep - 1), does, condition(seed, deep - 1));
        }
        let does = COMPARED[usize::try_from(drawn(seed, 6)).unwrap()];
        if matches!(does, Does::Equal | Does::Other) && drawn(seed, 3) == 0 {
            let mut words = || usize::try_from(drawn(seed, 20)).unwrap() * 8;
            let (a, b) = (words(), words());
            return two(Said::Words(a..a + 4), does, Said::Words(b..b + 8));
        }
        two(number(seed, 2), does, number(seed, 2))
    }

    fn number(seed: &mut u64, deep: u64) -> Said {
        match drawn(seed, if deep > 0 { 4 } else { 2 }) {
            0 => Said::Own(drawn(seed, 4)),
            1 => {
                let word = usize::try_from(drawn(seed, 171)).unwrap();
                Said::Words(word..word + 1)
            }
            sum => {
                let (a, b) = (number(seed, deep - 1), number(seed, deep - 1));
                Said::Two(Box::new(a), if sum == 2 { Does::Add } else { Does::Take }, Box::new(b))
            }
        }
    }

    /// The program made of a condition says what the condition says, for a thousand of them and lists of few values.
    /// Of the longest, with 200 steps and more, a few do not fit.
    #[test]
    fn a_program_says_what_its_text_says() {
        let (mut seed, mut told, mut long) = (7, [0; 2], 0);
        for _ in 0..1_000 {
            let needs: Vec<_> = (0..=drawn(&mut seed, 3)).map(|_| (String::new(), condition(&mut seed, 2))).collect();
            let Some(program) = compiled(&needs) else {
                long += 1;
                continue;
            };
            for _ in 0..8 {
                let list =
                    std::array::from_fn(|_| [0, 0, 0, 1, 2, u64::MAX][usize::try_from(drawn(&mut seed, 6)).unwrap()]);
                let holds = needs.iter().all(|(_, said)| said.value(&list) == Some(1));
                assert_eq!(program.allows(&list), holds, "{needs:?}");
                told[usize::from(holds)] += 1;
            }
        }
        assert!(told.iter().all(|times| *times > 1_000) && long < 20, "{told:?}, {long} did not fit");
    }

    /// The programs of version 1: a change of any takes the next version.
    #[test]
    fn a_text_makes_the_same_program_every_time() {
        let id = |text| u64::from_be_bytes(*Rule::read(text).expect("a rule").program.id().first_chunk().unwrap());
        let ids = [0xf6cd_591e_0e5d_f5da, 0xd773_13f6_9e1f_e3ba, 0xe56e_7dd1_0c67_baf5];
        assert_eq!((VERSION, [ESCROW, ALLOWANCE, PARTS].map(id)), (1, ids));
    }

    #[test]
    fn what_is_no_rule_is_refused_with_the_line_it_is_wrong_at() {
        #[rustfmt::skip]
        let wrong = [
            ("",                                             "needs nothing"),
            ("state a",                                      "needs nothing"),
            ("# need taken = 1",                             "needs nothing"),
            ("need taken = 1\ngive all",                     "line 2: begins with 'give'"),
            ("need taken",                                   "line 1: a number is no condition"),
            ("need taken = 1 1",                             "line 1: '1' does not follow"),
            ("need taken = 1 and taken = 1 or taken = 1",    "side by side"),
            ("need (taken = 1",                              "not closed"),
            ("need taken =",                                 "too early"),
            ("need before.a = 1",                            "nothing is called 'before.a'"),
            ("need out5.value = 1",                          "nothing is called 'out5.value'"),
            ("need taken = 281474976710656",                 "below 2^48"),
            ("need secret > caller",                         "not of a size"),
            ("need secret = 1",                              "not of a size"),
            ("need secret + 1 = 1",                          "only single numbers"),
            ("need (taken = 1) = 1",                         "a condition cannot be compared"),
            ("state a:2 b\nneed before.a = after.a\nneed before.a = before.b", "line 3: the two sides"),
            ("state a a",                                    "there twice"),
            ("state a:9 b:8",                                "more than 16 words"),
            ("state a:17",                                   "no number of words"),
            ("state A",                                      "no name"),
            ("need\ttaken = 1",                              "plain characters"),
            ("need taken = 1 # \u{202e}",                    "plain characters"),
        ];
        for (text, why) in wrong {
            let said = Rule::read(text).expect_err(text);
            assert!(said.contains(why), "{text}: {said}");
        }
        let deep = |deep: usize| format!("need {}taken = 1{}", "(".repeat(deep), ")".repeat(deep));
        assert!(Rule::read(&deep(DEEP)).is_ok() && Rule::read(&deep(DEEP + 1)).is_err());
        let long = |times: usize| format!("need {}taken = 1", "secret = caller and ".repeat(times));
        assert!(Rule::read(&long(4)).is_ok());
        assert_eq!(Rule::read(&long(200)).unwrap_err(), "the rule asks for more than a program can do");
        assert!(Rule::read(&format!("need taken = 1\n{}", "#".repeat(TEXT))).is_err());
    }

    /// The words an escrow is asked about: its state before and after, the caller's name and what stays.
    fn escrow(before: [u64; 2], after: Option<[u64; 2]>, caller: u64, stays: u64) -> [u64; LIST] {
        let state = |says: [u64; 2]| {
            let names = [1, 2, 3].map(|name| [name, 7, 7, 7]);
            [names.as_flattened(), &says].concat()
        };
        let (before, on) = (state(before), after.map_or_default(state));
        let goes = u64::from(after.is_some());
        list(&[(0, &before), (16, &on), (64, &[1, 500, 0, goes]), (90, &[stays]), (163, &[caller, 7, 7, 7, 9])])
    }

    #[test]
    fn an_escrow_pays_whom_the_other_or_the_judge_says() {
        let rule = Rule::read(ESCROW).expect("a rule");
        let (buyer, seller, judge) = (1, 2, 3);
        let says = |list: [u64; LIST]| says(&rule, &list);
        for (who, for_seller, for_buyer) in
            [(buyer, true, false), (seller, false, true), (judge, true, true), (4, false, false)]
        {
            assert_eq!(says(escrow([0, 0], Some([1, 0]), who, 500)), for_seller, "{who} for the seller");
            assert_eq!(says(escrow([0, 0], Some([0, 1]), who, 500)), for_buyer, "{who} for the buyer");
            assert!(!says(escrow([0, 0], Some([1, 1]), who, 500)) && !says(escrow([0, 0], Some([0, 0]), who, 500)));
            assert!(!says(escrow([0, 0], Some([1, 0]), who, 499)), "less stays");
            assert!(!says(escrow([0, 0], None, who, 0)), "nothing said yet");
            assert_eq!(says(escrow([1, 0], None, who, 0)), who == seller);
            assert_eq!(says(escrow([0, 1], None, who, 0)), who == buyer);
        }
        // Said for both in numbers whose sum passes 2^64 and comes round to 1.
        for both in [[u64::MAX, 2], [2, u64::MAX]] {
            assert!(!says(escrow([0, 0], Some(both), judge, 500)), "a sum that does not fit is none");
        }
        // Nobody puts another in the seller's place, and a second note of the contract stays out.
        for word in 16..28 {
            let mut other = escrow([0, 0], Some([1, 0]), judge, 500);
            other[word] += 1;
            assert!(!says(other), "word {word}");
        }
        let mut two = escrow([1, 0], None, seller, 0);
        two[77] = 1;
        assert!(!says(two));
    }

    #[test]
    fn an_allowance_is_taken_a_part_at_a_time() {
        let rule = Rule::read(ALLOWANCE).expect("a rule");
        let call = |caller: u64, stays: u64, height: u64, next: u64| {
            let before = [1, 7, 7, 7, 2, 7, 7, 7, 100, 50, 1_000];
            let mut after = before;
            after[10] = next;
            let there = [(64, &[1, 500, 0, 1][..]), (90, &[stays]), (146, &[height]), (163, &[caller, 7, 7, 7])];
            says(&rule, &list(&[&[(0, &before[..]), (16, &after)][..], &there].concat()))
        };
        assert!(call(2, 400, 1_000, 1_050) && call(2, 500, 1_000, 1_050) && call(1, 0, 0, 0));
        assert!(!call(2, 399, 1_000, 1_050), "more than a part");
        assert!(!call(2, 400, 999, 1_050), "too early");
        assert!(!call(2, 400, 1_000, 1_049) && !call(3, 400, 1_000, 1_050));
    }

    #[test]
    fn a_thing_paid_for_in_parts_goes_when_none_is_left() {
        let rule = Rule::read(PARTS).expect("a rule");
        let call = |caller: u64, left: [u64; 2], held: [u64; 2], stays: [u64; 2]| {
            let state = |left: u64| [2, 7, 7, 7, 1, 7, 7, 7, 100, left];
            let there = [(64, &[1, held[0], held[1], 1][..]), (90, &stays), (163, &[caller, 7, 7, 7])];
            says(&rule, &list(&[&[(0, &state(left[0])[..]), (16, &state(left[1]))][..], &there].concat()))
        };
        let (buyer, seller) = (1, 2);
        assert!(call(buyer, [3, 2], [5, 1], [105, 1]), "a part paid");
        assert!(!call(buyer, [3, 2], [5, 1], [104, 1]) && !call(buyer, [3, 1], [5, 1], [105, 1]));
        assert!(!call(buyer, [3, 2], [5, 1], [105, 0]) && !call(seller, [3, 2], [5, 1], [105, 1]));
        assert!(!call(seller, [1, 1], [205, 1], [0, 1]) && !call(buyer, [1, 1], [205, 1], [205, 0]), "a part is left");
        assert!(call(buyer, [0, 0], [305, 1], [305, 0]) && call(seller, [0, 0], [305, 1], [0, 1]));
        assert!(!call(buyer, [0, 0], [305, 1], [304, 0]) && !call(seller, [0, 0], [305, 1], [0, 0]));
        assert!(!call(buyer, [0, u64::MAX], [305, 1], [405, 1]), "none is left to take away from");
    }
}
