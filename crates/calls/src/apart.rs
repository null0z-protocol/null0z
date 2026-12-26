//! The machine as a process of its own (spec: "Full contracts"). It runs a block's programs with no key, file or link in
//! its memory. The node that started it does everything but the programs over again on its own numbers, and stops rather
//! than go on if the two come to different ends. The node starts that process itself, or speaks to one that the system
//! runs under a user of its own.

use crate::wire::Wire;
use crate::{ASKED, Call, Contract, Done, Unnamed, does, tries};
use hash::{Digest, Tag, hash};
use keys::TAddr;
use machine::{Broken, Kept, Program, Ran, Said};
use std::collections::BTreeMap;
use std::io::{self, ErrorKind, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, PoisonError};
use tx::{Full, To, full};

/// The most bytes of a message, either way: more than a block's steps can make.
const MOST: u64 = 200_000_000;

/// The contracts of a block's calls, by their addresses.
pub type Contracts = BTreeMap<TAddr, Contract>;

/// What a node sends: the height and the time before it, the programs of the contracts the calls name, those contracts, and of each call the
/// contract, who calls and the call's bytes.
type Job = ((u64, u64), (Vec<Vec<u8>>, (Contracts, Vec<(TAddr, (TAddr, Vec<u8>))>)));

/// What runs programs: a process of its own, or this one.
#[derive(Default)]
pub struct Machine(Option<Mutex<Apart>>);

impl Machine {
    /// Runs them in this process, which must hold nothing worth taking: a test's.
    #[must_use]
    pub fn here() -> Self {
        Self(None)
    }

    /// Runs them in the process that `command` starts, which does nothing but [`serves`].
    #[must_use]
    pub fn apart(mut command: Command) -> Self {
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        Self::opened(move || {
            let mut child = command.spawn()?;
            let (to, from) = (child.stdin.take(), child.stdout.take());
            let (to, from) = to.zip(from).ok_or(ErrorKind::BrokenPipe)?;
            Ok(Line { to: Box::new(to), from: Box::new(from), child: Some(child) })
        })
    }

    /// Runs them behind what `connects` reaches, a process that something else starts for each connection and that does
    /// nothing but [`serves`]: what is said to it goes into the first of the two, and its answer comes from the second.
    #[must_use]
    pub fn reached<T: Write + Send + 'static, F: Read + Send + 'static>(
        connects: impl Fn() -> io::Result<(T, F)> + Send + 'static,
    ) -> Self {
        Self::opened(move || connects().map(|(to, from)| Line { to: Box::new(to), from: Box::new(from), child: None }))
    }

    fn opened(opens: impl FnMut() -> io::Result<Line> + Send + 'static) -> Self {
        Self(Some(Mutex::new(Apart { opens: Box::new(opens), line: None, last: None })))
    }

    /// Does a block's calls as [`does`] does, and gives beside how each ended what the block says of it ([`results`]).
    /// `programs` are those of the contracts that the calls name.
    ///
    /// # Errors
    /// [`Broken`] if this computer has not the memory for it, or the process ended twice, or came twice to another end than
    /// this one does. `contracts` then mean nothing.
    pub fn does(
        &self,
        now: (u64, u64),
        contracts: &mut Contracts,
        programs: &[Vec<u8>],
        calls: &[Call<'_>],
    ) -> Result<(Vec<Done>, Vec<u8>), Broken> {
        match &self.0 {
            None => {
                let (done, _) = runs(now, contracts, programs, calls)?;
                let results = results(&done, contracts);
                Ok((done, results))
            }
            Some(apart) => {
                let mut apart = apart.lock().unwrap_or_else(PoisonError::into_inner);
                apart.does(now, contracts, programs, calls)
            }
        }
    }
}

/// The process that runs programs for a node, reached when it is first needed and anew whenever it has ended.
struct Apart {
    opens: Box<dyn FnMut() -> io::Result<Line> + Send>,
    line: Option<Line>,
    /// The last block's calls and the answer: whoever makes a block, or looks at it with the chain let go, comes with
    /// the same ones again.
    last: Option<(Vec<u8>, Vec<u8>)>,
}

impl Apart {
    fn does(
        &mut self,
        now: (u64, u64),
        contracts: &mut Contracts,
        programs: &[Vec<u8>],
        calls: &[Call<'_>],
    ) -> Result<(Vec<Done>, Vec<u8>), Broken> {
        let sent = calls.iter().map(|call| (call.to, (call.by, call.full.encode()))).collect();
        let job: Job = (now, (programs.to_vec(), (contracts.clone(), sent)));
        let mut bytes = vec![];
        job.put(&mut bytes);
        for _ in 0..2 {
            let mut after = contracts.clone();
            let known = self.last.take().filter(|(job, _)| *job == bytes).map(|(_, answer)| answer);
            if let Some(answer) = known.or_else(|| self.asks(&bytes).ok().flatten())
                && let Some(done) = again(now, &mut after, calls, &answer)
            {
                (*contracts, self.last) = (after, Some((bytes, answer)));
                return Ok(done);
            }
            self.line = None;
        }
        Err(Broken)
    }

    fn asks(&mut self, job: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let line = match &mut self.line {
            Some(line) => line,
            none => none.insert((self.opens)()?),
        };
        say(&mut line.to, job)?;
        hear(&mut line.from)
    }
}

/// A line to such a process. The process ends with it: it is ended here if the node started it, and else hears that nothing
/// more comes.
struct Line {
    to: Box<dyn Write + Send>,
    from: Box<dyn Read + Send>,
    child: Option<Child>,
}

impl Drop for Line {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            // It may have ended by itself.
            let _ = child.kill().and_then(|()| child.wait());
        }
    }
}

/// What the process does: answers each block's calls until there are no more.
///
/// # Errors
/// If this computer has not the memory for one of them, or what it hears is no message of a node's. It then ends.
pub fn serves(mut from: impl Read, mut to: impl Write) -> io::Result<()> {
    while let Some(job) = hear(&mut from)? {
        say(&mut to, &answers(&job).ok_or(ErrorKind::InvalidData)?)?;
    }
    Ok(())
}

/// What every program said, in the order they were run, and what it all came to ([`results`]).
fn answers(mut job: &[u8]) -> Option<Vec<u8>> {
    let (now, (programs, (mut contracts, calls))) = Job::get(&mut job)?;
    let fulls: Vec<_> = calls.iter().map(|(_, (_, full))| Full::decode(&mut &full[..])).collect::<Option<_>>()?;
    let calls: Vec<_> = calls.iter().zip(&fulls).map(|((to, (by, _)), full)| Call { to: *to, by: *by, full }).collect();
    let (done, said) = runs(now, &mut contracts, &programs, &calls).ok()?;
    let mut b = vec![];
    (said, results(&done, &contracts)).put(&mut b);
    Some(b)
}

/// Does the calls and runs their programs here. Gives how each call ended, and what each program said, in the order they
/// were run.
fn runs(
    now: (u64, u64),
    contracts: &mut Contracts,
    programs: &[Vec<u8>],
    calls: &[Call<'_>],
) -> Result<(Vec<Done>, Vec<Ran>), Broken> {
    let (mut run, mut said) = (runner(programs, calls), vec![]);
    let done = does(now, contracts, calls, |program, words, named, most| {
        let ran = run(program, words, named, most)?;
        said.push(ran.clone());
        Ok(ran)
    })?;
    Ok((done, said))
}

/// Does one call here, before anybody signs it, and says beside how it ended what it still has to name ([`tries`]).
///
/// # Errors
/// [`Broken`] if this computer has not the memory for it, or a program of a contract it comes to is not among `programs`.
pub fn tried(
    now: (u64, u64),
    contracts: &mut Contracts,
    programs: &[Vec<u8>],
    call: &Call<'_>,
) -> Result<(Done, Option<Unnamed>), Broken> {
    tries(now, contracts, call, &mut runner(programs, std::slice::from_ref(call)))
}

/// What runs these programs, and those the calls put on the chain, each read when it is first called.
fn runner<'a>(
    programs: &'a [Vec<u8>],
    calls: &[Call<'a>],
) -> impl FnMut(&Digest, &[u8], Kept, u64) -> Result<Ran, Broken> + use<'a> {
    let new = calls.iter().filter_map(|call| if let To::New(new) = &call.full.to { Some(new) } else { None });
    let bytes: BTreeMap<_, _> = programs.iter().chain(new).map(|bytes| (full::program(bytes), bytes)).collect();
    let mut read = BTreeMap::new();
    move |program, words, named, most| {
        if !read.contains_key(program) {
            read.insert(*program, Program::read(bytes.get(program).ok_or(Broken)?)?);
        }
        match &read[program] {
            Some(program) => program.run(words, named, most),
            None => Ok(Ran { steps: most, said: Said::No }),
        }
    }
}

/// Does the calls with what the process says its programs said: none if it comes to anything else than the process did.
fn again(
    now: (u64, u64),
    contracts: &mut Contracts,
    calls: &[Call<'_>],
    mut answer: &[u8],
) -> Option<(Vec<Done>, Vec<u8>)> {
    let (runs, came_to) = <(Vec<Ran>, Vec<u8>)>::get(&mut answer).filter(|_| answer.is_empty())?;
    let mut runs = runs.into_iter();
    let done = does(now, contracts, calls, |_, _, _, _| runs.next().ok_or(Broken)).ok()?;
    (runs.next().is_none() && results(&done, contracts) == came_to).then_some((done, came_to))
}

/// What a block says of its calls: how each ended, and behind them the hash of what the contracts have then, as far as
/// the calls named it. Whoever reads the block sees what came out, and no two nodes go on from different stores.
#[must_use]
pub fn results(done: &[Done], contracts: &Contracts) -> Vec<u8> {
    let (mut b, mut have) = (vec![], vec![]);
    (done.len() as u64).put(&mut b);
    for one in done {
        one.put(&mut b);
    }
    contracts.put(&mut have);
    b.extend(hash(Tag::Calls, &[&have]));
    b
}

/// How each of a block's calls ended, as it says so ([`results`]).
#[must_use]
pub fn ended(mut results: &[u8]) -> Option<Vec<Done>> {
    let (done, _) = <(Vec<Done>, Digest)>::get(&mut results)?;
    results.is_empty().then_some(done)
}

/// The most bytes that how a call ends takes in a block: a yes no more than its requests, which take steps by the byte,
/// and a no what it was given.
#[must_use]
pub fn longest(full: &Full) -> usize {
    let (head, out) = (25, keys::T_ADDR + 9);
    let gives = full.gives.iter().map(|thing| out + thing.encode().len()).sum::<usize>();
    head + out + gives + usize::try_from(full.most / ASKED).unwrap_or(usize::MAX)
}

fn say(to: &mut impl Write, message: &[u8]) -> io::Result<()> {
    to.write_all(&(message.len() as u64).to_le_bytes())?;
    to.write_all(message)?;
    to.flush()
}

/// The next message, or none if there is no more. Memory is taken as it comes in, not as its length says.
fn hear(from: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut long = [0; 8];
    match from.read_exact(&mut long) {
        Err(why) if why.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        read => read?,
    }
    let long = u64::from_le_bytes(long);
    let mut message = vec![];
    let whole = long <= MOST && from.take(long).read_to_end(&mut message)? as u64 == long;
    if whole { Ok(Some(message)) } else { Err(ErrorKind::InvalidData.into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Out;
    use std::collections::BTreeSet;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    const AT: TAddr = [7; keys::T_ADDR];
    const ANN: TAddr = [1; keys::T_ADDR];

    /// A program that says yes, or no, and does nothing else: its three exports, and one page of memory.
    fn program(yes: bool) -> Vec<u8> {
        [
            &b"\0asm\x01\0\0\0\x01\x06\x01\x60\x01\x7f\x01\x7f\x03\x03\x02\0\0\x05\x04\x01\x01\x01\x01"[..],
            b"\x07\x18\x03\x06memory\x02\0\x05place\0\0\x03run\0\x01",
            b"\x0a\x0b\x02\x04\0\x41\0\x0b\x04\0\x41",
            &[u8::from(yes), 0x0b],
        ]
        .concat()
    }

    fn contracts(yes: bool) -> Contracts {
        let (bytes, kept) = (program(yes), [(b"key".to_vec(), vec![5; 9])].into());
        let (program, long) = (full::program(&bytes), bytes.len() as u64);
        [(AT, Contract { program, long, coins: 7, size: 80, kept })].into()
    }

    fn full(to: To) -> Full {
        let (words, gives, names) = (b"words".to_vec(), vec![], [(AT, BTreeSet::from([b"key".to_vec()]))].into());
        let least = (0, vec![]);
        Full { to, words, coins: 5_000, lays: 10_000, gives, back: ANN, least, until: 9, most: 1_000_000, names }
    }

    fn machine() -> Machine {
        let (tests, name) = (std::env::current_exe().unwrap(), format!("machine{}", std::env::consts::EXE_SUFFIX));
        let built = tests.ancestors().map(|at| at.join("examples").join(&name)).find(|at| at.exists());
        Machine::apart(Command::new(built.unwrap()))
    }

    fn child(machine: &Machine) -> Option<Child> {
        machine.0.as_ref().unwrap().lock().unwrap().line.as_mut().and_then(|line| line.child.take())
    }

    #[test]
    fn a_process_does_one_block_after_another_and_is_started_anew() {
        let (at, new) = (full(To::At(AT)), full(To::New(program(true))));
        let calls = [Call { to: AT, by: ANN, full: &at }, Call { to: [9; 48], by: ANN, full: &new }];
        let (machine, mut contracts) = (machine(), contracts(true));
        for block in 1..4 {
            // Dead or alive, it answers the next one.
            if block == 3 {
                child(&machine).unwrap().kill().unwrap();
            }
            let mut also = contracts.clone();
            let (done, results) = machine.does((block, 90), &mut contracts, &[program(true)], &calls).unwrap();
            let same = (done.clone(), results.clone());
            assert_eq!(Machine::here().does((block, 90), &mut also, &[program(true)], &calls), Ok(same));
            assert_eq!((also, ended(&results).as_ref()), (contracts.clone(), Some(&done)));
            assert!(ended(&[&results[..], b"x"].concat()).is_none());
            assert_eq!(
                done.iter().map(|done| done.yes).collect::<Vec<_>>(),
                [true, block == 1],
                "a new one is new once"
            );
            assert_eq!((contracts[&AT].coins, contracts[&[9; 48]].coins), (7 + block * 5_000, 5_000));
        }
        let before = contracts.clone();
        // The same ones again are not run again.
        machine.does((4, 90), &mut contracts.clone(), &[program(true)], &calls).unwrap();
        machine.0.as_ref().unwrap().lock().unwrap().line = None;
        machine.does((4, 90), &mut contracts.clone(), &[program(true)], &calls).unwrap();
        assert!(machine.0.as_ref().unwrap().lock().unwrap().line.is_none());
        machine.does((4, 90), &mut contracts.clone(), &[program(true)], &calls[..1]).unwrap();
        assert_eq!(machine.does((4, 90), &mut contracts, &[], &calls[..1]), Err(Broken), "it was not told the program");
        assert_eq!(contracts, before);
        let none = Machine::apart(Command::new("no such program"));
        assert_eq!(none.does((4, 90), &mut contracts, &[program(true)], &calls), Err(Broken));
    }

    #[test]
    fn a_machine_that_something_else_runs_is_reached_anew_whenever_it_is_gone() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        // Each connection has a machine of its own, and the first two are gone after one block.
        let serves = thread::spawn(move || {
            for (n, stream) in listener.incoming().take(3).enumerate() {
                let stream = stream.unwrap();
                if n < 2 {
                    let answer = answers(&hear(&mut &stream).unwrap().unwrap()).unwrap();
                    say(&mut &stream, &answer).unwrap();
                } else {
                    super::serves(&stream, &stream).unwrap();
                }
            }
        });
        let machine = Machine::reached(move || TcpStream::connect(at).and_then(|to| Ok((to.try_clone()?, to))));
        let (at, mut contracts) = (full(To::At(AT)), contracts(true));
        let calls = [Call { to: AT, by: ANN, full: &at }];
        for block in 1..6 {
            let (done, _) = machine.does((block, 90), &mut contracts, &[program(true)], &calls).unwrap();
            assert!(done[0].yes && contracts[&AT].coins == 7 + block * 5_000);
        }
        // It ends when the node lets go of it.
        drop(machine);
        serves.join().unwrap();
        let nobody = Machine::reached(|| Err::<(TcpStream, TcpStream), _>(ErrorKind::NotFound.into()));
        assert_eq!(nobody.does((6, 90), &mut contracts, &[program(true)], &calls), Err(Broken));
    }

    #[test]
    fn a_node_believes_no_more_than_what_programs_said() {
        let (full, mut b) = (full(To::At(AT)), vec![]);
        let calls = [Call { to: AT, by: ANN, full: &full }];
        let job: Job = ((3, 90), (vec![program(false)], (contracts(false), vec![(AT, (ANN, full.encode()))])));
        job.put(&mut b);
        let answer = answers(&b).unwrap();
        let does = |answer: &[u8]| again((3, 90), &mut contracts(false), &calls, answer);
        assert!(!does(&answer).unwrap().0[0].yes);
        let (runs, came_to) = <(Vec<Ran>, Vec<u8>)>::get(&mut &answer[..]).unwrap();
        let tells = |runs: &[Ran], came_to: &[u8]| {
            let mut b = vec![];
            (runs.to_vec(), came_to.to_vec()).put(&mut b);
            does(&b).is_some()
        };
        let other = |steps, said| [Ran { steps, said }];
        assert!(tells(&runs, &came_to));
        assert!(!tells(&runs, &[]), "another end");
        assert_ne!(results(&[], &contracts(true)), results(&[], &contracts(false)), "what they have is part of it");
        assert!(!tells(&other(runs[0].steps + 1, Said::No), &came_to), "other steps");
        assert!(!tells(&other(u64::MAX, Said::No), &came_to), "more than there were");
        assert!(!tells(&other(runs[0].steps, Said::Yes(Kept::new(), vec![])), &came_to));
        assert!(!tells(&[], &came_to) && !tells(&[&runs[..], &runs].concat(), &came_to), "too few, too many");
        assert!(does(&answer[1..]).is_none() && does(&[&answer[..], &[0]].concat()).is_none());
    }

    #[test]
    fn a_program_that_cannot_be_read_says_no_and_takes_every_step() {
        let (full, mut b) = (full(To::New(b"no program".to_vec())), vec![]);
        let job: Job = ((3, 90), (vec![], (Contracts::new(), vec![(AT, (ANN, full.encode()))])));
        job.put(&mut b);
        let calls = [Call { to: AT, by: ANN, full: &full }];
        let (done, _) = again((3, 90), &mut Contracts::new(), &calls, &answers(&b).unwrap()).unwrap();
        assert_eq!((done[0].yes, done[0].steps, done[0].outs[0].coins), (false, 1_000_000, 15_000));
    }

    #[test]
    fn what_a_block_says_of_a_call_is_no_longer_than_its_steps_and_what_it_was_given() {
        let boat = tx::Asset::Object { issuer: AT, marks: 0, data: vec![1; 500] };
        let given = Full { coins: 90_000, gives: vec![boat; 2], ..full(To::At(AT)) };
        for (yes, full) in [(true, full(To::At(AT))), (false, full(To::At(AT))), (true, given.clone()), (false, given)]
        {
            let mut contracts = contracts(yes);
            let calls = [Call { to: AT, by: ANN, full: &full }];
            let (done, results) = Machine::here().does((3, 90), &mut contracts, &[program(yes)], &calls).unwrap();
            let long = results.len() - 8 - 64;
            assert!(long <= longest(&full) - usize::try_from(full.most / ASKED).unwrap(), "{long}: {done:?}");
        }
    }

    /// What nobody may read.
    struct Never;

    impl Read for Never {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("it reads on")
        }
    }

    #[test]
    fn whatever_is_written_is_read_again() {
        fn same<T: Wire + PartialEq + std::fmt::Debug>(it: &T) {
            let mut b = vec![];
            it.put(&mut b);
            let mut rest = &b[..];
            assert_eq!(T::get(&mut rest).as_ref(), Some(it));
            assert!(rest.is_empty() && (0..b.len()).all(|to| T::get(&mut &b[..to]).is_none()));
        }
        same(&contracts(true));
        let boat = tx::Asset::Object { issuer: AT, marks: 0, data: b"a boat".to_vec() };
        let outs =
            vec![Out { to: ANN, coins: 5, carries: Some(boat.clone()) }, Out { to: AT, coins: 6, carries: None }];
        same(&vec![Done { yes: true, steps: 7, outs, made: vec![(true, boat)] }]);
        assert!(bool::get(&mut &[2][..]).is_none());
        let wrote = Kept::from([(b"a".to_vec(), None), (vec![], Some(b"value".to_vec()))]);
        for said in [Said::No, Said::Yes(wrote, vec![b"ask".to_vec(), vec![]]), Said::Unnamed(b"key".to_vec())] {
            same(&Ran { steps: 7, said });
        }
        assert!(
            Ran::get(&mut &[&[0; 8][..], &[3]].concat()[..]).is_none() && Option::<u8>::get(&mut &[2, 0][..]).is_none()
        );
        // A map has its keys in order and each once.
        let map = |keys: &[u8]| {
            let mut b = vec![];
            keys.iter().map(|key| (*key, 0u8)).collect::<Vec<_>>().put(&mut b);
            <BTreeMap<u8, u8> as Wire>::get(&mut &b[..]).is_some()
        };
        assert!(map(&[]) && map(&[1, 2, 3]) && !map(&[2, 1]) && !map(&[1, 1]));
        // A length alone takes no memory.
        assert!(Vec::<Vec<u8>>::get(&mut &u64::MAX.to_le_bytes()[..]).is_none());
        let long = |long: u64| hear(&mut &[&long.to_le_bytes()[..], b"abc"].concat()[..]);
        assert_eq!((long(3).unwrap(), hear(&mut &[][..]).unwrap()), (Some(b"abc".to_vec()), None));
        assert!(long(4).is_err() && long(u64::MAX).is_err());
        // Of one that is too long nothing is read.
        assert!(hear(&mut (MOST + 1).to_le_bytes().chain(Never)).is_err());
    }
}
