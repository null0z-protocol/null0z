use super::*;

/// The number as WebAssembly writes it.
fn leb(mut n: u32) -> Vec<u8> {
    let mut all = vec![];
    loop {
        let byte = n.to_le_bytes()[0] & 127;
        n >>= 7;
        if n == 0 {
            return [all, vec![byte]].concat();
        }
        all.push(byte | 128);
    }
}

fn long(what: &[u8]) -> Vec<u8> {
    [leb(what.len().try_into().unwrap()), what.to_vec()].concat()
}

/// A part of a program: its number, how many are in it, and those.
fn part(id: u8, items: &[Vec<u8>]) -> Vec<u8> {
    [vec![id], long(&[leb(items.len().try_into().unwrap()), items.concat()].concat())].concat()
}

/// Steps of WebAssembly, by the names its text form has.
#[rustfmt::skip]
mod op {
    pub const UNREACHABLE: u8 = 0x00;
    pub const LOOP: [u8; 2]   = [0x03, 0x40];
    pub const END: u8         = 0x0b;
    pub const BR: [u8; 2]     = [0x0c, 0];
    pub const DROP: u8        = 0x1a;
    pub const LOCAL: [u8; 2]  = [0x20, 0];
    pub const LOAD: [u8; 3]   = [0x28, 2, 0];
    pub const GROW: [u8; 2]   = [0x40, 0];
    pub const EQ: u8          = 0x46;
    /// The chain's four, then the program's own two.
    pub const GET: [u8; 2]    = [0x10, 0];
    pub const SET: [u8; 2]    = [0x10, 1];
    pub const ASK: [u8; 2]    = [0x10, 2];
    pub const HASH: [u8; 2]   = [0x10, 3];
    pub const RUN: [u8; 2]    = [0x10, 5];
}

/// The number on the stack.
fn n(n: u32) -> Vec<u8> {
    let mut n = i64::from(n.cast_signed());
    let mut all = vec![0x41];
    loop {
        let byte = n.to_le_bytes()[0] & 127;
        n >>= 7;
        if (n == 0 && byte & 64 == 0) || (n == -1 && byte & 64 != 0) {
            all.push(byte);
            return all;
        }
        all.push(byte | 128);
    }
}

/// Where the words are put.
const WORDS: u32 = 1_024;

/// The parts of a program whose `run` is these steps.
struct Made {
    types: Vec<Vec<u8>>,
    imports: Vec<Vec<u8>>,
    memory: Vec<Vec<u8>>,
    exports: Vec<Vec<u8>>,
    start: Vec<u8>,
    run: Vec<u8>,
    /// How many values of its own `run` has beside its word.
    values: u32,
    /// Functions beside its two, of no words and no answer, by their steps.
    more: Vec<Vec<u8>>,
}

fn made(run: &[Vec<u8>]) -> Made {
    let takes = |many: u32, gives: &[u8]| [vec![0x60], long(&vec![0x7f; many as usize]), long(gives)].concat();
    let named = |name: &str, kind: [u8; 2]| [long(name.as_bytes()), kind.to_vec()].concat();
    let import = |(name, of): (&str, u8)| [long(b"chain"), named(name, [0, of])].concat();
    Made {
        types: vec![takes(4, &[0x7f]), takes(4, &[]), takes(2, &[]), takes(3, &[]), takes(1, &[0x7f]), takes(0, &[])],
        imports: [("get", 0), ("set", 1), ("ask", 2), ("hash", 3)].map(import).into(),
        memory: vec![vec![1, 2, 2]],
        exports: vec![named("memory", [2, 0]), named("place", [0, 4]), named("run", [0, 5])],
        start: vec![],
        run: run.concat(),
        values: 0,
        more: vec![],
    }
}

impl Made {
    fn bytes(&self) -> Vec<u8> {
        let body = |steps: &[u8]| long(&[&[0], steps, &[op::END]].concat());
        let run = long(&[vec![1], leb(self.values), vec![0x7f], self.run.clone(), vec![op::END]].concat());
        let kinds: Vec<_> = [4, 4].into_iter().chain(self.more.iter().map(|_| 5)).map(|kind| vec![kind]).collect();
        let bodies: Vec<_> =
            [body(&n(WORDS)), run].into_iter().chain(self.more.iter().map(|steps| body(steps))).collect();
        [
            b"\0asm\x01\0\0\0".to_vec(),
            part(1, &self.types),
            part(2, &self.imports),
            part(3, &kinds),
            part(5, &self.memory),
            part(7, &self.exports),
            self.start.clone(),
            part(10, &bodies),
        ]
        .concat()
    }
}

/// What a program of these steps says to these words, with nothing under the first four of them and under keys of zeros.
fn says(run: &[Vec<u8>], words: &[u8]) -> Ran {
    let zeros = [1, 4, 9, 10, 20, 128].map(|long| vec![0; long]);
    let first = words[..words.len().min(4)].to_vec();
    calls(run, words, zeros.into_iter().chain([first]).map(|key| (key, None)).collect(), 10_000_000)
}

fn read(bytes: &[u8]) -> Program {
    Program::read(bytes).unwrap().expect("a program")
}

fn calls(run: &[Vec<u8>], words: &[u8], named: Kept, most: u64) -> Ran {
    read(&made(run).bytes()).run(words, named, most).expect("memory")
}

fn yes() -> Vec<u8> {
    n(1)
}

/// Keeps the words, all of them, under a key of their first four bytes.
fn keeps() -> Vec<u8> {
    [n(WORDS), n(4), n(WORDS), op::LOCAL.into(), op::SET.into()].concat()
}

#[test]
fn a_yes_keeps_what_was_set_and_asks_what_was_asked_in_order() {
    let asks = |from: u32, long: u32| [n(WORDS + from), n(long), op::ASK.into()].concat();
    let ran = says(&[keeps(), asks(4, 2), asks(0, 1), yes()], b"key and value");
    let kept = Kept::from([(b"key ".to_vec(), Some(b"key and value".to_vec()))]);
    assert_eq!(ran.said, Said::Yes(kept, vec![b"an".to_vec(), b"k".to_vec()]));
    // Set to no bytes, there is nothing under the key any more.
    let ends = [n(WORDS), n(4), n(0), n(0), op::SET.into()].concat();
    assert_eq!(says(&[keeps(), ends, yes()], b"key!").said, Said::Yes([(b"key!".to_vec(), None)].into(), vec![]));
}

#[test]
fn whatever_is_not_a_yes_keeps_nothing() {
    let deep = [op::LOCAL.to_vec(), op::RUN.into()].concat();
    for (why, ends) in [
        ("a no", n(0)),
        ("another number", n(2)),
        ("it stops", [vec![op::UNREACHABLE], yes()].concat()),
        ("it runs for ever", [&op::LOOP[..], &op::BR, &[op::END], &yes()].concat()),
        ("it calls itself for ever", deep),
        ("it reads outside its memory", [n(131_072), op::LOAD.into(), vec![op::DROP], yes()].concat()),
        ("it hands over what is outside", [n(131_071), n(2), op::ASK.into(), yes()].concat()),
        ("and past the last number", [n(u32::MAX), n(2), op::ASK.into(), yes()].concat()),
        ("it has a hash put outside", [n(0), n(1), n(131_009), op::HASH.into(), yes()].concat()),
        ("its value is too long", [n(WORDS), n(4), n(0), n(1_025), op::SET.into(), yes()].concat()),
        ("its key is too long", [n(0), n(129), n(0), n(1), op::SET.into(), yes()].concat()),
    ] {
        assert_eq!(says(&[keeps(), ends], b"key!").said, Said::No, "{why}");
    }
    let longest = [n(0), n(128), n(0), n(1_024), op::SET.into(), yes()].concat();
    assert!(matches!(says(&[longest], b"").said, Said::Yes(..)));
    let put = [n(0), n(1), n(131_008), op::HASH.into(), yes()].concat();
    assert!(matches!(says(&[put], b"").said, Said::Yes(..)));
}

#[test]
fn a_program_calls_itself_so_deep_and_no_deeper() {
    // Calls itself as many times as there are words, each time with so many values of its own.
    let deep = |values: u32, times: usize| {
        let less = [op::LOCAL.to_vec(), n(1), vec![0x6b], op::RUN.into()].concat();
        let mut made = made(&[op::LOCAL.into(), vec![0x45, 0x04, 0x7f], yes(), vec![0x05], less, vec![op::END]]);
        made.values = values;
        let ran = read(&made.bytes()).run(&vec![0; times], Kept::new(), 100_000_000).unwrap();
        matches!(ran.said, Said::Yes(..))
    };
    assert_eq!((deep(0, 999), deep(0, 1_000)), (true, false));
    let most = (1..1_000).take_while(|times| deep(1_000, *times)).last();
    assert_eq!(most, Some(122), "with 1,000 values each time there is no more room for them");
}

#[test]
fn a_program_reads_what_the_call_named_and_what_it_wrote_and_nothing_else() {
    // Hands over the value under the words, once with how long it is.
    let reads = |most: u32| {
        let gets = [n(WORDS), op::LOCAL.into(), n(0), n(most), op::GET.into()].concat();
        [gets, vec![0x36, 2, 0]].concat()
    };
    // The place of the length is on the stack before the length is.
    let program = |most| vec![n(512), reads(most), n(0), n(3), op::ASK.into(), n(512), n(4), op::ASK.into(), yes()];
    let named = |value: Option<&[u8]>| Kept::from([(b"key".to_vec(), value.map(<[u8]>::to_vec))]);
    let asked = |most, value| match calls(&program(most), b"key", named(value), 1_000_000).said {
        Said::Yes(kept, asks) if kept.is_empty() => asks,
        other => panic!("{other:?}"),
    };
    let told = |value: &[u8], long: u32| vec![value.to_vec(), long.to_le_bytes().to_vec()];
    assert_eq!(asked(3, Some(b"abc")), told(b"abc", 3));
    assert_eq!(asked(2, Some(b"abc")), told(&[0; 3], 3), "too long for the place: its length alone");
    assert_eq!(asked(3, None), told(&[0; 3], u32::MAX));
    assert_eq!(calls(&program(3), b"yek", named(None), 1_000_000).said, Said::Unnamed(b"yek".to_vec()));
    let writes = [n(WORDS), n(3), n(0), n(1), op::SET.into(), yes()];
    assert_eq!(says(&writes, b"keys").said, Said::Unnamed(b"key".to_vec()), "it writes no other key either");
    // What it wrote itself it reads.
    let first = [n(WORDS), n(3), n(WORDS), n(2), op::SET.into()].concat();
    let ran = says(&[vec![first], program(3)].concat(), b"key").said;
    assert!(matches!(ran, Said::Yes(_, asks) if asks == told(b"ke\0", 2)));
}

#[test]
fn a_hash_is_the_chains_own() {
    let program = [n(WORDS), op::LOCAL.into(), n(0), op::HASH.into(), n(0), n(64), op::ASK.into(), yes()];
    let Said::Yes(_, asks) = says(&program, b"some words").said else { panic!("a yes") };
    assert_eq!(asks, [hash(Tag::Contract, &[b"some words"]).to_vec()]);
}

#[test]
fn a_call_hands_back_no_more_than_there_is_room_for() {
    // The key of 4 bytes counts too, and so does each time.
    let page = 65_536;
    let asks = |long| [n(0), n(long), op::ASK.into()].concat();
    let sets = |long| [n(0), n(4), n(0), n(long), op::SET.into()].concat();
    for (last, fits) in [(sets(1_020), true), (sets(1_021), false), (asks(1_024), true), (asks(1_025), false)] {
        let said = says(&[asks(page), asks(page), asks(page), asks(page - 1_024), last, yes()], b"").said;
        assert_eq!(matches!(said, Said::Yes(..)), fits);
    }
}

#[test]
fn steps_are_the_same_every_time_and_each_thing_has_its_price() {
    let steps = |run: &[Vec<u8>], words: &[u8]| says(run, words).steps;
    let idle = steps(&[yes()], b"");
    let long = u64::try_from(made(&[yes()]).bytes().len()).unwrap();
    // The machine, two pages, the program's bytes, the seven keys; then the few steps it has. Another number is another rule.
    assert_eq!(idle - 10_000 - 2 * 6_000 - long - 7 * 500 - 172, 4);
    let handed = |words: &[u8], named: Kept| calls(&[yes()], words, named, 1_000_000).steps;
    let named = |long| Kept::from([(vec![1; 10], Some(vec![7; long]))]);
    assert_eq!(handed(&[0; 1_000], Kept::new()), handed(b"", Kept::new()) + 1_000);
    assert_eq!(handed(b"", named(90)), handed(b"", Kept::new()) + 500 + 100);
    let more = |adds: &[Vec<u8>], than: &[Vec<u8>]| {
        let with =
            |run: &[Vec<u8>]| steps(&[run, &[yes()]].concat(), b"") - u64::try_from(made(run).bytes().len()).unwrap();
        with(adds) - with(than)
    };
    let ask = |long| vec![n(0), n(long), op::ASK.to_vec()];
    assert_eq!(more(&ask(60), &ask(10)), 50 * 16);
    let got = |long: usize, most: u32| {
        let gets = [n(0), n(1), n(0), n(most), op::GET.into(), vec![op::DROP], yes()];
        calls(&gets, b"", [(vec![0], Some(vec![7; long]))].into(), 1_000_000).steps
    };
    // Each byte is paid for as the machine is handed it, and again as it is copied, which one too long is not.
    assert_eq!((got(60, 60) - got(10, 60), got(61, 60) - got(0, 60)), (2 * 50, 61));
    let set = |key, long| vec![n(0), n(key), n(0), n(long), op::SET.to_vec()];
    assert_eq!((more(&set(20, 1), &set(10, 1)), more(&set(9, 60), &set(9, 10))), (10, 50 * 16));
    let hash = |long| vec![n(0), n(long), n(0), op::HASH.to_vec()];
    assert_eq!(more(&hash(60), &hash(10)), 200);
    // One and the same shape, so what is left between them is what the chain asks for each.
    let two = |of: [u8; 2], drops: &[u8]| vec![n(0), n(0), of.to_vec(), drops.to_vec()];
    assert!(more(&two(op::ASK, &[]), &[]) >= 100);
    assert!(more(&hash(0), &[]) >= 450);
}

#[test]
fn a_call_with_too_few_steps_is_a_no() {
    let program = read(&made(&[keeps(), yes()]).bytes());
    let ran = |most| program.run(b"key!", [(b"key!".to_vec(), None)].into(), most).unwrap();
    let Ran { steps, said: Said::Yes(..) } = ran(1_000_000) else { panic!("a yes") };
    assert!(matches!(ran(steps), Ran { steps: all, said: Said::Yes(..) } if all == steps));
    for most in [0, 1, 10_000, steps - 100, steps - 1] {
        assert_eq!(ran(most).said, Said::No, "{most}");
        assert!(ran(most).steps <= most);
    }
}

#[test]
fn a_program_pays_for_all_its_memory_and_gets_no_more() {
    let ran = |pages: u8| {
        let mut made = made(&[n(1), op::GROW.into(), n(u32::MAX), vec![op::EQ]]);
        made.memory = vec![vec![1, pages, pages]];
        read(&made.bytes()).run(b"", Kept::new(), 1_000_000).unwrap()
    };
    assert!([ran(1), ran(2)].iter().all(|ran| matches!(ran.said, Said::Yes(..))), "it was told there is no more");
    assert_eq!(ran(2).steps, ran(1).steps + 6_000);
}

#[test]
fn a_program_is_refused_unless_it_is_as_it_has_to_be() {
    let is = |change: &dyn Fn(&mut Made)| {
        let mut made = made(&[yes()]);
        change(&mut made);
        Program::read(&made.bytes()).unwrap().is_some()
    };
    assert!(is(&|_| {}));
    let point = |made: &mut Made| made.run = [&[0x43, 0, 0, 0, 0, op::DROP][..], &yes()].concat();
    assert!(!is(&point), "a number with a point");
    let newer = |steps: &[u8]| {
        let steps = steps.to_vec();
        move |made: &mut Made| made.run = steps.clone()
    };
    assert!(!is(&newer(&[&[0xd0, 0x70, op::DROP][..], &yes()].concat())), "a name of a function as a value");
    assert!(!is(&newer(&[&op::LOCAL[..], &[0x12, 5]].concat())), "a call in place of its caller");
    assert!(is(&newer(&[&n(0)[..], &n(0), &n(0), &[0xfc, 11, 0], &yes()].concat())), "bytes filled all at once");
    assert!(!is(&|made| made.run = vec![0x7e]), "no program at all");
    assert!(!is(&|made| made.memory = vec![vec![0, 1]]), "memory with no most");
    assert!(!is(&|made| made.memory = vec![vec![1, 1, 2]]), "memory that may grow");
    assert!(is(&|made| made.memory = vec![vec![1, 64, 64]]));
    assert!(!is(&|made| made.memory = vec![vec![1, 65, 65]]), "too much memory");
    assert!(!is(&|made| made.memory.push(vec![1, 1, 1])), "two memories");
    for lacks in 0..3 {
        assert!(!is(&|made| drop(made.exports.remove(lacks))), "{lacks}");
    }
    assert!(!is(&|made| made.exports[2] = [long(b"run"), vec![0, 0]].concat()), "a run of another form");
    let other = |name: &[u8]| [long(b"chain"), long(name), vec![0, 0]].concat();
    assert!(!is(&|made| made.imports[0] = other(b"time")), "asks for what the chain does not have");
    assert!(!is(&|made| made.imports[0] = other(b"ask")), "or has in another form");
    assert!(is(&|made| made.more = vec![vec![]]));
    let begins = |made: &mut Made| (made.more, made.start) = (vec![vec![]], vec![8, 1, 6]);
    assert!(!is(&begins), "what begins by itself");
    // 40 bytes a function, once they are 1,000 together: reading one costs the same however short it is.
    let crowd = |each: usize| move |made: &mut Made| made.more = vec![[1].repeat(each); 100];
    assert!(is(&crowd(45)) && !is(&crowd(30)), "a crowd of tiny functions");
}

#[test]
fn a_program_has_a_longest_length() {
    // A part no program needs, which only makes it longer.
    let padded = |to: usize| {
        let bytes = made(&[yes()]).bytes();
        let pad = |more: usize| [&bytes[..], &[0], &long(&[&[1, b'x'][..], &vec![0; more]].concat())].concat();
        let short = pad(100_000).len();
        pad(100_000 + to - short)
    };
    assert_eq!(padded(SIZE).len(), SIZE);
    assert!(Program::read(&padded(SIZE)).unwrap().is_some());
    assert!(Program::read(&padded(SIZE + 1)).unwrap().is_none());
}

#[test]
fn a_fault_of_the_machine_is_a_no() {
    assert_eq!(no_fault(7, || [1, 2][std::hint::black_box(2)]), 7);
    assert_eq!(no_fault(7, || 1), 1);
}

#[test]
fn want_of_memory_is_no_answer() {
    let short = |why: Error| super::short(&why);
    assert!(short(TrapCode::OutOfSystemMemory.into()));
    assert!(short(MemoryError::OutOfSystemMemory.into()) && short(TableError::OutOfSystemMemory.into()));
    assert!(!short(TrapCode::OutOfFuel.into()) && !short(MemoryError::ResourceLimiterDeniedAllocation.into()));
    assert!(!short(Error::new("out of system memory")), "a program's own");
    assert!(Module::new(&engine(), b"no program").is_err_and(|why| !short(why)));
}
