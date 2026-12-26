use super::*;
use hash::{Tag, hash};
use std::collections::BTreeSet;
use tx::Token;

const ANN: TAddr = [1; keys::T_ADDR];
const POOL: TAddr = [7; keys::T_ADDR];
const SHOP: TAddr = [8; keys::T_ADDR];
const NEW: TAddr = [9; keys::T_ADDR];

fn coin(issuer: TAddr, count: u64) -> Asset {
    Asset::Token(Token { issuer, name: *b"oars\0\0\0\0\0\0\0\0\0\0\0\0", marks: 0, places: 0 }, count)
}

fn boat(issuer: TAddr) -> Asset {
    Asset::Object { issuer, marks: 0, data: b"a boat".to_vec() }
}

/// The hash that stands for a contract's program here.
fn program(of: TAddr) -> Digest {
    [of[0]; 64]
}

/// Two contracts with coins enough, each with 50 of the pool's token and nothing else.
fn two() -> BTreeMap<TAddr, Contract> {
    let kept = BTreeMap::from([(thing(&coin(POOL, 1)), 50u64.to_le_bytes().to_vec())]);
    [POOL, SHOP]
        .map(|at| {
            (at, Contract { program: program(at), long: 1_000, coins: 1_000_000, size: 1_073, kept: kept.clone() })
        })
        .into()
}

/// A call to one of the two that names all either may touch.
fn call(to: TAddr, words: &[u8]) -> Full {
    let things = [coin(POOL, 1), coin(SHOP, 1), boat(POOL), boat(SHOP)].map(|asset| thing(&asset));
    let keys: BTreeSet<_> = things.into_iter().chain([b"key".to_vec(), vec![0, 1]]).collect();
    Full {
        to: To::At(to),
        words: words.to_vec(),
        coins: 100_000,
        lays: 0,
        gives: vec![],
        back: ANN,
        least: (0, vec![]),
        until: 9,
        most: 10_000_000,
        names: [POOL, SHOP].map(|at| (at, keys.clone())).into(),
    }
}

/// The steps such a call takes before its first program: for twelve keys and two programs.
const NAMED: u64 = 12 * full::NAME + 2 * 1_000 * full::READ;

/// The steps that these requests take.
fn asking(asks: &[Vec<u8>]) -> u64 {
    asks.iter().map(|ask| ASK + ask.len() as u64 * ASKED).sum()
}

/// The steps of a write to a thing's key, 65 bytes, with so many bytes under it before and after.
fn wrote(bytes: u64) -> u64 {
    (65 + bytes) * WRITE
}

/// The call as a transaction of Ann's brings it, a new contract at the address [`NEW`].
fn anns(full: &Full) -> Call<'_> {
    Call { to: if let To::At(at) = full.to { at } else { NEW }, by: ANN, full }
}

/// What a program is told before a call's own words.
fn head(to: TAddr, by: TAddr, had: u64, coins: u64, gives: &[Asset]) -> Vec<u8> {
    let numbers = [9, 90, had, coins, gives.len() as u64].map(u64::to_le_bytes).concat();
    [&to[..], &by, &numbers, &gives.iter().flat_map(Asset::encode).collect::<Vec<_>>()].concat()
}

fn pays(to: Option<TAddr>, coins: u64, carries: Option<Asset>) -> Vec<u8> {
    let to = to.map_or(vec![0], |to| [&[1][..], &to].concat());
    [&[0][..], &to, &coins.to_le_bytes(), &carries.map_or(vec![], |thing| thing.encode())].concat()
}

fn makes(thing: &Asset) -> Vec<u8> {
    [&[1][..], &thing.encode()].concat()
}

/// Makes it and pays it, in one.
fn issues(to: Option<TAddr>, coins: u64, thing: &Asset) -> Vec<u8> {
    [&[4][..], &pays(to, coins, Some(thing.clone()))[1..]].concat()
}

fn destroys(thing: &Asset) -> Vec<u8> {
    [&[2][..], &thing.encode()].concat()
}

fn asks_of(to: TAddr, coins: u64, gives: &[Asset], words: &[u8]) -> Vec<u8> {
    let listed: Vec<u8> = gives.iter().flat_map(Asset::encode).collect();
    [&[3][..], &to, &coins.to_le_bytes(), &[u8::try_from(gives.len()).unwrap()], &listed, words].concat()
}

/// Does one call at height 9 whose programs say yes to these requests, the pool's and the shop's, each time they are run.
fn done(contracts: &mut BTreeMap<TAddr, Contract>, call: &Full, pool: &[Vec<u8>], shop: &[Vec<u8>]) -> Done {
    let run = |which: &Digest, _: &[u8], _, _| {
        let asks = if *which == program(POOL) { pool } else { shop };
        Ok(Ran { steps: 10, said: Said::Yes(Kept::new(), asks.to_vec()) })
    };
    does((9, 90), contracts, &[anns(call)], run).unwrap().remove(0)
}

/// Whether one call of the pool, which asks for this, is a yes. If not, all is as it was and what it was given comes back.
fn asks(call: &Full, pool: &[Vec<u8>], shop: &[Vec<u8>]) -> bool {
    let mut contracts = two();
    let done = done(&mut contracts, call, pool, shop);
    assert!(done.yes || (contracts == two() && Some(done.outs) == returns(call)));
    done.yes
}

fn count(contracts: &BTreeMap<TAddr, Contract>, at: TAddr, of: &Asset) -> u64 {
    contracts[&at].kept.get(&thing(of)).map_or(0, |has| u64::from_le_bytes(has.as_slice().try_into().unwrap()))
}

#[test]
fn what_a_call_is_given_is_the_contracts_and_what_it_pays_comes_out() {
    let mut contracts = two();
    let call = Full { gives: vec![coin(POOL, 5), boat(SHOP)], ..call(POOL, b"") };
    let asked =
        [pays(None, 30_000, Some(coin(POOL, 9))), pays(Some(SHOP), LEAST, None), pays(None, 10_000, Some(boat(SHOP)))];
    let done = done(&mut contracts, &call, &asked, &[]);
    let out = |to, coins, carries| Out { to, coins, carries };
    let outs = vec![out(ANN, 30_000, Some(coin(POOL, 9))), out(SHOP, LEAST, None), out(ANN, 10_000, Some(boat(SHOP)))];
    // The pool's tokens change twice, the boat comes and goes.
    let steps = NAMED + 10 + asking(&asked) + 2 * wrote(16) + 2 * wrote(8);
    assert_eq!(done, Done { yes: true, steps, outs, made: vec![] });
    assert_eq!(contracts[&POOL].coins, 1_000_000 + 100_000 - 40_000 - LEAST);
    assert_eq!((count(&contracts, POOL, &coin(POOL, 1)), count(&contracts, POOL, &boat(SHOP))), (46, 0));
    assert_eq!(contracts[&SHOP], two()[&SHOP], "an address is paid, whoever's it is; a contract is called");
}

#[test]
fn a_contract_pays_what_it_has_and_no_more() {
    let call = call(POOL, b"");
    for (asked, yes) in [
        (pays(None, 1_100_000, None), true),
        (pays(None, 1_100_001, None), false),
        (pays(None, u64::MAX, None), false),
        (pays(None, LEAST, None), true),
        (pays(None, LEAST - 1, None), false),
        (pays(None, 10_000, Some(coin(POOL, 50))), true),
        (pays(None, 10_000, Some(coin(POOL, 51))), false),
        (pays(None, 9_999, Some(coin(POOL, 50))), false),
        (pays(None, 10_000, Some(boat(POOL))), false),
        (vec![], false),
        (vec![4], false),
        ([&[0, 2][..], &LEAST.to_le_bytes()].concat(), false),
        ([pays(None, 10_000, Some(coin(POOL, 1))), vec![0]].concat(), false),
        (pays(None, LEAST, None)[..5].to_vec(), false),
    ] {
        assert_eq!(asks(&call, std::slice::from_ref(&asked), &[]), yes, "{asked:?}");
    }
}

#[test]
fn a_call_that_brings_less_than_it_says_is_a_no() {
    let (oars, boats) = (|count| coin(POOL, count), boat(SHOP));
    // To Ann 40,000 coins, seven oars in two parts and a boat; to somebody else more.
    let given = Full { gives: vec![boats.clone()], lays: 5 * DEPOSIT, ..call(POOL, b"") };
    let asked = [
        pays(None, 15_000, Some(oars(3))),
        pays(Some(ANN), 15_000, Some(oars(4))),
        pays(None, 10_000, Some(boats.clone())),
        pays(Some(SHOP), 20_000, Some(oars(9))),
    ];
    for (coins, things, yes, why) in [
        (0, vec![], true, "nothing said"),
        (40_000, vec![oars(7), boats.clone()], true, "all of it"),
        (40_001, vec![], false, "a coin more, which only what is left of the lay would make up"),
        (0, vec![oars(8)], false, "an oar more, which went to another"),
        (0, vec![oars(3), oars(4)], true, "in two parts"),
        (0, vec![oars(4), oars(4)], false, "one of them counted twice"),
        (0, vec![boats.clone(), boats.clone()], false, "a second boat"),
        (0, vec![boat(POOL)], false, "another's boat"),
        (0, vec![coin(SHOP, 1)], false, "another's oars"),
    ] {
        assert_eq!(asks(&Full { least: (coins, things), ..given.clone() }, &asked, &[]), yes, "{why}");
    }
}

#[test]
fn a_contract_makes_and_destroys_its_own_alone() {
    let call = call(POOL, b"");
    let freezable = Token { issuer: POOL, name: [3; 16], marks: tx::PUBLIC_ONLY | FREEZABLE, places: 0 };
    for (asked, yes) in [
        (vec![makes(&coin(POOL, 7)), pays(None, 10_000, Some(coin(POOL, 57)))], true),
        (vec![pays(None, 10_000, Some(coin(POOL, 57))), makes(&coin(POOL, 7))], false),
        (vec![makes(&coin(SHOP, 7))], false),
        (vec![makes(&Asset::Token(freezable, 7))], false),
        (vec![makes(&coin(POOL, u64::MAX - 50))], true),
        (vec![makes(&coin(POOL, u64::MAX - 49))], false),
        (vec![destroys(&coin(POOL, 50))], true),
        (vec![destroys(&coin(POOL, 51))], false),
        (vec![destroys(&boat(POOL))], false),
        (vec![makes(&boat(POOL)), destroys(&boat(POOL))], true),
        (vec![makes(&boat(SHOP))], false),
        (vec![[makes(&boat(POOL)), vec![0]].concat()], false),
    ] {
        assert_eq!(asks(&call, &asked, &[]), yes, "{asked:?}");
    }
    // The block says what was made and what destroyed, and of a no nothing.
    let (one, gone) = (makes(&boat(POOL)), destroys(&boat(POOL)));
    let made = |asked: &[Vec<u8>]| done(&mut two(), &call, asked, &[]).made;
    assert_eq!(made(&[one.clone(), gone.clone()]), [(true, boat(POOL)), (false, boat(POOL))]);
    assert_eq!(made(&[one, gone.clone(), gone]), []);
    let given = Full { gives: vec![coin(SHOP, 5)], ..call };
    assert!(!asks(&given, &[destroys(&coin(SHOP, 5))], &[]), "it has it, and it is another's");
}

#[test]
fn what_a_contract_makes_and_pays_in_one_it_never_has() {
    let mut contracts = two();
    let (sail, call) = (Asset::Object { issuer: POOL, marks: 0, data: vec![7; 300] }, call(POOL, b""));
    // The call names nothing of it: a program may make it of what nobody knew when the call was signed.
    let asked = [issues(None, 20_000, &sail), issues(Some(SHOP), 10_000, &coin(POOL, u64::MAX))];
    let done = done(&mut contracts, &call, &asked, &[]);
    let outs = [(ANN, 20_000, &sail), (SHOP, 10_000, &coin(POOL, u64::MAX))];
    assert_eq!(done.outs, outs.map(|(to, coins, thing)| Out { to, coins, carries: Some(thing.clone()) }));
    assert_eq!(done.made, [(true, sail.clone()), (true, coin(POOL, u64::MAX))]);
    let twice = [&sail, &coin(POOL, 1)].map(|thing| thing.encode().len() as u64 * ASKED);
    assert_eq!(done.steps, NAMED + 10 + asking(&asked) + twice.iter().sum::<u64>());
    assert_eq!(count(&contracts, POOL, &coin(POOL, 1)), 50, "what it had it has");
    let freezable = Token { issuer: POOL, name: [3; 16], marks: tx::PUBLIC_ONLY | FREEZABLE, places: 0 };
    for (asked, why) in [
        (issues(None, 10_000, &boat(SHOP)), "not its own"),
        (issues(None, 10_000, &Asset::Token(freezable, 7)), "may be frozen"),
        (issues(None, 19_999, &sail), "too few coins under it"),
        (issues(None, 2_000_000, &sail), "coins it has not"),
        ([&[4][..], &pays(None, 10_000, None)[1..]].concat(), "nothing"),
        ([issues(None, 20_000, &sail), vec![0]].concat(), "a byte too many"),
    ] {
        assert!(!asks(&call, &[asked], &[]), "{why}");
    }
}

#[test]
fn a_called_contract_does_all_of_its_own_before_the_next_request() {
    let mut contracts = two();
    let mut heard = vec![];
    let pool = [asks_of(SHOP, 20_000, &[coin(POOL, 50)], b"for you"), pays(None, 5_000, None)];
    let shop = [pays(None, 10_000, Some(coin(POOL, 100)))];
    let run = |which: &Digest, words: &[u8], _: Kept, most: u64| {
        heard.push((which[0], words.to_vec(), most));
        let asks = if which[0] == 7 { &pool[..] } else { &shop };
        Ok(Ran { steps: 10, said: Said::Yes(Kept::new(), asks.to_vec()) })
    };
    let done = does((9, 90), &mut contracts, &[anns(&call(POOL, b"hello"))], run).unwrap().remove(0);
    assert_eq!(done.outs.iter().map(|out| out.coins).collect::<Vec<_>>(), [10_000, 5_000]);
    let first = [&head(POOL, ANN, 1_000_000, 100_000, &[])[..], b"hello"].concat();
    let second = [&head(SHOP, POOL, 1_000_000, 20_000, &[coin(POOL, 50)])[..], b"for you"].concat();
    let left = 10_000_000 - NAMED;
    // The pool's tokens go from the one, all of them, to what the other has.
    let second_left = left - 10 - asking(&pool[..1]) - wrote(8) - wrote(16);
    assert_eq!(heard, [(7, first, left), (8, second, second_left)]);
    // Neither has any left, and what lay under that is its own.
    assert_eq!((contracts[&POOL].coins, contracts[&SHOP].coins), (1_075_000 + DEPOSIT, 1_010_000 + DEPOSIT));

    // What the shop cannot do undoes what the pool did.
    assert!(!asks(&call(POOL, b""), &pool, &[pays(None, 10_000, Some(coin(POOL, 101)))]));
    assert!(!asks(&call(POOL, b""), &[asks_of(ANN, 0, &[], b"")], &[]), "no contract");
    let mut alone = call(POOL, b"");
    alone.names.remove(&SHOP);
    assert!(!asks(&alone, &[asks_of(SHOP, 0, &[], b"")], &[]), "it is not named");
    alone.names.insert(SHOP, BTreeSet::new());
    assert!(asks(&alone, &[asks_of(SHOP, 0, &[], b"")], &[]), "with no keys is enough");
    assert!(!asks(&call(POOL, b""), &[asks_of(SHOP, 1_100_001, &[], b"")], &[]), "more than it has");
    assert!(!asks(&call(POOL, b""), &[asks_of(SHOP, 0, &[coin(POOL, 51)], b"")], &[]));
    let under = |coins| asks(&call(POOL, b""), &[asks_of(SHOP, coins, &[coin(POOL, 50)], b"")], &[]);
    assert!(!under(DEPOSIT - 1) && under(DEPOSIT), "a thing comes with the coins under it");
}

#[test]
fn a_call_comes_to_so_many_calls_requests_and_steps() {
    let shop = |times| vec![asks_of(SHOP, 0, &[], b""); times];
    assert!(asks(&call(POOL, b""), &shop(CALLS - 1), &[]) && !asks(&call(POOL, b""), &shop(CALLS), &[]));
    let paid = |times| vec![pays(None, LEAST, None); times];
    assert!(asks(&call(POOL, b""), &paid(ASKS), &[]) && !asks(&call(POOL, b""), &paid(ASKS + 1), &[]));
    let with = |more| Full { most: NAMED + more, ..call(POOL, b"") };
    assert!(!asks(&Full { most: NAMED - 1, ..call(POOL, b"") }, &[], &[]) && asks(&with(10), &[], &[]));
    let two = asking(&paid(2));
    assert!(asks(&with(10 + two), &paid(2), &[]) && !asks(&with(9 + two), &paid(2), &[]));
    let moves = [pays(None, 10_000, Some(coin(POOL, 1)))];
    let whole = 10 + asking(&moves) + wrote(16);
    assert!(asks(&with(whole), &moves, &[]) && !asks(&with(whole - 1), &moves, &[]), "each byte written");
}

#[test]
fn a_call_pays_for_reading_each_program_it_names_once() {
    let none = |to| Full { names: full::Names::new(), ..call(to, b"") };
    let takes = |contracts: &BTreeMap<_, _>, full: &Full| done(&mut contracts.clone(), full, &[], &[]).steps;
    let (contracts, read) = (two(), 1_000 * full::READ);
    let alone = takes(&contracts, &none(POOL));
    let beside = |at| Full { names: [(at, BTreeSet::new())].into(), ..none(POOL) };
    assert_eq!(takes(&contracts, &beside(SHOP)), alone + read, "named, though it is not called");
    assert_eq!(takes(&contracts, &beside(POOL)), alone, "its own, once");
    assert_eq!(takes(&contracts, &beside(NEW)), alone, "nobody's");
    let mut twins = two();
    twins.get_mut(&SHOP).unwrap().program = program(POOL);
    assert_eq!(takes(&twins, &beside(SHOP)), alone, "one program, read once");
    assert_eq!(reads(contracts.values()), 2 * read);
    let most = |most| asks(&Full { most, ..none(POOL) }, &[], &[]);
    assert!(most(alone) && !most(read - 1), "a no before any program runs");
}

/// Does calls of the pool whose program keeps the value under the key, and says no to an empty one.
fn keeps(contracts: &mut BTreeMap<TAddr, Contract>, calls: &[Full], key: &[u8]) -> Result<Vec<bool>, Broken> {
    let start = head(POOL, ANN, 0, 0, &[]).len();
    let calls: Vec<_> = calls.iter().map(anns).collect();
    let done = does((9, 90), contracts, &calls, |_, words, named, _| {
        let value = words[start..].to_vec();
        assert!(named.contains_key(&b"key"[..]));
        let wrote = Kept::from([(key.to_vec(), (value != b"none").then(|| value.clone()))]);
        Ok(Ran { steps: 1, said: if value.is_empty() { Said::No } else { Said::Yes(wrote, vec![]) } })
    });
    Ok(done?.iter().map(|done| done.yes).collect())
}

#[test]
fn a_store_is_kept_from_call_to_call() {
    let mut contracts = two();
    let calls = [&b"one"[..], b"", b"three"].map(|value| call(POOL, value));
    assert_eq!(keeps(&mut contracts, &calls, b"key"), Ok(vec![true, false, true]));
    let pool = &contracts[&POOL];
    assert_eq!((&pool.kept[&b"key"[..]][..], pool.size, pool.coins), (&b"three"[..], 1_073 + 3 + 5, 1_200_000));
    assert_eq!(keeps(&mut contracts, &[call(POOL, b"none")], b"key"), Ok(vec![true]));
    assert_eq!((contracts[&POOL].size, contracts[&POOL].kept.len()), (1_073, 1));
    assert_eq!(keeps(&mut two(), &calls[..1], &[0, 1]), Ok(vec![false]), "the chain's own part of it");
    assert_eq!(keeps(&mut two(), &calls[..1], b"yek"), Ok(vec![false]), "a key nobody named");
}

#[test]
fn whoever_makes_a_store_grow_lays_the_coins_under_it() {
    // 1,073 bytes lie on five times 10,000 coins, up to 1,280 bytes.
    let sets = |contracts: &mut _, long: usize, lays| {
        let call = Full { lays, coins: 0, ..call(POOL, &vec![5; long]) };
        let run = |_: &Digest, _: &[u8], _, _| {
            let value = (long > 0).then(|| vec![5; long]);
            Ok(Ran { steps: 1, said: Said::Yes([(b"key".to_vec(), value)].into(), vec![]) })
        };
        let done = does((9, 90), contracts, &[anns(&call)], run).unwrap().remove(0);
        (done.yes, done.outs.iter().map(|out| out.coins).collect::<Vec<_>>())
    };
    assert_eq!(sets(&mut two(), 204, 0), (true, vec![]));
    assert_eq!(sets(&mut two(), 205, 0), (false, vec![]), "the contract's own coins are not for that");
    assert_eq!(sets(&mut two(), 205, 10_000), (true, vec![]));
    assert_eq!(sets(&mut two(), 205, 30_000), (true, vec![20_000]), "the rest comes back");
    assert_eq!(sets(&mut two(), 205 + 1_024, 40_000), (false, vec![40_000]), "all of it after a no");
    let mut contracts = two();
    assert!(sets(&mut contracts, 205 + 1_024, 50_000).0 && contracts[&POOL].coins == 1_000_000);
    assert!(sets(&mut contracts, 0, 0).0 && contracts[&POOL].coins == 1_050_000, "what it clears is its own");
}

#[test]
fn a_program_gets_what_this_call_named_and_nothing_else() {
    let mut contracts = two();
    contracts.get_mut(&POOL).unwrap().keeps(b"other", Some(b"of another call".to_vec())).unwrap();
    contracts.get_mut(&POOL).unwrap().keeps(b"key", Some(b"value".to_vec())).unwrap();
    let mut call = call(POOL, b"");
    let keys = |keys: &[&[u8]]| keys.iter().map(|key| key.to_vec()).collect();
    call.names = [(POOL, keys(&[b"key", b"none"])), (SHOP, keys(&[b"other"]))].into();
    let mut got = Kept::new();
    let run = |_: &Digest, _: &[u8], named, _| {
        got = named;
        Ok(Ran { steps: 1, said: Said::No })
    };
    does((9, 90), &mut contracts, &[anns(&call)], run).unwrap();
    assert_eq!(got, [(b"key".to_vec(), Some(b"value".to_vec())), (b"none".to_vec(), None)].into());
}

#[test]
fn a_contract_is_put_on_the_chain_by_its_first_call() {
    let puts = |size: usize, lays| {
        let most = NAMED + size as u64 * full::READ + 10;
        Full { to: To::New(vec![8; size]), lays, most, ..call(NEW, b"") }
    };
    let mut contracts = two();
    assert!(done(&mut contracts, &puts(2_560, 100_000), &[], &[]).yes);
    assert_eq!(
        contracts[&NEW],
        Contract {
            program: full::program(&[8; 2_560]),
            long: 2_560,
            coins: 100_000,
            size: 2_560,
            kept: BTreeMap::new()
        }
    );
    let again = done(&mut contracts, &puts(2_560, 100_000), &[], &[]);
    assert!(!again.yes, "there is one");
    for no in [puts(2_561, 100_000), puts(2_560, 90_000), call(NEW, b"")] {
        assert!(!asks(&no, &[], &[]));
    }
}

#[test]
fn a_no_gives_back_every_thing_on_its_own_coins() {
    let given = |coins, gives: &[Asset]| Full { coins, gives: gives.to_vec(), ..call(POOL, b"") };
    let back = |call: &Full| {
        returns(call).map(|outs| outs.into_iter().map(|out| (out.coins, out.carries)).collect::<Vec<_>>())
    };
    let both = [coin(SHOP, 5), boat(POOL)];
    let [oars, boat] = both.clone().map(Some);
    assert_eq!(back(&given(25_000, &both)), Some(vec![(15_000, oars), (10_000, boat)]));
    assert_eq!((back(&given(7, &[])), back(&given(0, &[]))), (Some(vec![(7, None)]), Some(vec![])));
    assert_eq!(
        back(&Full { lays: 30_000, ..given(20_007, &both) }).unwrap()[0].0,
        40_007,
        "and what was to lie under it"
    );
    let short = given(19_999, &both);
    assert_eq!(
        does((9, 90), &mut two(), &[anns(&short)], |_, _, _, _| Err(Broken)),
        Err(Broken),
        "it would make coins"
    );
}

#[test]
fn a_machine_that_cannot_answer_is_no_answer() {
    assert_eq!(does((9, 90), &mut two(), &[anns(&call(POOL, b""))], |_, _, _, _| Err(Broken)), Err(Broken));
    let more = |_: &Digest, _: &[u8], _, most| Ok(Ran { steps: most + 1, said: Said::No });
    assert_eq!(does((9, 90), &mut two(), &[anns(&call(POOL, b""))], more), Err(Broken));
}

/// All the coins, all the pool's tokens and all the shop's boats, wherever they are.
fn all(contracts: &BTreeMap<TAddr, Contract>, outs: &[Out]) -> [u128; 3] {
    let kept = |of: &Asset| contracts.keys().map(|at| u128::from(count(contracts, *at, of))).sum::<u128>();
    let out = |of: &Asset| {
        let same = outs.iter().filter_map(|out| out.carries.as_ref()).filter(|thing_| thing(thing_) == thing(of));
        same.map(|thing| u128::from(thing.amount())).sum::<u128>()
    };
    let coins = contracts.values().map(|has| has.coins + deposit(has.size)).chain(outs.iter().map(|out| out.coins));
    let [oars, boats] = [coin(POOL, 1), boat(SHOP)].map(|of| kept(&of) + out(&of));
    [coins.map(u128::from).sum(), oars, boats]
}

#[test]
fn whatever_programs_ask_for_nothing_is_made_or_lost_but_by_its_maker() {
    // Requests drawn by a number: some can be done, some cannot.
    let drawn = |n: u64| hash(Tag::Contract, &[b"asks", &n.to_le_bytes()]);
    let asked = |of: TAddr, n: u64| -> Vec<(Vec<u8>, i64)> {
        let ask = |i: u64| {
            let (d, other) = (drawn(n * 8 + i), if of == POOL { SHOP } else { POOL });
            let (some, coins) = (u64::from(d[1] % 30) + 1, u64::from(d[2]) * 1_000);
            match d[0] % 7 {
                0 => (pays(None, coins, None), 0),
                1 => (pays(Some(ANN), coins, Some(coin(POOL, some))), 0),
                2 => (makes(&coin(of, some)), if of == POOL { some.cast_signed() } else { 0 }),
                3 => (destroys(&coin(of, some)), if of == POOL { -some.cast_signed() } else { 0 }),
                4 => (pays(None, coins, Some(boat(SHOP))), 0),
                5 => (issues(None, coins, &coin(of, some)), if of == POOL { some.cast_signed() } else { 0 }),
                _ => (asks_of(other, coins, &[coin(POOL, some)], b""), 0),
            }
        };
        (0..u64::from(drawn(n)[9] % 4)).map(ask).collect()
    };
    let (mut contracts, mut yeses, mut runs) = (two(), 0, 0);
    for n in 0..4_000 {
        let lays = n % 7 * DEPOSIT;
        let given = Full { gives: vec![coin(POOL, 3), boat(SHOP)], lays, ..call([POOL, SHOP][(n % 2) as usize], b"") };
        let ([coins, oars, boats], mut made) = (all(&contracts, &[]), 0);
        let run = |which: &Digest, _: &[u8], _: Kept, _: u64| {
            runs += 1;
            let of = [which[0]; keys::T_ADDR];
            let (asks, makes): (Vec<_>, Vec<_>) = asked(of, runs).into_iter().unzip();
            made += makes.iter().sum::<i64>();
            let value = vec![1; usize::from(drawn(runs)[10]) * 8];
            Ok(Ran { steps: 1, said: Said::Yes([(b"key".to_vec(), Some(value))].into(), asks) })
        };
        let done = does((9, 90), &mut contracts, &[anns(&given)], run).unwrap().remove(0);
        yeses += u64::from(done.yes);
        let made = if done.yes { i128::from(made) } else { 0 };
        let after = all(&contracts, &done.outs);
        assert_eq!(
            after,
            [coins + 100_000 + u128::from(lays), (oars + 3).checked_add_signed(made).unwrap(), boats + 1],
            "call {n}"
        );
    }
    assert!((500..3_500).contains(&yeses), "{yeses} of 4,000 were a yes");
}

#[test]
fn whoever_tries_a_call_learns_what_it_has_to_name() {
    let mut call = Full { names: full::Names::new(), ..call(POOL, b"") };
    let asked = [asks_of(SHOP, 10_000, &[coin(POOL, 5)], b"")];
    let run = |which: &Digest, _: &[u8], named: Kept, _| {
        let said = match () {
            () if *which == program(SHOP) => Said::Yes(Kept::new(), vec![]),
            () if named.contains_key(&b"key"[..]) => Said::Yes(Kept::new(), asked.to_vec()),
            () => Said::Unnamed(b"key".to_vec()),
        };
        Ok(Ran { steps: 1, said })
    };
    // As a wallet has them: of a store what the call names by now, and no more.
    let has = |names: &full::Names| {
        let mut contracts = two();
        for (at, contract) in &mut contracts {
            contract.kept.retain(|key, _| names.get(at).is_some_and(|keys| keys.contains(key)));
        }
        contracts
    };
    let mut learned = vec![];
    let done = loop {
        let mut contracts = has(&call.names);
        let (done, unnamed) = tries((9, 90), &mut contracts, &anns(&call), &mut { run }).unwrap();
        let Some((at, key)) = unnamed else { break done };
        assert!(!done.yes && contracts == has(&call.names));
        learned.push((at, key.clone()));
        call.names.entry(at).or_default().extend(key);
    };
    let held = Some(thing(&coin(POOL, 1)));
    assert_eq!(learned, [(POOL, Some(b"key".to_vec())), (POOL, held.clone()), (SHOP, None), (SHOP, held)]);
    assert!(done.yes);
    let no = |_: &Digest, _: &[u8], _: Kept, _| Ok(Ran { steps: 1, said: Said::No });
    assert_eq!(tries((9, 90), &mut two(), &anns(&call), &mut { no }).unwrap().1, None, "a no for another reason");
}
