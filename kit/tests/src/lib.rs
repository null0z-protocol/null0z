//! The kit's four contracts on the machine the chain runs them on.
//!
//! A test builds them first, for that machine, and then calls them as a wallet does: each call is tried until it names all
//! it comes to, and then done as a block does it.

#![cfg(test)]

use calls::{Call, Contract, Contracts, Done, Machine, Out, tried};
use keys::TAddr;
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;
use tx::{Asset, DEPOSIT, Full, LEAST, To, Token, full};

const ANN: TAddr = [1; keys::T_ADDR];
const BEN: TAddr = [2; keys::T_ADDR];

/// The programs that are tested, by the names of their crates. The last one is there for the tests alone.
const PROGRAMS: [&str; 5] = ["token", "pool", "market", "draw", "passes"];

/// The same, built for the chain's machine.
static BUILT: LazyLock<[Vec<u8>; PROGRAMS.len()]> = LazyLock::new(|| {
    let kit = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let to = kit.join("target").join("programs");
    let built = Command::new(env!("CARGO"))
        .args(["build", "--release", "--offline", "--target", "wasm32-unknown-unknown", "--target-dir"])
        .arg(&to)
        .args(PROGRAMS.iter().flat_map(|name| ["-p", name]))
        .current_dir(kit)
        .status();
    assert!(built.unwrap().success());
    let built = to.join("wasm32-unknown-unknown").join("release");
    PROGRAMS.map(|name| std::fs::read(built.join(name).with_extension("wasm")).unwrap())
});

/// The contracts there are, and what calls them.
#[derive(Default)]
struct Chain {
    contracts: Contracts,
    /// The steps of the last call, and the coins it needed under what grew.
    took: (u64, u64),
    puts: u32,
    /// The seconds since the first block of the height that all of it is at.
    later: u64,
}

impl Chain {
    /// Puts a contract on the chain, by a first call, and gives its address.
    fn puts(
        &mut self,
        program: &[u8],
        by: TAddr,
        words: &[u8],
        coins: u64,
        gives: &[Asset],
    ) -> Option<(TAddr, Vec<Out>)> {
        self.puts += 1;
        let at = keys::t_full(&full::program(program), &[3; 64], self.puts);
        self.does(at, To::New(program.to_vec()), by, words, coins, gives).map(|outs| (at, outs))
    }

    /// Calls a contract, and gives what comes out, or none if it said no.
    fn calls(&mut self, at: TAddr, by: TAddr, words: &[u8], coins: u64, gives: &[Asset]) -> Option<Vec<Out>> {
        self.does(at, To::At(at), by, words, coins, gives)
    }

    /// Does a call in a block of its own.
    fn does(&mut self, at: TAddr, to: To, by: TAddr, words: &[u8], coins: u64, gives: &[Asset]) -> Option<Vec<Out>> {
        let (full, tried) = self.asks(at, to, by, words, coins, gives);
        let (now, call) = (self.now(), [Call { to: at, by, full: &full }]);
        let (mut done, _) = Machine::here().does(now, &mut self.contracts, &*BUILT, &call).unwrap();
        let done = done.remove(0);
        assert_eq!((done.yes, done.steps), (tried.yes, tried.steps));
        done.yes.then_some(done.outs)
    }

    /// Does two calls at one height, the second in a block a little later, and holds that against both in one block.
    fn both(&mut self, at: TAddr, calls: [(TAddr, &[u8], u64, &[Asset]); 2]) -> [Vec<Out>; 2] {
        let (now, mut one, mut asked) = (self.now(), self.contracts.clone(), vec![]);
        let outs = calls.map(|(by, words, coins, gives)| {
            asked.push((by, self.asks(at, To::At(at), by, words, coins, gives).0));
            let outs = self.calls(at, by, words, coins, gives).unwrap();
            self.later += 10;
            outs
        });
        let calls: Vec<_> = asked.iter().map(|(by, full)| Call { to: at, by: *by, full }).collect();
        let (done, _) = Machine::here().does(now, &mut one, &*BUILT, &calls).unwrap();
        assert!(done.iter().all(|done| done.yes) && done.iter().map(|done| &done.outs).eq(&outs));
        assert_eq!(one, self.contracts);
        outs
    }

    fn now(&self) -> (u64, u64) {
        (9, 90 + self.later)
    }

    /// The call as a wallet signs it, and what it came to when it was tried.
    fn asks(&mut self, at: TAddr, to: To, by: TAddr, words: &[u8], coins: u64, gives: &[Asset]) -> (Full, Done) {
        let (words, gives, names) = (words.to_vec(), gives.to_vec(), full::Names::new());
        let mut full = Full {
            to,
            words,
            coins,
            lays: 100 * DEPOSIT,
            gives,
            back: by,
            least: (0, vec![]),
            until: 9,
            most: full::STEPS,
            names,
        };
        let tried = loop {
            // As a wallet has them: of a store what the call names by now, and no more.
            let mut has = self.contracts.clone();
            for (at, contract) in &mut has {
                contract.kept.retain(|key, _| full.names.get(at).is_some_and(|keys| keys.contains(key)));
            }
            let call = Call { to: at, by, full: &full };
            let (done, unnamed) = tried(self.now(), &mut has, &*BUILT, &call).unwrap();
            let Some((at, key)) = unnamed else { break done };
            full.names.entry(at).or_default().extend(key);
        };
        // No more steps than it took, and no more coins under what grows than it needed.
        let rest = if tried.yes { tried.outs.last().map_or(0, |out| out.coins) } else { 0 };
        self.took = (tried.steps, full.lays - rest);
        (full.most, full.lays) = self.took;
        assert_eq!(Full::decode(&mut &full.encode()[..]).as_ref(), Some(&full), "a transaction may hold it");
        (full, tried)
    }

    fn at(&self, at: TAddr) -> &Contract {
        &self.contracts[&at]
    }
}

fn token(issuer: TAddr, name: &[u8], places: u8, amount: u64) -> Asset {
    let name = std::array::from_fn(|i| name.get(i).copied().unwrap_or(0));
    Asset::Token(Token { issuer, name, marks: 0, places }, amount)
}

fn out(to: TAddr, coins: u64, carries: Option<Asset>) -> Out {
    Out { to, coins, carries }
}

/// Words: a byte for what is wanted, and numbers.
fn asks(wants: u8, numbers: &[u64]) -> Vec<u8> {
    [&[wants][..], &numbers.iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<_>>()].concat()
}

#[test]
fn a_token_is_made_up_to_what_was_said_at_first() {
    let (mut chain, program) = (Chain::default(), &BUILT[0]);
    let first = [&b"shells\0\0\0\0\0\0\0\0\0\0\x02"[..], &1_000u64.to_le_bytes()].concat();
    assert!(chain.puts(program, ANN, &first, DEPOSIT, &[]).is_none(), "coins that nobody could have back");
    assert!(chain.puts(program, ANN, &[&first[..], b"x"].concat(), 0, &[]).is_none(), "a word too many");
    let (at, _) = chain.puts(program, ANN, &first, 0, &[]).unwrap();
    println!("token: {} bytes, {} steps to put it there, {} coins under it", program.len(), chain.took.0, chain.took.1);
    let makes = |amount: u64, to: TAddr| [&amount.to_le_bytes()[..], &to].concat();
    let shells = |amount| Some(token(at, b"shells", 2, amount));
    assert_eq!(chain.calls(at, ANN, &makes(600, BEN), DEPOSIT, &[]), Some(vec![out(BEN, DEPOSIT, shells(600))]));
    println!("token: {} steps to make some", chain.took.0);
    assert_eq!(chain.calls(at, BEN, &makes(1, BEN), DEPOSIT, &[]), None, "not Ben's to make");
    assert_eq!(chain.calls(at, ANN, &makes(401, ANN), DEPOSIT, &[]), None, "more than there may be");
    assert_eq!(chain.calls(at, ANN, &makes(0, ANN), DEPOSIT, &[]), None, "none of it");
    assert_eq!(chain.calls(at, ANN, &makes(1, ANN), 2 * DEPOSIT, &[]), None, "more coins than lie under it");
    assert_eq!(chain.calls(at, ANN, &[&makes(1, ANN)[..], b"x"].concat(), DEPOSIT, &[]), None, "a word too many");
    assert_eq!(chain.calls(at, ANN, &makes(400, ANN), DEPOSIT, &[]), Some(vec![out(ANN, DEPOSIT, shells(400))]));
    assert_eq!(chain.calls(at, ANN, &makes(1, ANN), DEPOSIT, &[]), None, "there are all of them");
    assert_eq!(chain.at(at).coins, 0);
}

#[test]
fn a_pool_gives_the_one_for_the_other_and_never_gets_poorer() {
    let (mut chain, program) = (Chain::default(), &BUILT[1]);
    let shells = |amount| token([7; 48], b"shells", 2, amount);
    let (fills, empties, swaps) = ([0], [1], [2]);
    let (at, outs) = chain.puts(program, ANN, &fills, 1_000_000 + DEPOSIT, &[shells(4_000_000)]).unwrap();
    println!("pool: {} bytes, {} steps to put it there, {} coins under it", program.len(), chain.took.0, chain.took.1);
    let shares = |amount| token(at, b"shares", 8, amount);
    assert_eq!(outs, [out(ANN, DEPOSIT, Some(shares(999_000)))]);

    // 100,000 coins for shells: 4,000,000 x 99,700 / 1,099,700.
    let got = 362_644;
    assert_eq!(chain.calls(at, BEN, &[2, 0], 100_000 + DEPOSIT, &[]), None, "a word too many");
    let bought = chain.calls(at, BEN, &swaps, 100_000 + DEPOSIT, &[]);
    assert_eq!(bought, Some(vec![out(BEN, DEPOSIT, Some(shells(got)))]));
    println!("pool: {} steps to swap", chain.took.0);
    // And back: less than was paid, by the pool's part both times.
    let back = chain.calls(at, BEN, &swaps, DEPOSIT, &[shells(got)]).unwrap();
    assert_eq!(back, [out(BEN, DEPOSIT + 99_454, None)]);
    assert_eq!(chain.calls(at, BEN, &swaps, DEPOSIT, &[token([8; 48], b"shells", 2, 9)]), None, "another's shells");
    assert_eq!(chain.calls(at, BEN, &swaps, 9 + DEPOSIT, &[shells(9)]), None, "both, for nothing more");
    let others = [token([8; 48], b"shells", 2, 400_000)];
    assert_eq!(chain.calls(at, BEN, &fills, 100_054 + DEPOSIT, &others), None, "filled with another's shells");

    // Ben fills it too, with as many shells for a coin as there are, or it is a no; and takes his part out again.
    assert_eq!(chain.calls(at, BEN, &fills, 100_054 + DEPOSIT, &[shells(399_997)]), None, "too few");
    let filled = chain.calls(at, BEN, &fills, 100_054 + DEPOSIT, &[shells(400_000)]).unwrap();
    assert_eq!(filled, [out(BEN, DEPOSIT, Some(shares(99_999)))]);
    assert_eq!(chain.calls(at, BEN, &empties, DEPOSIT, &[token([8; 48], b"shares", 8, 5)]), None);
    assert_eq!(chain.calls(at, BEN, &empties, 9 + DEPOSIT, &[shares(99_999)]), None, "coins that would stay there");
    let both = chain.calls(at, BEN, &empties, DEPOSIT, &[shares(99_999)]).unwrap();
    let part = [out(BEN, DEPOSIT, Some(shells(399_996))), out(BEN, 100_053, None)];
    assert_eq!(both, part, "rounded for the pool");
    assert_eq!(chain.at(at).kept.len(), 2, "what it keeps and its shells: the shares are no more");
    let rest = chain.calls(at, ANN, &empties, DEPOSIT, &[shares(999_000)]).unwrap();
    let part = [out(ANN, DEPOSIT, Some(shells(3_996_003))), out(ANN, 999_546, None)];
    assert_eq!(rest, part, "all but what is nobody's");
    assert!(chain.puts(program, ANN, &fills, DEPOSIT, &[shells(1)]).is_none(), "no coins");
    assert!(chain.puts(program, ANN, &swaps, 5 * DEPOSIT, &[]).is_none(), "an empty pool sells nothing");
}

#[test]
fn whoever_opens_a_pool_with_next_to_nothing_takes_nothing_from_the_next() {
    let (mut chain, program) = (Chain::default(), &BUILT[1]);
    let shells = |amount| token([7; 48], b"shells", 2, amount);
    assert!(chain.puts(program, ANN, &[0], 1_000 + DEPOSIT, &[shells(4_000_000)]).is_none(), "nobody's, all of them");
    let (at, outs) = chain.puts(program, ANN, &[0], 1_001 + DEPOSIT, &[shells(4_000_000)]).unwrap();
    let shares = |amount| token(at, b"shares", 8, amount);
    assert_eq!(outs, [out(ANN, DEPOSIT, Some(shares(1)))]);
    chain.calls(at, ANN, &[2], 1_000_000 + DEPOSIT, &[]).unwrap();
    // Ben brings nine tenths of what the pool has by now, and has it again but for a thousandth.
    let filled = chain.calls(at, BEN, &[0], 900_000 + DEPOSIT, &[shells(4_000)]).unwrap();
    assert_eq!(filled, [out(BEN, DEPOSIT, Some(shares(899)))]);
    assert_eq!(chain.calls(at, BEN, &[1], DEPOSIT, &[shares(899)]).unwrap()[1], out(BEN, 899_473, None));
}

#[test]
fn a_market_holds_a_thing_until_it_is_paid_for_or_taken_back() {
    let (mut chain, program) = (Chain::default(), &BUILT[2]);
    // As long as one may be, and so longer than what a store keeps under a key.
    let boat = Asset::Object { issuer: [7; 48], marks: 0, data: vec![5; tx::asset::DATA] };
    let under = boat.deposit();
    let sells = |price: u64| [asks(0, &[price]), vec![0]].concat();
    let (at, _) = chain.puts(program, ANN, &sells(50_000), under, std::slice::from_ref(&boat)).unwrap();
    println!(
        "market: {} bytes, {} steps to put it there, {} coins under it",
        program.len(),
        chain.took.0,
        chain.took.1
    );
    let buys = [&[1][..], &ANN, &boat.encode()].concat();
    for (words, coins, why) in [
        (&buys, 49_999, "too little"),
        (&buys, 50_001, "too much"),
        (&[&[1][..], &BEN, &boat.encode()].concat(), 50_000, "not Ben's to sell"),
        (&[&[2, 0][..], &boat.encode()].concat(), 0, "not Ben's to take back"),
        (&[&buys[..], b"x"].concat(), 50_000, "a word too many"),
    ] {
        assert_eq!(chain.calls(at, BEN, words, coins, &[]), None, "{why}");
    }
    let bought = chain.calls(at, BEN, &buys, 50_000, &[]);
    assert_eq!(bought, Some(vec![out(BEN, under, Some(boat.clone())), out(ANN, 50_000, None)]));
    println!("market: {} steps to buy", chain.took.0);
    assert_eq!(chain.calls(at, BEN, &buys, 50_000, &[]), None, "it is sold");

    let lot = token([7; 48], b"shells", 2, 9);
    let given = std::slice::from_ref(&lot);
    assert_eq!(chain.calls(at, BEN, &sells(LEAST - 1), DEPOSIT, given), None, "no price a coin can be");
    assert_eq!(chain.calls(at, BEN, &sells(LEAST), DEPOSIT, given), Some(vec![]));
    assert_eq!(chain.calls(at, BEN, &sells(LEAST), DEPOSIT, given), None, "the same at one time");
    let back = [&[2, 0][..], &lot.encode()].concat();
    assert_eq!(chain.calls(at, BEN, &[&[2, 2][..], &lot.encode()].concat(), 0, &[]), None, "nor so when it goes back");
    assert_eq!(chain.calls(at, BEN, &back, 9, &[]), None, "coins that would stay there");
    assert_eq!(chain.calls(at, BEN, &back, 0, &[]), Some(vec![out(BEN, DEPOSIT, Some(lot.clone()))]));
    assert_eq!(chain.calls(at, BEN, &asks(0, &[LEAST]), DEPOSIT, given), None, "who sells is not said");
    assert_eq!(chain.calls(at, BEN, &[asks(0, &[LEAST]), vec![2]].concat(), DEPOSIT, given), None, "nor so");
    assert!(chain.at(at).kept.is_empty());
}

/// A contract that sells gets its price, or the thing again, with a call: coins paid to its address would be lost.
#[test]
fn a_market_pays_a_contract_that_sells_with_a_call() {
    let mut chain = Chain::default();
    let lot = token([7; 48], b"shells", 2, 9);
    let given = std::slice::from_ref(&lot);
    let (shop, _) = chain.puts(&BUILT[4], ANN, b"", 0, &[]).unwrap();
    let (at, _) = chain.puts(&BUILT[2], ANN, &[asks(0, &[LEAST]), vec![0]].concat(), DEPOSIT, given).unwrap();
    let through = |words: &[u8], coins: u64| through(at, words, coins, &[]);
    let offers = through(&[asks(0, &[50_000]), vec![1]].concat(), DEPOSIT);

    assert_eq!(chain.calls(shop, BEN, &offers, DEPOSIT, given), Some(vec![]));
    let buys = [&[1][..], &shop, &lot.encode()].concat();
    assert_eq!(chain.calls(at, BEN, &buys, 50_000, &[]), Some(vec![out(BEN, DEPOSIT, Some(lot.clone()))]));
    assert_eq!((chain.at(shop).coins, chain.at(at).coins), (50_000, DEPOSIT));

    assert_eq!(chain.calls(shop, BEN, &offers, DEPOSIT, given), Some(vec![]));
    let back = [&[2, 1][..], &lot.encode()].concat();
    assert_eq!(chain.calls(shop, BEN, &through(&back, 0), 0, &[]), Some(vec![]));
    assert_eq!((chain.at(shop).coins, chain.at(at).coins), (50_000 + DEPOSIT, DEPOSIT));
    assert_eq!(chain.at(shop).kept[&calls::thing(&lot)], 9u64.to_le_bytes(), "the shop has it again");
}

/// The words for the contract `passes`: what it calls `at` with, and what it calls it back with once.
fn through(at: TAddr, words: &[u8], coins: u64, back: &[u8]) -> Vec<u8> {
    let long = u16::try_from(words.len()).unwrap().to_le_bytes();
    [&at[..], &coins.to_le_bytes(), &long, words, back].concat()
}

/// Whoever sells says whether they are a contract. A wrong word costs the buyer nothing, and only a contract its own price.
#[test]
fn a_wrong_word_about_who_sells_costs_nobody_else() {
    let mut chain = Chain::default();
    let lots = [9, 8, 7].map(|amount| token([7; 48], b"shells", 2, amount));
    let one = |n: usize| std::slice::from_ref(&lots[n]);
    let (shop, _) = chain.puts(&BUILT[4], ANN, b"", 0, &[]).unwrap();
    let sells = |program: u8| [asks(0, &[50_000]), vec![program]].concat();
    let buys = |seller: TAddr, n: usize| [&[1][..], &seller, &lots[n].encode()].concat();
    let (at, _) = chain.puts(&BUILT[2], ANN, &sells(1), DEPOSIT, one(0)).unwrap();

    // Ann is no contract: the call for her price fails, and the whole purchase with it. She has the thing back all the same.
    let before = chain.contracts.clone();
    assert_eq!(chain.calls(at, BEN, &buys(ANN, 0), 50_000, &[]), None, "Ben keeps his coins");
    let back = |program: u8| [&[2, program][..], &lots[0].encode()].concat();
    assert_eq!(chain.calls(at, ANN, &back(1), 0, &[]), None, "by the same wrong word");
    assert!(chain.contracts == before, "nothing of either stays");
    assert_eq!(chain.calls(at, ANN, &back(0), 0, &[]), Some(vec![out(ANN, DEPOSIT, Some(lots[0].clone()))]));

    // A contract that says it is none: Ben has what he paid for, and the price lies at its address, not in it.
    assert_eq!(chain.calls(shop, BEN, &through(at, &sells(0), DEPOSIT, &[]), DEPOSIT, one(1)), Some(vec![]));
    let bought = chain.calls(at, BEN, &buys(shop, 1), 50_000, &[]);
    assert_eq!(bought, Some(vec![out(BEN, DEPOSIT, Some(lots[1].clone())), out(shop, 50_000, None)]));
    assert_eq!((chain.at(shop).coins, chain.at(at).kept.len()), (0, 0));
}

/// A contract that is paid may call the market back before the purchase is over. The sale has ended by then.
#[test]
fn a_seller_that_calls_the_market_back_takes_nothing_twice() {
    let lots = [9, 8].map(|amount| token([7; 48], b"shells", 2, amount));
    let one = |n: usize| std::slice::from_ref(&lots[n]);
    let sells = [asks(0, &[50_000]), vec![1]].concat();
    let takes = |n: usize| [&[2, 1][..], &lots[n].encode()].concat();
    let sold = |chain: &mut Chain, back: &dyn Fn(TAddr) -> Vec<u8>| {
        let (shop, _) = chain.puts(&BUILT[4], ANN, b"", 0, &[]).unwrap();
        // The first thing for sale is Ben's, who sells the same: were it given twice, it would be out of his.
        let theirs = [asks(0, &[LEAST]), vec![0]].concat();
        let (at, _) = chain.puts(&BUILT[2], BEN, &theirs, DEPOSIT, one(0)).unwrap();
        chain.calls(shop, ANN, &through(at, &sells, DEPOSIT, &[]), DEPOSIT, one(1)).unwrap();
        chain.calls(shop, ANN, &through(at, &sells, DEPOSIT, &back(shop)), DEPOSIT, one(0)).unwrap();
        let buys = [&[1][..], &shop, &lots[0].encode()].concat();
        let before = chain.contracts.clone();
        let bought = chain.calls(at, BEN, &buys, 50_000, &[]);
        assert!(bought.is_some() || chain.contracts == before);
        (bought, shop, at, before)
    };
    let mut chain = Chain::default();
    let back = |coins: u64, words: Vec<u8>| [&coins.to_le_bytes()[..], &words].concat();
    // The thing that is being sold: taken back too, or bought with the price itself. Both end the purchase.
    assert_eq!(sold(&mut chain, &|_| back(0, takes(0))).0, None);
    let again = |shop: TAddr| back(50_000, [&[1][..], &shop, &lots[0].encode()].concat());
    assert_eq!(sold(&mut chain, &again).0, None);
    // Another one of its own goes back to it, as at any other time.
    let (bought, shop, at, before) = sold(&mut chain, &|_| back(0, takes(1)));
    assert_eq!(bought, Some(vec![out(BEN, DEPOSIT, Some(lots[0].clone()))]));
    // With the coins that lay under what each kept until then, which the chain leaves to it.
    let more = |at: TAddr| {
        let [was, is] = [&before[&at], chain.at(at)];
        is.coins + calls::deposit(is.size) - was.coins - calls::deposit(was.size)
    };
    assert_eq!(more(shop), 50_000 + DEPOSIT);
    assert_eq!(chain.at(at).kept[&calls::thing(&lots[0])], 9u64.to_le_bytes(), "Ben's own is still for sale");
    assert_eq!(chain.at(shop).kept[&calls::thing(&lots[1])], 8u64.to_le_bytes());
}

#[test]
fn an_object_is_what_a_block_draws_that_nobody_knew() {
    let (mut chain, program) = (Chain::default(), &BUILT[3]);
    let object = |at, bytes: &[&[u8]]| Asset::Object { issuer: at, marks: 0, data: bytes.concat() };
    let [zero, one, nine, ninety] = [0u64, 1, 9, 90].map(u64::to_le_bytes);
    let (at, outs) = chain.puts(program, ANN, &[], DEPOSIT, &[]).unwrap();
    println!("draw: {} bytes, {} steps to put it there, {} coins under it", program.len(), chain.took.0, chain.took.1);
    assert_eq!(outs, [out(ANN, DEPOSIT, Some(object(at, &[&[0], &zero, &nine])))]);
    let closed = object(at, &[&[0], &one, &nine]);
    assert_eq!(chain.calls(at, BEN, &[], DEPOSIT, &[]), Some(vec![out(BEN, DEPOSIT, Some(closed.clone()))]));

    let opens = |chain: &mut Chain, thing: &Asset| chain.calls(at, BEN, &[], DEPOSIT, std::slice::from_ref(thing));
    assert_eq!(opens(&mut chain, &closed), None, "the block is not deep enough");
    // As a node hands out a store: the block's chance lies in it.
    chain.contracts.get_mut(&at).unwrap().kept.insert([&[0][..], &nine].concat(), vec![6; 64]);
    assert_eq!(opens(&mut chain, &object([7; 48], &[&[0], &one, &nine])), None, "another's");
    let drawn = hash::hash(hash::Tag::Contract, &[&[&[6; 64][..], &one].concat()]);
    let open = object(at, &[&[1], &one, &ninety, &drawn[..8]]);
    assert_eq!(opens(&mut chain, &closed), Some(vec![out(BEN, DEPOSIT, Some(open.clone()))]));
    println!("draw: {} steps to open one", chain.took.0);
    assert_eq!(opens(&mut chain, &open), None, "it is open");
    assert_eq!(chain.calls(at, BEN, b"x", DEPOSIT, &[]), None, "a word too many");
}

/// A height is a step of time that blocks may share: no contract may take two calls at one height for two in one block.
#[test]
fn two_calls_at_one_height_come_to_the_same_in_two_blocks_as_in_one() {
    let mut chain = Chain::default();
    let first = [&b"shells\0\0\0\0\0\0\0\0\0\0\x02"[..], &1_000u64.to_le_bytes()].concat();
    let (at, _) = chain.puts(&BUILT[0], ANN, &first, 0, &[]).unwrap();
    let makes = |amount: u64| [&amount.to_le_bytes()[..], &BEN].concat();
    chain.both(at, [(ANN, &makes(600), DEPOSIT, &[]), (ANN, &makes(400), DEPOSIT, &[])]);
    assert_eq!(chain.calls(at, ANN, &makes(1), DEPOSIT, &[]), None, "there are all of them");

    let shells = [token([7; 48], b"shells", 2, 4_000_000)];
    let (at, _) = chain.puts(&BUILT[1], ANN, &[0], 1_000_000 + DEPOSIT, &shells).unwrap();
    let swaps: (_, &[u8], _, &[_]) = (BEN, &[2], 100_000 + DEPOSIT, &[]);
    let [one, two] = chain.both(at, [swaps, swaps]);
    assert_ne!(one, two, "the second pays the price the first left");

    let boat = Asset::Object { issuer: [7; 48], marks: 0, data: vec![5] };
    let (at, _) = chain.puts(&BUILT[2], ANN, &[asks(0, &[LEAST]), vec![0]].concat(), DEPOSIT, &shells).unwrap();
    let (sale, buys) = ([asks(0, &[50_000]), vec![0]].concat(), [&[1][..], &ANN, &boat.encode()].concat());
    let [_, bought] = chain.both(at, [(ANN, &sale, DEPOSIT, std::slice::from_ref(&boat)), (BEN, &buys, 50_000, &[])]);
    assert_eq!(bought, [out(BEN, DEPOSIT, Some(boat)), out(ANN, 50_000, None)]);

    let (at, _) = chain.puts(&BUILT[3], ANN, &[], DEPOSIT, &[]).unwrap();
    let closed = chain.both(at, [(BEN, &[], DEPOSIT, &[]); 2]).map(|outs| outs[0].carries.clone().unwrap());
    assert_ne!(closed[0], closed[1], "two of one height are two things");
    chain.contracts.get_mut(&at).unwrap().kept.insert([&[0][..], &9u64.to_le_bytes()].concat(), vec![6; 64]);
    let drawn = closed.map(|thing| match &chain.calls(at, BEN, &[], DEPOSIT, &[thing]).unwrap()[0].carries {
        Some(Asset::Object { data, .. }) => data[17..].to_vec(),
        _ => panic!("no object"),
    });
    assert_ne!(drawn[0], drawn[1], "and one chance draws each apart");
}
