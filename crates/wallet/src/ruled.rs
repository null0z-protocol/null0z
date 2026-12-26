//! Private contracts in the wallet (spec: "Private contracts"): a contract as text, which those who take part give each
//! other; its notes, found by its key as the chain is read; a call, tried in the open before it is proven; and the notes
//! that come back to this wallet, which its words alone find.

use crate::ledger::{chunk, chunked, coin_bytes, read_coin};
use crate::sale::Sales;
use crate::spending::{input, signed};
use crate::text::{coded, decoded};
use crate::{Coin, Ledger, MEMO, Owned, Spent};
use hash::{Digest, Tag, hash};
use keys::{Address, Seed};
use note::{Back, Note, Terms, Thing};
use rule::text::{Rule, TEXT, VERSION};
use rule::{Contract, Next, Opened, PLACES, SEALED, SEEN, STATE, Seen, State};
use spend::Witness;
use tx::{Tx, take};
use zeroize::Zeroizing;

/// The most bytes of a contract as text hands it on: how its program is made, its key, where it begins and a rule.
const MOST: usize = 1 + 32 + 8 + 4 + TEXT;

/// A private contract this wallet knows: its rule, the key of those who take part, and its unspent notes with the state
/// each carries.
pub struct Contracted {
    /// Its rule, as text.
    pub rule: Rule,
    /// Its program and its key.
    pub contract: Contract,
    /// The height it began at: no block before it holds a note of its own.
    pub from: u64,
    /// This wallet's name in it ([`name`]), zeros in one just read from its text.
    pub own: [u64; 8],
    /// Its notes.
    pub held: Vec<(State, Coin)>,
    /// The nullifiers of those that were paid in: no note of it was taken where they were made. Of any other nothing is
    /// known, since who ends a note as the rule allows can pay in one that looks like what the rule left.
    pub paid_in: Vec<Digest>,
}

/// Whose a note found by other means than its sealed text is.
#[derive(Clone, Copy)]
pub(crate) enum Whose {
    /// The wallet's: what it is paid for something it sold.
    Own,
    /// A contract's, by its place among those the wallet knows, with this state, and whether it was paid in.
    Contract(usize, State, bool),
    /// A contract's that comes back to this wallet.
    Back,
}

impl Contracted {
    /// The contract of `rule` with this key, begun at the height `from`.
    #[must_use]
    pub fn new(rule: Rule, key: [u8; 32], from: u64) -> Contracted {
        let contract = Contract { program: rule.program.clone(), key };
        Contracted { rule, contract, from, own: [0; 8], held: vec![], paid_in: vec![] }
    }

    /// The contract as one the wallet of `seed` takes part in.
    #[must_use]
    pub fn known_to(self, seed: &Seed) -> Contracted {
        Contracted { own: name(&secret(seed, &self.contract.key)), ..self }
    }

    /// The contract without its notes.
    fn given(&self) -> Zeroizing<Vec<u8>> {
        let text = chunk(self.rule.text.as_bytes());
        Zeroizing::new([&[VERSION], &self.contract.key[..], &self.from.to_le_bytes(), &text].concat())
    }

    fn read(b: &mut &[u8]) -> Option<Contracted> {
        (*take::<1>(b)? == [VERSION]).then_some(())?;
        let (key, from) = (*take(b)?, u64::from_le_bytes(*take(b)?));
        Some(Contracted::new(Rule::read(std::str::from_utf8(chunked(b)?).ok()?).ok()?, key, from))
    }

    /// The contract as text, for those who take part: who has it sees what it holds and calls it as its rule allows.
    #[must_use]
    pub fn text(&self) -> Zeroizing<String> {
        Zeroizing::new(coded('c', &self.given()))
    }

    /// The contract in `text`, or `None` if it is not one or its checksum fails.
    #[must_use]
    pub fn parse(text: &str) -> Option<Contracted> {
        let len = (text.len() / 2).checked_sub(4).filter(|len| *len <= MOST)?;
        let bytes = Zeroizing::new(decoded('c', len, text)?);
        let b = &mut bytes.as_slice();
        Contracted::read(b).filter(|_| b.is_empty())
    }
}

/// `contracts` with their notes, as the store keeps them.
#[must_use]
pub fn encode(contracts: &[Contracted]) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(vec![]);
    for contracted in contracts {
        b.extend_from_slice(&contracted.given());
        b.extend(contracted.own.iter().flat_map(|word| word.to_le_bytes()));
        b.extend((contracted.held.len() as u64).to_le_bytes());
        for (state, coin) in &contracted.held {
            b.extend(state.iter().flat_map(|word| word.to_le_bytes()));
            b.extend_from_slice(&coin_bytes(coin));
            b.push(u8::from(contracted.paid_in.contains(&coin.0.nullifier)));
        }
    }
    b
}

/// The contracts [`encode`] wrote, or `None` if these bytes are not that.
#[must_use]
pub fn decode(mut b: &[u8]) -> Option<Vec<Contracted>> {
    let (b, mut contracts) = (&mut b, vec![]);
    while !b.is_empty() {
        let mut contracted = Contracted::read(b)?;
        contracted.own = words(take::<64>(b)?);
        for _ in 0..u64::from_le_bytes(*take(b)?) {
            let (state, coin) = (words::<STATE>(take::<{ 8 * STATE }>(b)?), read_coin(b)?);
            match take::<1>(b)? {
                [0] => (),
                [1] => contracted.paid_in.push(coin.0.nullifier),
                _ => return None,
            }
            contracted.held.push((state, coin));
        }
        contracts.push(contracted);
    }
    Some(contracts)
}

/// `N` words from their bytes.
fn words<const N: usize>(b: &[u8]) -> [u64; N] {
    std::array::from_fn(|at| u64::from_le_bytes(std::array::from_fn(|byte| b[8 * at + byte])))
}

/// The secret this wallet shows a contract of this `key` to say who calls: sixteen words, of which the last eight are
/// zeros, so that it fits a rule that is told nothing else.
#[must_use]
pub fn secret(seed: &Seed, key: &[u8; 32]) -> Zeroizing<State> {
    let secret = Zeroizing::new(hash(Tag::Key, &[b"rule name", seed, key]));
    let mut words = secret.as_chunks().0.iter().map(|word| u64::from_le_bytes(*word));
    Zeroizing::new(std::array::from_fn(|_| words.next().unwrap_or(0)))
}

/// The name others know who tells `secret` by, of which a rule keeps as many words as it says.
#[must_use]
pub fn name(secret: &State) -> [u64; 8] {
    let bytes: Zeroizing<Vec<u8>> = Zeroizing::new(secret.iter().flat_map(|word| word.to_le_bytes()).collect());
    words(&hash(Tag::RuleTold, &[&bytes]))
}

impl Sales {
    /// The way back of a note paid into a contract under this `rho`, but for its height: the index of the address made
    /// for it, the secret of its seal and the address's owner tag.
    fn back(&self, rho: &Digest) -> (u32, [u8; 32], Digest) {
        let drawn = Zeroizing::new(hash(Tag::Key, &[b"back", &self.key[..], rho]));
        let index = crate::sale::AT | u32::from_le_bytes([drawn[32], drawn[33], drawn[34], drawn[35]]);
        (index, std::array::from_fn(|at| drawn[at]), self.tags.of(index).0)
    }
}

/// What a contract goes on in: its state, the coins its note holds and how much of the thing beside them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Goes {
    /// The state after.
    pub state: State,
    /// The coins.
    pub value: u64,
    /// The amount.
    pub amount: u64,
}

/// A call of a private contract, or a payment into one.
pub struct Calling<'a> {
    /// The contract.
    pub contract: &'a Contract,
    /// Its notes taken.
    pub taken: [Option<&'a (State, Coin)>; PLACES],
    /// What it goes on in.
    pub next: [Option<Goes>; PLACES],
    /// The height from which a note paid in, that follows none, comes back to this wallet.
    pub until: u64,
    /// What its program is told.
    pub told: State,
    /// This wallet's own notes beside them, two at most: the first is the caller's.
    pub coins: Vec<Spent<'a>>,
    /// Whom the third output pays, how many coins, how much of the thing, and the memo.
    pub to: Option<(Address, u64, u64, [u8; MEMO])>,
    /// The fee.
    pub fee: u64,
}

impl Calling<'_> {
    /// The thing the notes it spends hold, zeros with none.
    #[must_use]
    pub fn asset(&self) -> Digest {
        let taken = self.taken.iter().flatten().map(|(_, (coin, _))| coin);
        let mut things = taken.chain(self.coins.iter().map(|(coin, _)| *coin)).map(|coin| &coin.note.thing);
        things.find(|thing| thing.amount > 0).map_or([0; 64], |thing| thing.asset)
    }
}

/// The transaction of `calling`, its proof still to make, and its witness, as [`spend`](crate::spend()) gives a payment's:
/// four notes in and four out. What is left goes to the wallet's address 0. `None` if the notes hold too little, hold
/// two things or are of two pools, or the rule does not allow the call.
#[must_use]
pub fn call(
    seed: &Seed,
    calling: &Calling<'_>,
    anchor: Digest,
    height: u64,
    randomness: [u8; 32],
) -> Option<(Tx, Witness)> {
    let Calling { contract, taken, next, until, told, coins, to, fee } = calling;
    let random = |what: &[u8], i: u32| hash(Tag::Rho, &[what, &randomness, &i.to_le_bytes()]);
    let (own, nk) = (&keys::address(seed, 0), keys::nk(seed));
    let notes = taken.iter().flatten().map(|(_, coin)| coin).map(|(coin, path)| (coin, *path));
    let spent: Vec<Spent<'_>> = notes.chain(coins.iter().copied()).collect();
    let (first, _) = spent.first()?;
    let pool = first.pool;
    (coins.len() <= SEEN - PLACES && spent.iter().all(|(coin, _)| coin.pool == pool)).then_some(())?;

    // The contract's notes keep their places, and so do the caller's.
    let dummy = |i| crate::spending::dummy(own, &nk, &first.nullifier, i);
    let own_note = |at: usize| coins.get(at).map(input);
    let its = |at: usize| taken[at].map(|(_, (coin, path))| input(&(coin, *path)));
    let at = |at: usize| if at < PLACES { its(at) } else { own_note(at - PLACES) };
    let inputs: Vec<spend::Input> = (0..).zip(0..SEEN).map(|(i, note)| at(note).unwrap_or_else(|| dummy(i))).collect();
    let nullifiers: Vec<Digest> = (inputs.iter().enumerate())
        .map(|(at, input)| match taken.get(at) {
            Some(Some(_)) => note::taken(&input.note, &input.r),
            _ => note::nullifier(&input.note, &nk, &input.r),
        })
        .collect();

    let mut things = spent.iter().map(|(coin, _)| &coin.note.thing).filter(|thing| thing.amount > 0);
    let asset = things.next().map(|thing| thing.asset);
    things.all(|thing| Some(thing.asset) == asset).then_some(())?;
    let thing = |amount| if amount > 0 { Thing { amount, asset: asset.unwrap_or([0; 64]) } } else { Thing::NONE };
    let goes = || next.iter().flatten();
    let paid = || to.iter().map(|(_, value, amount, _)| (*value, *amount));
    let left = total(spent.iter().map(|(coin, _)| coin.note.value))?
        .checked_sub(total(goes().map(|goes| goes.value).chain(paid().map(|paid| paid.0)).chain([*fee]))?)?;
    let kept = total(spent.iter().map(|(coin, _)| coin.note.thing.amount))?
        .checked_sub(total(goes().map(|goes| goes.amount).chain(paid().map(|paid| paid.1)))?)?;

    let sales = Sales::new(seed, keys::Tags::new(seed));
    let mut seals: Vec<u8> = (0..).flat_map(|i| random(b"seals", i)).take(tx::SEALS).collect();
    let (mut outputs, mut opened, mut on) = (vec![], vec![], [None, None]);
    for at in 0..SEEN {
        let i = u32::try_from(at).ok()?;
        let rho = note::rho(&nullifiers[0], i);
        let plain = |value, amount, memo| Note { value, thing: thing(amount), rho, memo, lock: None };
        let (address, note) = match (to, next.get(at).copied().flatten()) {
            (_, Some(goes)) => (own, plain(goes.value, goes.amount, [0; MEMO])),
            (Some((address, value, amount, memo)), _) if at == PLACES => (address, plain(*value, *amount, *memo)),
            _ if at + 1 == SEEN => (own, plain(left, kept, [0; MEMO])),
            _ => (own, plain(0, 0, [0; MEMO])),
        };
        let its = next.get(at).copied().flatten().map(|goes| {
            // A call changes no way back: what follows no note at its own place has that of the note taken.
            let from = taken[at].or(taken.iter().flatten().next().copied());
            let lock = from.and_then(|(_, (coin, _))| coin.note.lock.as_ref());
            let back = if let Some(Terms::Rule(back)) = lock {
                back.clone()
            } else {
                let (_, secret, person) = sales.back(&rho);
                Back { secret, height: *until, person }
            };
            Next { state: goes.state, r: Zeroizing::new(random(b"rule r", i)), back }
        });
        let (output, opens) =
            crate::spending::made(&note, address, its.as_ref().map(|its| its.inners(contract)), randomness);
        // What opens it is in the seals; what is sealed beside it stays the wallet's own, and says nothing.
        if let Some(its) = its {
            seals[at * SEALED..][..SEALED].copy_from_slice(&its.seals(contract, note.value, &note.thing, &output.cm));
            on[at] = Some(its);
        }
        outputs.push(output);
        opened.push(opens);
    }
    let reveal = random(b"reveal", 0);
    let tx = Tx {
        version: tx::VERSION,
        anchor,
        not_before: height,
        reveal: std::array::from_fn(|at| reveal[at]),
        pool,
        nullifiers,
        outputs,
        moves: vec![],
        t_inputs: vec![],
        t_outputs: vec![],
        fee: *fee,
        proof: vec![],
        bond: None,
        carried: vec![],
        calls: vec![],
        full: None,
        seals,
    };
    let states = std::array::from_fn(|at| taken[at].map(|(state, _)| *state));
    let call = Some(rule::Call { contract: (*contract).clone(), taken: states, next: on, told: *told });
    let witness = Witness { call, ..signed(seed, &tx, inputs, opened, randomness) };
    spend::holds(&tx, 0, &witness).then_some((tx, witness))
}

/// The sum of `parts`, if it fits.
fn total(mut parts: impl Iterator<Item = u64>) -> Option<u64> {
    parts.try_fold(0, u64::checked_add)
}

/// The list the rule of `calling` is asked about, as far as it is known before the notes are made: all but the places
/// (`inner`) of the outputs. For [`Rule::asked`], which says what a call falls short of.
#[must_use]
pub fn listed(calling: &Calling<'_>, height: u64, person: &Digest) -> Zeroizing<[u64; rule::LIST]> {
    let Calling { contract, taken, next, until, told, coins, to, .. } = calling;
    let notes = taken.map(|taken| taken.map(|(_, (coin, _))| &coin.note));
    let asset = calling.asset();
    let held = |at: usize| match (next.get(at).copied().flatten(), to) {
        (Some(goes), _) => (goes.value, Thing { amount: goes.amount, asset }),
        (None, Some((_, value, amount, _))) if at == PLACES => (*value, Thing { amount: *amount, asset }),
        _ => (0, Thing::NONE),
    };
    let made: [_; SEEN] = std::array::from_fn(held);
    let new = Back { secret: [0; 32], height: *until, person: *person };
    let first = notes.into_iter().flatten().next();
    let back = |at: usize| match notes[at].or(first).and_then(|note| note.lock.as_ref()) {
        Some(Terms::Rule(back)) => back.clone(),
        _ => new.clone(),
    };
    let on = |at: usize| next[at].map(|goes| Next { state: goes.state, r: Zeroizing::new([0; 64]), back: back(at) });
    let call = rule::Call {
        contract: (*contract).clone(),
        taken: taken.map(|taken| taken.map(|(state, _)| *state)),
        next: std::array::from_fn(on),
        told: *told,
    };
    let caller = coins.first().map(|(coin, _)| *coin).filter(|coin| !coin.note.empty() && coin.note.lock.is_none());
    call.list(&Seen {
        taken: notes,
        made: std::array::from_fn(|at| (made[at].0, &made[at].1, &[0; 64])),
        asset: &asset,
        caller: caller.map(|coin| &coin.owner),
        not_before: height,
    })
}

impl Ledger {
    /// Whether all of `known` are among the contracts it follows.
    #[must_use]
    pub fn follows(&self, known: &[Contracted]) -> bool {
        known.iter().all(|known| self.contracts.iter().any(|own| own.contract == known.contract))
    }

    /// This view with `known` among the contracts it follows. One that has passed where a new one begins is read
    /// [`again`](Ledger::again), from the release's state only if nothing came to this wallet or to the contract before.
    #[must_use]
    pub fn following(mut self, known: Vec<Contracted>, birthday: Option<u64>) -> Ledger {
        let new = |new: &Contracted| self.contracts.iter().all(|own| own.contract != new.contract);
        let new: Vec<Contracted> = known.into_iter().filter(new).collect();
        let first = new.iter().map(|new| new.from).min();
        self.contracts.extend(new);
        match first {
            Some(first) if first < self.end.height => self.again(birthday.map(|birthday| birthday.min(first))),
            _ => self,
        }
    }

    /// The notes of contracts `txs` make that this wallet can open: by the key of one it knows, or as whom it goes back
    /// to, by the note's own `rho` or as one the same call took did, at either place.
    pub(crate) fn contracted(&self, txs: &[Tx]) -> Vec<(Whose, Owned)> {
        let mut found = vec![];
        let sales = self.viewer.sales.as_ref();
        for (tx, first) in txs.iter().filter_map(|tx| Some((tx, tx.nullifiers.first()?))) {
            let outputs = tx.outputs.iter().zip(tx.seals.as_chunks::<SEALED>().0);
            let spends = |coin: &Owned| tx.nullifiers.iter().take(PLACES).any(|nf| *nf == coin.nullifier);
            let taken = self.backs.iter().filter(|(coin, _)| spends(coin));
            let before: Vec<_> = taken
                .filter_map(|(coin, _)| match &coin.note.lock {
                    Some(Terms::Rule(back)) => Some((coin.address, back.secret, back.person)),
                    _ => None,
                })
                .collect();
            for (place, (output, seals)) in (0..).zip(outputs) {
                let rho = note::rho(first, place);
                let owned = |opened: Opened, address| {
                    let (Opened { owner, note, r, .. }, cm2) = (opened, output.cm2);
                    let (nullifier, pool) = (note::taken(&note, &r), tx.pool);
                    Owned { pool, position: 0, height: 0, address, owner, note, r, cm2, nullifier, returned: false }
                };
                for (at, known) in self.contracts.iter().enumerate() {
                    let opened = known.contract.open(seals, [&output.cm, &output.cm2], &rho);
                    if let Some((opened, state)) = opened.and_then(|opened| opened.state.map(|state| (opened, state))) {
                        let paid_in = !known.held.iter().any(|(_, (coin, _))| spends(coin));
                        found.push((Whose::Contract(at, state, paid_in), owned(opened, 0)));
                    }
                }
                let ways = before.iter().copied().chain(sales.map(|sales| sales.back(&rho)));
                let back = ways.into_iter().find_map(|(address, secret, person)| {
                    let opened = rule::open_back(&secret, &person, seals, &output.cm, &rho)?;
                    Some((Whose::Back, owned(opened, address)))
                });
                found.extend(back);
            }
        }
        found
    }
}
