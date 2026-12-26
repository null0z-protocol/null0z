//! Private contracts (spec: "Private contracts"): notes that a program owns in place of a person, its state and what
//! it holds hidden, a payment's proof showing that the program said yes.
//!
//! A program is a list of [`ORDERS`] orders on sixteen numbers of 64 bits, with no jump, so it always ends. It is
//! asked about a list of words, what the call takes, leaves and pays ([`Seen`]), and says yes or no. The circuit runs
//! the same orders on the same list (`p3_flock::gadgets::rule`).

use std::hint::black_box;

use hash::{Digest, Second, Tag, hash, second};
use note::{Back, Note, Terms, Thing};
use zeroize::{Zeroize, Zeroizing};

pub mod text;

/// The orders of a program.
pub const ORDERS: usize = 1 << 12;
/// The numbers it works on.
pub const NUMBERS: usize = 16;
/// Words of the list it reads: order `i` has word `i % LIST` at hand.
pub const LIST: usize = 256;
/// Words of a contract's state, and of what a caller tells the program.
pub const STATE: usize = 16;
/// The notes of a contract a transaction may take, and those it may go on in.
pub const PLACES: usize = 2;
/// The outputs a program is told of.
pub const SEEN: usize = 4;
/// Bytes of the seal under the contract's key: the state, the value, the amount, the asset, `r` and the lock, then
/// zeros.
const KEYED: usize = 384;
/// Bytes of the seal for whom the note goes back to: its owner, the value, the amount, the asset, `r` and from which
/// height it does, then zeros.
const BACK: usize = 256;
/// Bytes of a note's two seals.
pub const SEALED: usize = KEYED + BACK;

/// A contract's state.
pub type State = [u64; STATE];
/// Where the list has the hash of what the caller tells, by which a rule knows them.
pub const NAME: std::ops::Range<usize> = 163..171;

/// A program: [`ORDERS`] orders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program(Vec<u64>);

/// A contract: its program, and the key its notes are sealed under. Who has both can call it.
#[derive(Clone, PartialEq, Eq)]
pub struct Contract {
    /// What decides.
    pub program: Program,
    /// The secret of those who take part.
    pub key: [u8; 32],
}

/// A note a contract goes on in, but for what it holds.
#[derive(Clone, PartialEq, Eq)]
pub struct Next {
    /// The contract's state after the call.
    pub state: State,
    /// The note's randomness.
    pub r: Zeroizing<Digest>,
    /// Whom it goes back to, and from when: that of the note taken at its place, or else at the other, if one is.
    pub back: Back,
}

/// What a call gives the program.
#[derive(Clone, PartialEq, Eq)]
pub struct Call {
    /// The contract called.
    pub contract: Contract,
    /// The states of the notes taken: the transaction's first inputs, where there is one.
    pub taken: [Option<State>; PLACES],
    /// What the contract goes on in: the transaction's first outputs, where it does.
    pub next: [Option<Next>; PLACES],
    /// Words for the program.
    pub told: State,
}

/// What a program is told of a call beside the call itself.
pub struct Seen<'a> {
    /// The notes taken.
    pub taken: [Option<&'a Note>; PLACES],
    /// The first outputs: what they hold, and `inner`.
    pub made: [(u64, &'a Thing, &'a Digest); SEEN],
    /// The thing the transaction moves beside coins, zeros where no amount is.
    pub asset: &'a Digest,
    /// The owner of the third note in, if it holds something, has no lock and is the spender's.
    pub caller: Option<&'a Digest>,
    /// The transaction's `not_before`.
    pub not_before: u64,
}

/// A contract's note, opened.
pub struct Opened {
    /// The state it carries: `None` in the seal for whom it goes back to, who has its owner in its place.
    pub state: Option<State>,
    /// The owner tag it was paid to.
    pub owner: Digest,
    /// The note.
    pub note: Note,
    /// Its randomness.
    pub r: Zeroizing<Digest>,
}

/// `N` words from bytes, low byte first.
fn words<const N: usize>(bytes: &[u8]) -> [u64; N] {
    std::array::from_fn(|at| u64::from_le_bytes(std::array::from_fn(|byte| bytes[8 * at + byte])))
}

fn bytes(words: &[u64]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(words.iter().flat_map(|word| word.to_le_bytes()).collect())
}

impl Program {
    /// `orders`, then orders that change nothing. `None` for more than [`ORDERS`].
    #[must_use]
    pub fn new(mut orders: Vec<u64>) -> Option<Self> {
        (orders.len() <= ORDERS).then(|| {
            orders.resize(ORDERS, 0);
            Self(orders)
        })
    }

    /// Its orders.
    #[must_use]
    pub fn orders(&self) -> &[u64] {
        &self.0
    }

    /// Its hash, which its contracts' owners are of.
    #[must_use]
    pub fn id(&self) -> Digest {
        hash(Tag::Rule, &[&bytes(&self.0)])
    }

    /// Whether it says yes to `list`: its first number is 1 at the end.
    #[must_use]
    pub fn allows(&self, list: &[u64; LIST]) -> bool {
        let orders = self.0.iter().zip(list.iter().cycle());
        orders.fold([0; NUMBERS], |numbers, (&order, &hand)| ordered(numbers, order, hand))[0] == 1
    }
}

/// The numbers after `order`, with the word `hand` at hand. Its bits from the lowest: what it does (3), its first number
/// (4), its second (4), where the result goes (4), whether the last 48 are the second number, and if not, whether that
/// is the word at hand.
fn ordered(mut numbers: [u64; NUMBERS], order: u64, hand: u64) -> [u64; NUMBERS] {
    // The program is the caller's secret, so nothing is read at a place it says and no branch is taken on it: every
    // number is read and written, and every kind of order done. The masks go through a `black_box`: a compiler that knows
    // one for a bit makes a branch of it.
    let is = |x: u64, y: u64| black_box(u64::from(x == y)).wrapping_neg();
    let bit = |at: u32| black_box(order >> at & 1).wrapping_neg();
    let number = |from: u32| (0..).zip(&numbers).fold(0, |sum, (at, one)| sum | one & is(order >> from & 15, at));
    let (a, own) = (number(3), number(7));
    let other = own ^ (own ^ hand) & bit(16);
    let b = other ^ (other ^ order >> 16) & bit(15);
    let compared = u64::from(a < b) | u64::from(a == b) << 1;
    let all = [a & b, a ^ b, a.wrapping_add(b), a.wrapping_sub(b), a << (b % 64), a >> (b % 64), compared, b];
    let made = (0..).zip(all).fold(0, |made, (kind, one)| made | one & is(order & 7, kind));
    for (at, number) in (0..).zip(&mut numbers) {
        *number ^= (*number ^ made) & is(order >> 11 & 15, at);
    }
    numbers
}

impl Contract {
    /// The owner tags of its note with `state`, under both hashes.
    #[must_use]
    pub fn owners(&self, state: &State) -> [Digest; 2] {
        let (program, state) = (self.program.id(), hash(Tag::RuleState, &[&bytes(state)]));
        let parts: [&[u8]; 3] = [&program, &state, &self.key];
        [hash(Tag::RuleOwner, &parts), second(Second::Rule, &parts)]
    }

    /// Opens the seal of a note of its own by its commitments and its `rho`: `None` if it is none of its.
    #[must_use]
    pub fn open(&self, seals: &[u8; SEALED], cms: [&Digest; 2], rho: &Digest) -> Option<Opened> {
        let open = padded(&self.key, &seals[..KEYED], cms[0], false);
        let (state, held) = open.split_at(8 * STATE);
        let (state, Some(Terms::Rule(back))) = (words(state), note::lock_from(&held[144..][..note::LOCK])) else {
            return None;
        };
        let [owner, owner2] = self.owners(&state);
        let opened = opened(held, owner, back, rho)?;
        let second = note::inner2(&owner2, &opened.r, opened.note.lock.as_ref());
        let second = note::commitment2(opened.note.value, &opened.note.thing, rho, &second);
        (note::commit(&opened.note, &owner, &opened.r) == *cms[0] && second == *cms[1])
            .then_some(Opened { state: Some(state), ..opened })
    }
}

/// Opens the seal of a contract's note for the `person` it goes back to, who knows the way back's `secret`.
#[must_use]
pub fn open_back(
    secret: &[u8; 32],
    person: &Digest,
    seals: &[u8; SEALED],
    cm: &Digest,
    rho: &Digest,
) -> Option<Opened> {
    let open = padded(secret, &seals[KEYED..], cm, true);
    let (owner, held) = open.split_first_chunk::<64>()?;
    let back = Back { secret: *secret, height: words::<1>(&held[144..])[0], person: *person };
    let opened = opened(held, *owner, back, rho)?;
    (note::commit(&opened.note, owner, &opened.r) == *cm).then_some(opened)
}

/// The note whose value, amount, asset and `r` are `held`.
fn opened(held: &[u8], owner: Digest, back: Back, rho: &Digest) -> Option<Opened> {
    let [value, amount] = words(held);
    let digest = |from: usize| -> Digest { std::array::from_fn(|at| held[from + at]) };
    let thing = Thing { amount, asset: digest(16) };
    let note = Note { value, thing, rho: *rho, memo: [0; note::MEMO], lock: Some(Terms::Rule(back)) };
    note.thing.stated().then(|| Opened { state: None, owner, r: Zeroizing::new(digest(80)), note })
}

/// `text` under the pad of `secret` for the note `cm`, or that undone. A pad is used once: `cm` is of a fresh `r`.
fn padded(secret: &[u8; 32], text: &[u8], cm: &Digest, back: bool) -> Zeroizing<Vec<u8>> {
    // The second part's are numbered on from the first's, `KEYED` bytes of 64 each.
    let (tag, first) = if back { (Tag::RuleBack, 6) } else { (Tag::RuleKey, 0) };
    let pads = (first..).map(|at| Zeroizing::new(hash(tag, &[secret, cm, &u32::to_le_bytes(at)])));
    let blocks = text.chunks(64).zip(pads);
    Zeroizing::new(
        blocks.flat_map(|(text, pad)| text.iter().zip(*pad).map(|(a, b)| a ^ b).collect::<Vec<_>>()).collect(),
    )
}

impl Next {
    /// `inner` and `inner2` of the note `contract` goes on in.
    #[must_use]
    pub fn inners(&self, contract: &Contract) -> [Digest; 2] {
        let ([owner, owner2], lock) = (contract.owners(&self.state), Terms::Rule(self.back.clone()));
        [note::inner(&owner, &self.r, Some(&lock)), note::inner2(&owner2, &self.r, Some(&lock))]
    }

    /// The two seals of that note, which holds `value` and `thing` and whose commitment is `cm`.
    #[must_use]
    pub fn seals(&self, contract: &Contract, value: u64, thing: &Thing, cm: &Digest) -> [u8; SEALED] {
        let held = [&value.to_le_bytes()[..], &thing.amount.to_le_bytes(), &thing.asset, &self.r[..]].concat();
        let (held, lock) = (Zeroizing::new(held), note::lock_bytes(Some(&Terms::Rule(self.back.clone()))));
        let mut keyed = Zeroizing::new([&bytes(&self.state)[..], &held, &lock].concat());
        keyed.resize(KEYED, 0);
        let height = self.back.height.to_le_bytes();
        let mut back = Zeroizing::new([&contract.owners(&self.state)[0][..], &held, &height].concat());
        back.resize(BACK, 0);
        let keyed = padded(&contract.key, &keyed, cm, false);
        let sealed = [&keyed[..], &padded(&self.back.secret, &back, cm, true)].concat();
        std::array::from_fn(|at| sealed[at])
    }
}

impl Call {
    /// The list its program is asked about. The places come first: the states before and after of each, then of each
    /// whether a note is taken, its value and its amount, whether one goes on, and the height and the person of the way
    /// back. Then of each output [`Seen`] its value, its amount and `inner`; the asset; the caller; `not_before`; the
    /// caller's words and their hash. What is not there is zeros.
    #[must_use]
    pub fn list(&self, seen: &Seen<'_>) -> Zeroizing<[u64; LIST]> {
        let mut list = Zeroizing::new(Vec::with_capacity(LIST));
        let next = |place: usize| self.next[place].as_ref();
        for (place, taken) in self.taken.iter().enumerate() {
            list.extend(taken.unwrap_or_default());
            list.extend(next(place).map_or_default(|next| next.state));
        }
        for (place, note) in seen.taken.into_iter().enumerate() {
            let back = match note.and_then(|note| note.lock.as_ref()) {
                Some(Terms::Rule(back)) => Some(back),
                _ => None,
            };
            let back = next(place).map(|next| &next.back).or(back);
            let held = note.map_or([0; 3], |note| [1, note.value, note.thing.amount]);
            list.extend(held.into_iter().chain([u64::from(next(place).is_some())]));
            list.push(back.map_or(0, |back| back.height));
            list.extend(back.map_or([0; 8], |back| words(&back.person)));
        }
        for (value, thing, inner) in seen.made {
            list.extend([value, thing.amount]);
            list.extend(words::<8>(inner));
        }
        list.extend(words::<8>(seen.asset));
        list.extend(seen.caller.map_or([0; 8], |caller| words(caller)));
        list.push(seen.not_before);
        list.extend(self.told);
        list.extend(words::<8>(&hash(Tag::RuleTold, &[&bytes(&self.told)])));
        list.resize(LIST, 0);
        Zeroizing::new(std::array::from_fn(|at| list[at]))
    }
}

impl Drop for Contract {
    fn drop(&mut self) {
        self.program.0.zeroize();
        self.key.zeroize();
    }
}

impl Drop for Next {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        self.taken.zeroize();
        self.told.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A contract of a hundred orders, a note it goes on in, and what that note holds.
    fn made() -> (Contract, Next, (u64, Thing)) {
        let orders = (0..100u64).map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1)).collect();
        let back = Back { secret: [5; 32], height: 9_000, person: [6; 64] };
        let next = Next { state: std::array::from_fn(|at| at as u64 + 1), r: Zeroizing::new([8; 64]), back };
        (
            Contract { program: Program::new(orders).unwrap(), key: [77; 32] },
            next,
            (65, Thing { amount: 3, asset: [80; 64] }),
        )
    }

    /// The commitments of that note with `rho` of nines.
    fn commitments(contract: &Contract, next: &Next, (value, thing): &(u64, Thing)) -> [Digest; 2] {
        let [inner, inner2] = next.inners(contract);
        [note::commitment(*value, thing, &[9; 64], &inner), note::commitment2(*value, thing, &[9; 64], &inner2)]
    }

    /// The values of an implementation of its own: `TupleHash256` by `PyCryptodome`, `BLAKE2b` by Python's library.
    #[test]
    fn hashes_and_seals_are_another_implementations() {
        let (contract, next, held) = made();
        let [cm, cm2] = commitments(&contract, &next, &held);
        let ([owner, owner2], seals) = (contract.owners(&next.state), next.seals(&contract, held.0, &held.1, &cm));
        #[rustfmt::skip]
        let expected = [
            (contract.program.id(),                           "2bef4d1b7ae1a0d4db022201beb9d713e1ab9bf97c35a342e55808059257b609f2a26852dee45e8fc2c471a1648e9dce8cb51effcb0e031f820efbcbe95fe462"),
            (owner,                                           "09e952243a93259a6f954a2b06496490cef869b05fcf71eff6c67de085c46fed92d6de3193c75bd957a5677198d3eb340856efb069087fe0b904f20b225aafc6"),
            (owner2,                                          "86d3909128b864e1f4bb6d45f459781db4225cc9928e68812f429fc39902a9e4a76d9fba8977dc28fd70d0b627f0dd6caad343d8e5ad55f00d48b68f18f4b57b"),
            (cm,                                              "9e75c5f73cecb6f3a2092cadb09db0b6b11ef70827bfa4ca86679a5f531871a8dbae30f103f7ef4eb26ebefbc58548fcc53a67fbd695deb8e648f2fdfb6c4cff"),
            (cm2,                                             "6fd8ba30d0e0d3736fc45b5b2c8f704d26518ee6d44bc6bfadce5cb6774583c71a328223a490f592698a16b2e969715537b4ee3ebdf633a1f999ec777ae0b59c"),
            (hash(Tag::Rule, &[&seals]),                      "d9b0c23dfc9fc1087c4f800d4d9ec8eb1acadcbfd7991c2560c80f51eb1707d7c5982a17c66f1056915f40ffbf98fc06424454198c28dd352a73333e141f9159"),
            (hash(Tag::RuleTold, &[&bytes(&next.state)]),     "4683993a60fe95c7c02e83ab774d34e5357b33fa8e4a00fa7554c851a243659c7a9d8d3dc36baab79f30093efe70620a44f90f184fa71e66ea3cb0ee50f69de1"),
        ];
        for (digest, hex) in expected {
            let byte = |at: usize| u8::from_str_radix(&hex[2 * at..][..2], 16).unwrap();
            assert_eq!(digest, std::array::from_fn(byte), "{hex}");
        }
    }

    #[test]
    fn a_note_opens_for_its_contract_and_for_whom_it_goes_back_to_and_for_nobody_else() {
        let (contract, next, held) = made();
        let ([cm, cm2], rho) = (commitments(&contract, &next, &held), [9; 64]);
        let seals = next.seals(&contract, held.0, &held.1, &cm);
        let opened = contract.open(&seals, [&cm, &cm2], &rho).expect("its own note");
        assert!((opened.state, opened.note.value, &opened.note.thing) == (Some(next.state), 65, &held.1));
        assert!(opened.note.lock == Some(Terms::Rule(next.back.clone())) && opened.r == next.r);
        let Back { secret, person, .. } = next.back;
        let back = open_back(&secret, &person, &seals, &cm, &rho).expect("whom it goes back to");
        assert_eq!((back.state, back.owner, back.note), (None, contract.owners(&next.state)[0], opened.note));

        let other = Contract { program: contract.program.clone(), key: [78; 32] };
        assert!(other.open(&seals, [&cm, &cm2], &rho).is_none(), "another key");
        let other = Contract { program: Program::new(vec![]).unwrap(), key: contract.key };
        assert!(other.open(&seals, [&cm, &cm2], &rho).is_none(), "another program");
        assert!(contract.open(&seals, [&cm, &[0; 64]], &rho).is_none(), "a second commitment that is not its");
        assert!(open_back(&[4; 32], &person, &seals, &cm, &rho).is_none(), "another secret");
        assert!(open_back(&secret, &[7; 64], &seals, &cm, &rho).is_none(), "another person");
        for at in 0..SEALED {
            let mut changed = seals;
            changed[at] ^= 1;
            let (own, back) =
                (contract.open(&changed, [&cm, &cm2], &rho), open_back(&secret, &person, &changed, &cm, &rho));
            // The zeros at the end of a seal are nobody's to read.
            let read = if at < KEYED { at < 8 * STATE + 144 + note::LOCK } else { at < KEYED + 64 + 144 + 8 };
            assert_eq!((own.is_none(), back.is_none()), (read && at < KEYED, read && at >= KEYED), "byte {at}");
        }
    }

    #[test]
    fn a_program_says_yes_by_its_first_number_alone() {
        let list: [u64; LIST] = std::array::from_fn(|at| at as u64);
        // What, the first number, the second, where the result goes, and the last 48 bits or the word at hand.
        let own = |what: u64, a: u64, own: u64, to: u64| what | a << 3 | to << 11 | 1 << 15 | own << 16;
        let hand = |what: u64, a: u64, to: u64| what | a << 3 | to << 11 | 1 << 16;
        let two = |what: u64, a: u64, b: u64, to: u64| what | a << 3 | b << 7 | to << 11;
        let says = |orders: Vec<u64>| Program::new(orders).unwrap().allows(&list);
        assert!(
            says(vec![own(7, 0, 1, 0)])
                && !says(vec![])
                && !says(vec![own(7, 0, 3, 0)])
                && !says(vec![own(7, 0, 1, 1)])
        );
        #[rustfmt::skip]
        let table = [
            (0, 12, 10, 8), (1, 12, 10, 6),  (2, 12, 10, 22),  (3, 12, 10, 2), (3, 10, 12, u64::MAX - 1),
            (4, 12, 2, 48), (4, 12, 66, 48), (5, 12, 2, 3),    (6, 10, 12, 1), (6, 12, 12, 2),
            (6, 12, 10, 0), (7, 12, 10, 10),
        ];
        for (what, a, b, result) in table {
            let numbers = std::array::from_fn(|at| [a, b].get(at).copied().unwrap_or(0));
            assert_eq!(ordered(numbers, two(what, 0, 1, 5), 0)[5], result, "{what} of {a} and {b}");
            assert_eq!(ordered(numbers, own(what, 0, b, 5), 0)[5], result, "{what} of {a} and its own {b}");
            assert_eq!(ordered(numbers, hand(what, 0, 5), b)[5], result, "{what} of {a} and {b} at hand");
        }
        // The word at hand comes round again after the last.
        let mut orders = vec![0; LIST + 2];
        orders[LIST + 1] = hand(7, 0, 0);
        assert!(says(orders));
        assert!(Program::new(vec![0; ORDERS]).is_some() && Program::new(vec![0; ORDERS + 1]).is_none());
    }

    /// An order done over every number and every kind is the order done at the places it names.
    #[test]
    fn an_order_done_at_every_place_is_the_one_it_names() {
        let words = |at: u64| words::<8>(&hash(Tag::RuleTold, &[&at.to_le_bytes()]));
        for turn in 0..1024 {
            let ([order, hand, few, ..], more) = (words(3 * turn), [words(3 * turn + 1), words(3 * turn + 2)]);
            // Small numbers too, or no two would ever be equal.
            let numbers: [u64; NUMBERS] = std::array::from_fn(|at| more[at / 8][at % 8] >> (few % 64));
            let at = |from: u32| (order >> from & 15) as usize;
            let a = numbers[at(3)];
            let b = match order >> 15 & 3 {
                0 => numbers[at(7)],
                2 => hand,
                _ => order >> 16,
            };
            let mut plain = numbers;
            plain[at(11)] = match order & 7 {
                0 => a & b,
                1 => a ^ b,
                2 => a.wrapping_add(b),
                3 => a.wrapping_sub(b),
                4 => a << (b % 64),
                5 => a >> (b % 64),
                6 => u64::from(a < b) | u64::from(a == b) << 1,
                _ => b,
            };
            assert_eq!(ordered(numbers, order, hand), plain, "{order:x}");
        }
    }

    #[test]
    fn the_list_says_what_is_there_and_zeros_for_the_rest() {
        let (contract, next, (value, thing)) = made();
        let note =
            Note { value, thing, rho: [9; 64], memo: [0; note::MEMO], lock: Some(Terms::Rule(next.back.clone())) };
        let (first, empty) = ((7, &Thing::NONE, &[3; 64]), (0, &Thing::NONE, &[0; 64]));
        let told = std::array::from_fn(|at| 200 + at as u64);
        let seen =
            |taken| Seen { taken, made: [first, empty, empty, empty], asset: &[80; 64], caller: None, not_before: 500 };
        let call = Call { contract: contract.clone(), taken: [None, Some([4; STATE])], next: [None, None], told };
        let list = call.list(&seen([None, Some(&note)]));
        assert_eq!((list[..48].iter().all(|word| *word == 0), &list[48..64], list[32]), (false, &[0; 16][..], 4));
        assert_eq!(list[64..77], [0; 13], "no first place");
        assert_eq!(list[77..82], [1, 65, 3, 0, 9_000], "taken, value, amount, goes on, height");
        assert_eq!(list[82..90], words::<8>(&[6; 64]));
        assert_eq!((list[90], list[91], &list[92..100]), (7, 0, &words::<8>(&[3; 64])[..]));
        assert_eq!((&list[130..138], &list[138..146]), (&words::<8>(&[80; 64])[..], &[0; 8][..]));
        assert_eq!((list[146], &list[147..163]), (500, &told[..]));
        assert_eq!(list[163..171], words::<8>(&hash(Tag::RuleTold, &[&bytes(&told)])));
        assert_eq!(list[171..], [0; LIST - 171]);
        let call = Call { contract, taken: [None, None], next: [Some(next.clone()), None], told };
        let list = call.list(&Seen { caller: Some(&[2; 64]), ..seen([None, None]) });
        assert_eq!((&list[..16], &list[16..32]), (&[0; 16][..], &next.state[..]));
        assert_eq!((&list[64..69], &list[138..146]), (&[0, 0, 0, 1, 9_000][..], &words::<8>(&[2; 64])[..]));
    }
}
