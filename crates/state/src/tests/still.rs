//! While no network's relays make the blocks, a chain is byte for byte what it was before they could: its blocks, what
//! takes each back, the state saved after it and the hash of that state in the next header.

use super::*;

/// The hash of all of it, over a chain with rewards, payments in both pools, a bond that is posted, votes and is cut,
/// and headers that name a block; from the code before any of the rules of relays' blocks.
const BEFORE: &str = "50b811d55135dedfa438828815099fb1b960d7cd7439618c0b14e60a2fc8f52b08754562e0410fa5bd408e2ea3d9980399adf1b5050d560609e534faf189e2c0";

#[test]
fn a_chain_is_byte_for_byte_what_it_was_before_relays_could_make_blocks() {
    use coinbase::wrong::{Votes, voted};
    use finality::{Message, Said::First};
    // The main network's numbers: under others the chain is another.
    if (chain::TARGET, money::MATURITY, money::WEEK) != (300, 200, 2_016) {
        return;
    }
    let (mut state, mut all) = (State::default(), [0; 64]);
    // What a file keeps of a set lies in no order, so of a file's bytes only which there are is a chain's.
    let kept = |mut file: Vec<u8>| {
        file.sort_unstable();
        file
    };
    let mut takes = |state: &mut State, txs: Vec<Tx>, wrongs: Vec<Wrong>, last: Digest| {
        let mut b = block(state, txs);
        (b.wrongs, b.header.last) = (wrongs, last);
        b.header.txs = b.txs_root();
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        all = hash(
            Tag::Content,
            &[&all, &b.encode(), &b.light(), &kept(undo.encode()), &kept(state.encode()), &state.root()],
        );
    };
    for _ in 0..PAID {
        takes(&mut state, vec![], vec![], [0; 64]);
    }
    let open = unshield(&state, 1, vec![pays(100, 0)], 5);
    let coin = (open.id(), 0);
    let after = (state.height(), [7; 64]);
    let posting = posts(unshield(&state, 5, vec![], 1), [9; 32], money::BOND);
    takes(&mut state, vec![open, posting], vec![], [0; 64]);
    let paid = pay(&state, &[coin], vec![pays(60, 1), pays(30, 0)], 10);
    takes(&mut state, vec![paid], vec![], [0; 64]);
    while state.height() < VOTES_FROM {
        takes(&mut state, vec![], vec![], [0; 64]);
    }
    let relay = keys::Identity::new([9; 32]);
    let said = [1, 2].map(|block| {
        let message = Message { round: 0, said: First(Some([block; 64]), None) };
        (message, Box::new(relay.vote(&voted(&after, message), [5; 32])))
    });
    let wrong = Wrong { key: Box::new(*relay.key()), proof: Proof::Votes(Votes { after, said }) };
    let named = state.tip();
    takes(&mut state, vec![], vec![wrong], named);
    takes(&mut state, vec![], vec![], named);
    let halves = all.iter().flat_map(|byte| [byte >> 4, byte & 15]);
    let hex: String = halves.filter_map(|half| char::from_digit(half.into(), 16)).collect();
    assert_eq!(hex, BEFORE);
}
