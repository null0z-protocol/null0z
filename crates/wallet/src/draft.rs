//! The transaction that goes with an action a site asks an account to approve (`login::Draft`): the site's draft of it
//! compared with the wallet's own reading of the chain and told in sentences, the account's leave for it given with the
//! answer, and the transaction the site then brings whole, signed by that leave and no other.

use crate::multi::{marked, placed};
use crate::serve::{Wrong, wrong};
use crate::{listed, random};
use hash::Digest;
use keys::{Seed, T_KEY, T_SIGNATURE, TAddr};
use login::{Action, Asks, Draft, Held, Kind, Request, Shown, number, token_name};
use std::io;
use tx::{Asset, Fallback, Token, Tx};
use wallet::calling::Ready;
use wallet::{Ledger, Paid, Public, Sent, coins, t_text};

/// The draft in `text`, if it is what `request` says by the chain as `ledger` has it, and what the person is told
/// beside the request.
pub fn compared(request: &Request, text: &str, ledger: &Ledger) -> Result<(Draft, Shown), Wrong> {
    let no = |why: &str| wrong("draft", &format!("the site's transaction is not what it asks for: {why}"));
    let draft = Draft::parse(text).ok_or_else(|| no("not one this wallet reads"))?;
    // A site drafts for the newest block, and a wallet reads the chain every few seconds.
    if draft.tx.not_before > ledger.end.height {
        return Err(wrong("behind", "the wallet has not read the chain as far as the site has"));
    }
    let is = |coin: &Public, tx: &Digest, index| {
        let own = ledger.payable(coin.address) == Some(request.address);
        own && (&coin.tx, coin.index) == (tx, index) && ledger.takes(&coin.mark())
    };
    let own = |tx: &Digest, index: u32| -> Option<Held> {
        let bare = ledger.public.iter().find(|coin| is(coin, tx, index)).map(|coin| (coin.value, None));
        let laden = || ledger.items.iter().find(|(coin, _)| is(coin, tx, index));
        bare.or_else(|| laden().map(|(coin, asset)| (coin.value, Some(asset.clone()))))
    };
    let shown = draft.does(request, own, |address| ledger.holds(address), ledger.end.height).map_err(no)?;
    Ok((draft, shown))
}

/// What `shown` adds to the sentences on `action`: what comes, goes and arrives by the transaction itself. The number of
/// a thing that comes from another is the site's word for it, so its maker is named.
pub fn told(action: &Action, shown: &Shown) -> Vec<String> {
    let some = |amount: u64, says: &str| (amount > 0).then(|| format!("{} NLZ {says}", coins(amount)));
    let within = action.fee > 0 && action.fee <= shown.leaves;
    let fee = if within { format!("leaves, {} of it the fee.", coins(action.fee)) } else { "leaves.".into() };
    let coins = [
        some(shown.leaves, &fee),
        some(action.deposit, "is a deposit."),
        some(shown.comes, "comes back."),
        some(shown.beside, "lies on it and goes with it."),
    ];
    let arrives = |asset: &Asset| match (action.action, asset) {
        (Kind::Cancel, Asset::Token(token, amount)) => Some(format!("{} comes back.", tokens(*amount, token))),
        (Kind::Cancel, Asset::Object { .. }) => Some("It comes back.".into()),
        (Kind::Buy | Kind::Mint, Asset::Object { issuer, .. }) => Some(format!("It was made by {}.", t_text(issuer))),
        (Kind::Use, Asset::Object { issuer, .. }) => {
            let which = number(asset).map_or_else(String::new, |number| format!(" {number}"));
            Some(format!("Number{which} arrives, made by {}.", t_text(issuer)))
        }
        _ => None,
    };
    let turns = shown.turns.iter().map(|number| format!("Number {number} comes back as another kind of thing."));
    coins.into_iter().flatten().chain(turns).chain(shown.arrives.iter().filter_map(arrives)).collect()
}

/// The name of `token` as a wallet shows it: its issuer may have chosen any bytes.
pub fn name(token: &Token) -> String {
    nft::line(&token_name(token))
}

/// `amount` of `token` as its places show it, with its name.
pub fn tokens(amount: u64, token: &Token) -> String {
    format!("{} {}", placed(amount, token.places), name(token))
}

/// Each token `action` is on or costs, as `action-ask` lists it: the name in a sentence is anyone's to choose, its
/// issuer is not.
pub fn listed_tokens(action: &Action) -> impl Iterator<Item = (String, TAddr, &'static str)> + '_ {
    let all = action.token.iter().chain(action.pays.iter().map(|(_, token)| token));
    all.map(|token| (name(token), token.issuer, marked(token.marks).trim_matches([' ', '(', ')'])))
}

/// An account's leave for one transaction, given with its answer and held until the site brings the transaction whole:
/// it signs nothing else.
pub struct Leave {
    /// When the site can take the answer no longer, by a clock as far from the wallet's as one may be.
    pub ends: u64,
    /// The transaction as one sent.
    holds: Sent,
    id: Digest,
    /// What opens the account's address: its key and the rest.
    opens: ([u8; T_KEY], TAddr),
    /// The account's coins it spends.
    coins: Vec<(Digest, u32)>,
    signature: [u8; T_SIGNATURE],
    fallback: Option<Box<Fallback>>,
    /// To take an offer back, the account's word to the contract at this address.
    word: Option<(TAddr, [u8; T_SIGNATURE])>,
    paid: Paid,
}

impl Leave {
    /// The leave of the account of `keys` for the transaction of `draft`, which `request` was compared with.
    pub fn new(
        keys: &keys::Spend,
        request: &Request,
        says: &[String],
        (draft, shown): &(Draft, Shown),
    ) -> io::Result<Self> {
        let (tx, id) = (&draft.tx, draft.tx.id());
        let coins = tx.t_inputs.iter().filter(|input| !input.bare() && input.signer() == request.address);
        let cancels = matches!(&request.asks, Asks::Approve(action) if action.action == Kind::Cancel);
        let word = match draft.contract().filter(|_| cancels) {
            Some(at) => Some((at, keys::contract_sign(keys, &contract::kit::word(&at, &id), *random()?))),
            None => None,
        };
        let fallback = if tx::both_at(tx.not_before) { Some(Fallback::sign(keys, &id, *random()?)) } else { None };
        // The site may pay the transaction's fee: what leaves the account is then a price or a deposit, and no fee.
        let (to, fee) = match &request.asks {
            Asks::Approve(action) => (action.to.unwrap_or(request.address), action.fee.min(shown.leaves)),
            Asks::SignIn(_) | Asks::Call(_) => (request.address, 0),
        };
        let paid = Paid::sent(id, listed(&to), (shown.leaves - fee, fee, tx.not_before), noted(request, says));
        Ok(Self {
            ends: request.expires.saturating_add(login::SKEW),
            holds: Sent::of(tx, tx.not_before),
            id,
            opens: (draft.key, draft.other),
            coins: coins.map(|input| (input.tx, input.index)).collect(),
            signature: keys::t_sign(keys, &id, *random()?),
            fallback,
            word,
            paid: Paid { open: true, ..paid },
        })
    }

    /// The leave of the account a site asked for the call `ready`, and the call's transaction, which goes once the site
    /// has taken it, and signed it where a coin of the site's pays the fee.
    pub fn call(seed: &Seed, request: &Request, ready: Ready) -> io::Result<(Self, Tx)> {
        let full = ready.tx.full.as_ref().ok_or(io::ErrorKind::InvalidData)?;
        let (at, amount) = (ready.at, full.coins + full.lays);
        let coins: Vec<_> = ready.paid.iter().map(|coin| (coin.tx, coin.index)).collect();
        // The one coin that lies in it by now is the site's.
        let fee = if ready.tx.t_inputs.is_empty() { ready.tx.fee } else { 0 };
        let tx = ready.signed(seed, *random()?);
        let (id, height) = (tx.id(), tx.not_before);
        // The first of the account's, which has the leave of all of them.
        let first = tx.t_inputs.iter().find(|input| coins.first() == Some(&(input.tx, input.index)));
        let first = first.ok_or(io::ErrorKind::InvalidData)?;
        let leave = Self {
            ends: request.expires.saturating_add(login::SKEW),
            holds: Sent::of(&tx, height),
            id,
            opens: (*first.key, first.other),
            coins,
            signature: *first.signature,
            fallback: first.fallback.clone(),
            word: None,
            paid: Paid { open: true, ..Paid::sent(id, listed(&at), (amount, fee, height), [0; note::MEMO]) },
        };
        Ok((leave, tx))
    }

    /// The transaction as one sent, while the site may still bring it: what it spends pays for no other meanwhile.
    pub fn waits(&self) -> Option<&Sent> {
        (wallet::clock() <= self.ends).then_some(&self.holds)
    }

    /// The transaction in `wire`, signed, with what lists it: only if it is the one the leave is for, the site's own
    /// coins signed and the account's bare.
    pub fn signed(&self, wire: &[u8]) -> Option<(Tx, Paid)> {
        let (mut tx, mut fallback, mut word) = (Tx::decode(wire)?, self.fallback.clone(), self.word);
        let own: Vec<bool> = tx.t_inputs.iter().map(|input| self.coins.contains(&(input.tx, input.index))).collect();
        for (input, _) in tx.t_inputs.iter_mut().zip(&own).filter(|(_, own)| **own) {
            input.bare().then_some(())?;
            (input.key, input.other) = (self.opens.0.into(), self.opens.1);
        }
        (tx.id() == self.id).then_some(())?;
        for (input, _) in tx.t_inputs.iter_mut().zip(&own).filter(|(_, own)| **own) {
            (input.signature, input.fallback) = (self.signature.into(), fallback.take());
        }
        for call in &mut tx.calls {
            if let Some((_, word)) = word.take_if(|(at, _)| *at == keys::t_contract(&call.code)) {
                call.args.extend([word.to_vec(), self.opens.0.to_vec()]);
            }
        }
        // A bad signature of the site's would have the wallet's node take the wallet for the one who made it.
        let at = tx.not_before;
        let signs = |(i, input): (usize, &tx::TInput)| {
            input.bare() || input.authorized_after(&tx.t_inputs[..i], &input.signer(), &self.id, at, at, true)
        };
        let whole = word.is_none() && tx.t_inputs.iter().enumerate().all(signs);
        whole.then(|| (tx, self.paid.clone()))
    }
}

/// What the wallet's list of payments keeps of an action: who asked and what for, as much as a memo holds.
fn noted(request: &Request, says: &[String]) -> [u8; note::MEMO] {
    let mut text = format!("{}: {}", request.site, says.join(" "));
    while text.len() > note::MEMO {
        text.pop();
    }
    std::array::from_fn(|i| text.as_bytes().get(i).copied().unwrap_or(0))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use contract::kit;
    use tx::{Called, TInput, TOutput};

    /// The first coin of the transaction `tx`, one `signer`'s key signs for, or bare with none.
    pub fn input(tx: Digest, signer: Option<TAddr>) -> TInput {
        let (key, other, signature) = ([0; T_KEY].into(), [0; keys::T_ADDR], [0; T_SIGNATURE].into());
        let unsigned = signer.map(|signer| (signer, [0; 64]));
        TInput { tx, index: 0, key, other, signature, locked: None, fallback: None, multi: None, unsigned }
    }

    /// An action on boat 412 that goes with the transaction `id`.
    pub fn acts(action: Kind, id: Digest) -> Action {
        Action {
            action,
            word: None,
            what: Some("boat".into()),
            object: 412,
            with: 0,
            part: None,
            token: None,
            count: 0,
            offer: 88,
            to: None,
            price: 0,
            nlz: 5,
            fee: 5,
            deposit: 0,
            pays: vec![],
            uses: vec![],
            transaction: Some(id),
        }
    }

    /// A transaction that makes the one coin given, with a fee of 5 and a call of `code`.
    pub fn drafted(t_inputs: Vec<TInput>, made: (TAddr, u64, Option<Asset>), code: Option<&[u8]>) -> Tx {
        let (t_addr, value, asset) = made;
        Tx {
            version: tx::VERSION,
            anchor: [0; 64],
            not_before: 1,
            reveal: [0; 32],
            pool: 0,
            nullifiers: vec![],
            outputs: vec![],
            moves: vec![],
            t_inputs,
            t_outputs: vec![TOutput { value, t_addr }],
            fee: 5,
            proof: vec![],
            bond: None,
            carried: asset.map(|asset| (0, asset)).into_iter().collect(),
            calls: code.map(|code| Called { code: code.to_vec(), args: vec![vec![0; 8]] }).into_iter().collect(),
            full: None,
            seals: vec![],
        }
    }

    /// The leave of the first account of a seed of 7s for `tx`, which gives boat 412 away.
    pub fn leave(tx: Tx) -> Leave {
        let mine = keys::transparent(&[7; 32], 0);
        let (site, asks) = ("https://play.example".into(), Asks::Approve(Box::new(acts(Kind::Give, tx.id()))));
        let request = Request { site, address: keys::t_address(&mine), nonce: [9; 32], issued: 1, expires: 9, asks };
        let draft = Draft { tx, made: vec![], key: keys::public(&mine).0, other: keys::t_other(&mine) };
        Leave::new(&mine, &request, &["Give boat 412.".into()], &(draft, Shown::default())).unwrap()
    }

    /// The site brings the transaction whole, its own coin signed and the account's bare until the ID is seen to be the
    /// one approved.
    #[test]
    fn a_leave_signs_the_one_transaction_and_no_other() {
        let (mine, theirs) = (keys::transparent(&[7; 32], 0), keys::transparent(&[8; 32], 0));
        let (address, to) = (keys::t_address(&mine), keys::t_address(&theirs));
        let of = |own, site, value| drafted(vec![input([2; 64], own), input([3; 64], site)], (to, value, None), None);
        let id = of(Some(address), Some(to), 9_000).id();
        let leave = || leave(of(Some(address), Some(to), 9_000));
        let brings = |value| {
            let mut tx = of(None, None, value);
            (tx.t_inputs[1].key, tx.t_inputs[1].other) = (keys::public(&theirs).0.into(), keys::t_other(&theirs));
            tx.t_inputs[1].signature = keys::t_sign(&theirs, &id, [5; 32]).into();
            tx
        };
        let (sent, paid) = leave().signed(&brings(9_000).encode()).expect("the one approved");
        assert_eq!((sent.id(), paid.nullifier, paid.amount, paid.fee), (id, id, 0, 0));
        assert!(paid.memo.starts_with(b"https://play.example: Give boat 412.\0"), "what the list of payments keeps");
        for (at, signer) in [address, to].iter().enumerate() {
            assert!(sent.t_inputs[at].authorized_after(&sent.t_inputs[..at], signer, &id, 1, 1, true), "coin {at}");
        }
        assert!(leave().signed(&brings(8_999).encode()).is_none(), "another than approved");
        let mut bad = brings(9_000);
        bad.t_inputs[1].signature[9] ^= 1;
        assert!(leave().signed(&bad.encode()).is_none(), "the site's coin badly signed");
        let mut filled = brings(9_000);
        filled.t_inputs[0].signature[9] = 1;
        assert!(leave().signed(&filled.encode()).is_none(), "the account's coin not left bare");
    }

    #[test]
    fn what_moves_is_told_beside_the_request() {
        let maker = keys::t_address(&keys::transparent(&[8; 32], 0));
        let data = [&[1][..], &500u64.to_le_bytes()].concat();
        let thing = || vec![Asset::Object { issuer: maker, marks: 0, data: data.clone() }];
        let says = |action, (fee, deposit), shown| told(&Action { fee, deposit, ..acts(action, [0; 64]) }, &shown);
        let shown = Shown { leaves: 10_005, ..Shown::default() };
        assert_eq!(says(Kind::Mint, (5, 0), shown), ["0.00010005 NLZ leaves, 0.00000005 of it the fee."]);
        let (shown, by) = (Shown { arrives: thing(), ..Shown::default() }, t_text(&maker));
        assert_eq!(says(Kind::Buy, (0, 0), shown), [format!("It was made by {by}.")]);
        let shown = Shown { leaves: 5, comes: 9_995, arrives: thing(), ..Shown::default() };
        let back = ["0.00000005 NLZ leaves, 0.00000005 of it the fee.", "0.00009995 NLZ comes back.", "It comes back."];
        assert_eq!(says(Kind::Cancel, (5, 0), shown), back);
        let shown = Shown { leaves: 10_005, beside: 7, ..Shown::default() };
        let offered = [
            "0.00010005 NLZ leaves, 0.00000005 of it the fee.",
            "0.0001 NLZ is a deposit.",
            "0.00000007 NLZ lies on it and goes with it.",
        ];
        assert_eq!(says(Kind::Offer, (5, 10_000), shown), offered);
        let shown = Shown { arrives: thing(), ..Shown::default() };
        assert_eq!(says(Kind::Use, (0, 0), shown), [format!("Number 500 arrives, made by {by}.")]);
        let shown = Shown { turns: vec![412], ..Shown::default() };
        assert_eq!(says(Kind::Use, (0, 0), shown), ["Number 412 comes back as another kind of thing."]);
        let shell = Token { issuer: maker, name: *b"shell\0\0\0\0\0\0\0\0\0\0\0", marks: 0, places: 2 };
        let shown = Shown { arrives: vec![Asset::Token(shell, 150)], ..Shown::default() };
        assert_eq!(says(Kind::Cancel, (0, 0), shown), ["1.50 shell comes back."]);
    }

    /// The word opens all a contract holds in the account's name, so it goes to the offer taken back and nowhere else.
    #[test]
    fn the_word_of_a_cancel_goes_to_the_offer_it_was_compared_with() {
        let keys = keys::transparent(&[7; 32], 0);
        let (address, key) = (keys::t_address(&keys), keys::public(&keys).0);
        let [code, other] = [3, 4].map(|price| kit::offer((&address, &kit::key(&key)), price));
        let made = || drafted(vec![input([1; 64], Some(address))], (keys::t_contract(&code), 9_000, None), None);
        let spends = |own, code: &[u8]| {
            drafted(vec![input([2; 64], own), input(made().id(), None)], (address, 9_000, None), Some(code))
        };
        let id = spends(Some(address), &code).id();
        let leave = |action, fee| {
            let action = Action { fee, ..acts(action, id) };
            let (site, asks) = ("https://play.example".into(), Asks::Approve(Box::new(action)));
            let request = Request { site, address, nonce: [9; 32], issued: 1, expires: 9, asks };
            let draft =
                Draft { tx: spends(Some(address), &code), made: vec![made()], key, other: keys::t_other(&keys) };
            let shown = Shown { leaves: 5, ..Shown::default() };
            Leave::new(&keys, &request, &["é".repeat(400)], &(draft, shown)).unwrap()
        };
        let (tx, paid) = leave(Kind::Cancel, 5).signed(&spends(None, &code).encode()).expect("the one approved");
        let word: &[u8; T_SIGNATURE] = tx.calls[0].args[1][..].try_into().unwrap();
        assert!(keys::contract_verify(&key, &kit::word(&keys::t_contract(&code), &id), word));
        assert_eq!((tx.calls[0].args.len(), &tx.calls[0].args[2][..]), (3, &key[..]));
        assert_eq!((tx.id(), paid.amount, paid.fee), (id, 0, 5));
        assert!(std::str::from_utf8(&paid.memo).is_ok(), "a long text is cut between letters");

        assert!(leave(Kind::Cancel, 5).signed(&spends(None, &other).encode()).is_none(), "another contract called");
        let (tx, paid) = leave(Kind::Use, 0).signed(&spends(None, &code).encode()).unwrap();
        assert_eq!(tx.calls[0].args.len(), 1, "no word in anything else");
        assert_eq!((paid.amount, paid.fee), (5, 0), "a fee the site pays is not listed as the account's");
    }
}
