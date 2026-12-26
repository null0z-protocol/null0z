//! A call to a full contract that a site asks an account to make (spec: "Full contracts"): six lines after a request's
//! first. The wallet tries the call itself and says what it takes and what comes back, so the site says nothing of that.
//! The site may bring a coin of its own that pays the fee, and may make the call itself on what the account gives.

use crate::action::{COSTS, costs, distinct, number, some, token, token_text};
use crate::draft::{No, check};
use crate::{Answer, Asks, bytes, hex, unhex};
use hash::Digest;
use keys::TAddr;
use tx::address::{t_parse, t_text};
use tx::{Asset, LEAST, TOutput, To, Token, Tx};

/// Most bytes of a contract's words in a request: they travel in a link, which a phone reads from a screen.
const WORDS: usize = 1_024;
/// The most blocks a call a payer signs for may wait to be mined, from the first it may be in: a wallet makes it 24.
pub const STANDS: u64 = 24;

/// A call, line by line. A line that is not used is 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// The contract.
    pub contract: TAddr,
    /// The words for its program.
    pub words: Vec<u8>,
    /// The coins it is given, in the smallest unit, those that lie on what it is given among them.
    pub coins: u64,
    /// The tokens it is given, each with how much of it.
    pub tokens: Vec<(u64, Token)>,
    /// The objects it is given, each by its ID ([`Asset::id`]).
    pub objects: Vec<Digest>,
    /// Who pays the fee, if it is not the account.
    pub payer: Option<Payer>,
}

/// A coin of the site's that pays a call's fee and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payer {
    /// The transaction that made it, and its place there.
    pub coin: (Digest, u32),
    /// What it holds.
    pub value: u64,
    /// The most the fee may be: the wallet that makes the call sets it, by how full the blocks are.
    pub most: u64,
    /// Its address, where what is left of it goes.
    pub address: TAddr,
    /// Whether that address makes the call: its coin comes first then, and else last. What is given is the account's, and so
    /// is what comes back.
    pub calls: bool,
}

impl Call {
    /// Reads the six lines by `field`, which gives the value of the next line if it has that name.
    pub(crate) fn read(mut field: impl FnMut(&str) -> Option<String>) -> Option<Self> {
        let call = Self {
            contract: t_parse(&field("contract")?)?,
            words: some(field("words")?).map_or(Some(vec![]), |text| bytes(&text))?,
            coins: number(&field("coins")?)?,
            tokens: costs(&field("tokens")?, token)?,
            objects: some(field("objects")?).map_or(Some(vec![]), |ids| ids.split(", ").map(unhex).collect())?,
            payer: some(field("payer")?).map_or(Some(None), |text| Payer::parse(&text).map(Some))?,
        };
        call.sound().then_some(call)
    }

    /// The six lines, each its name and its value.
    pub(crate) fn lines(&self) -> [(&'static str, String); 6] {
        let or = |text: String| if text.is_empty() { "0".into() } else { text };
        let tokens: Vec<_> = self.tokens.iter().map(|(n, token)| format!("{n} {}", token_text(token))).collect();
        [
            ("contract", t_text(&self.contract)),
            ("words", or(hex(&self.words))),
            ("coins", self.coins.to_string()),
            ("tokens", or(tokens.join(", "))),
            ("objects", or(self.objects.iter().map(|id| hex(id)).collect::<Vec<_>>().join(", "))),
            ("payer", or(self.payer.as_ref().map_or_else(String::new, Payer::text))),
        ]
    }

    fn sound(&self) -> bool {
        let apart = self.objects.iter().enumerate().all(|(at, id)| !self.objects[..at].contains(id));
        self.words.len() <= WORDS
            && self.tokens.len() + self.objects.len() <= COSTS
            && distinct(&self.tokens)
            && apart
            && self.payer.is_none_or(|payer| payer.value.checked_sub(payer.most).is_some_and(|rest| rest >= LEAST))
    }

    /// Whether `tx` makes this call for `account`, and does nothing else: its own coins and what lies at its address go in
    /// and come back to it, and the payer's coin loses the fee alone, no more than was said. The payer makes the call only
    /// where the request says so. A wallet asks before it signs and a site before it puts its own signature to it.
    ///
    /// # Errors
    ///
    /// Why it is not.
    pub fn does(&self, account: &TAddr, tx: &Tx) -> Result<(), No> {
        let full = tx.full.as_ref().ok_or("calls no contract")?;
        check(!tx.shielded() && tx.bond.is_none() && tx.calls.is_empty(), "does something beside the call")?;
        check(full.to == To::At(self.contract) && full.words == self.words, "another call")?;
        check(full.back == *account, "gives another what comes back")?;
        // A signed call that may wait long is the caller's to send whenever it likes.
        check(full.until <= tx.not_before.saturating_add(STANDS), "may wait too long to be mined")?;
        // No two asked for are alike, so as many as were asked for are those.
        let given = |thing: &dyn Fn(&Asset) -> bool| full.gives.iter().any(thing);
        let tokens = self.tokens.iter().all(|(amount, token)| given(&|thing| *thing == Asset::Token(*token, *amount)));
        let objects =
            self.objects.iter().all(|id| given(&|thing| matches!(thing, Asset::Object { .. }) && thing.id() == *id));
        let all = full.gives.len() == self.tokens.len() + self.objects.len();
        check(full.coins == self.coins && all && tokens && objects, "gives the contract something else")?;

        let (mut own, mut outs) = (&tx.t_inputs[..], &tx.t_outputs[..]);
        if let Some(payer) = &self.payer {
            let (one, others) =
                if payer.calls { own.split_first() } else { own.split_last() }.ok_or("spends nothing")?;
            let coin = ((one.tx, one.index), one.signer());
            check(coin == (payer.coin, payer.address), "does not spend the payer's coin in its place")?;
            own = others;
            let (rest, others) = outs.split_last().ok_or("gives the payer nothing back")?;
            check(tx.fee <= payer.most, "costs the payer more than it said")?;
            let left = payer.value.saturating_sub(tx.fee);
            check(rest.t_addr == payer.address && rest.value >= left, "takes more of the payer than the fee")?;
            check(tx.carried_by(others.len()).is_none(), "gives the payer something")?;
            outs = others;
        }
        check(!own.is_empty() && own.iter().all(|input| input.signer() == *account), "spends another's coin")?;
        check(outs.iter().all(|out: &TOutput| out.t_addr == *account), "pays another")
    }
}

/// What a wallet sends a site that asked for a call: its answer, and the call's transaction as a wallet reads one in a
/// block, with no signature.
#[must_use]
pub fn answered(answer: &Answer, tx: &Tx) -> String {
    format!("{}transaction: {}\n", answer.text(), hex(&tx.unsigned()))
}

/// The call and its transaction in `text`, what [`answered`] wrote, if it answers `link`, which the site itself kept, for
/// `site`, its own name, at `now` on its clock ([`Answer::answers`]) and the transaction makes that call.
///
/// # Errors
///
/// Why it does not.
pub fn called(site: &str, link: &str, text: &str, now: u64) -> Result<(Answer, Tx), No> {
    let (answer, last) = text.strip_suffix('\n').and_then(|text| text.rsplit_once('\n')).ok_or("not an answer")?;
    let answer = Answer::parse(&format!("{answer}\n")).ok_or("not an answer")?;
    check(
        answer.answers(site, link, now),
        "no answer to this request: another's, ended, or not signed by its address",
    )?;
    let tx = last.strip_prefix("transaction: ").and_then(bytes).and_then(|bytes| Tx::decode_unsigned(&bytes));
    let (Asks::Call(call), Some(tx)) = (&answer.request.asks, tx) else { return Err("not an answer to a call") };
    call.does(&answer.request.address, &tx)?;
    Ok((answer, tx))
}

/// The transaction `tx` as the site gives it back after the word `taken`, with no signature: the wallet that answered signs
/// it then. `None` if the site pays for the call and has to sign for its own coin.
#[must_use]
pub fn back(answer: &Answer, mut tx: Tx) -> Option<Tx> {
    matches!(&answer.request.asks, Asks::Call(call) if call.payer.is_none()).then_some(())?;
    tx.t_inputs.iter_mut().for_each(|input| input.unsigned = None);
    Some(tx)
}

impl Payer {
    fn text(&self) -> String {
        let (tx, index) = &self.coin;
        let calls = if self.calls { " calls" } else { "" };
        format!("{} {index} {} {} {}{calls}", hex(tx), self.value, self.most, t_text(&self.address))
    }

    fn parse(text: &str) -> Option<Self> {
        let mut words = text.split(' ');
        let coin = (unhex(words.next()?)?, u32::try_from(number(words.next()?)?).ok()?);
        let [value, most] = [number(words.next()?)?, number(words.next()?)?];
        let (address, calls) = (t_parse(words.next()?)?, words.next());
        let whole = matches!(calls, None | Some("calls")) && words.next().is_none();
        whole.then_some(Self { coin, value, most, address, calls: calls.is_some() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ACTS, Request};
    use keys::{Spend, T_ADDR, T_KEY, T_SIGNATURE};
    use tx::{DEPOSIT, Full, TInput, full};

    const SITE: &str = "https://play.example";
    const CONTRACT: TAddr = [3; T_ADDR];
    const PAYER: TAddr = [4; T_ADDR];
    const OARS: Token = Token { issuer: [5; T_ADDR], name: *b"oar\0\0\0\0\0\0\0\0\0\0\0\0\0", places: 0, marks: 0 };

    fn account() -> (Spend, TAddr) {
        let keys = keys::transparent(&[7; 32], 0);
        let address = keys::t_address(&keys);
        (keys, address)
    }

    fn boat(number: u8) -> Asset {
        Asset::Object { issuer: [5; T_ADDR], marks: 0, data: vec![number] }
    }

    fn call() -> Call {
        Call {
            contract: CONTRACT,
            words: vec![10, 255],
            coins: 3 * DEPOSIT,
            tokens: vec![(20, OARS)],
            objects: vec![boat(1).id()],
            payer: Some(Payer { coin: ([9; 64], 2), value: 90_000, most: 5_000, address: PAYER, calls: false }),
        }
    }

    fn asked(address: TAddr, call: Call) -> Request {
        let (site, issued) = (SITE.into(), 1_797_753_600);
        let asks = Asks::Call(Box::new(call));
        Request { site, address, nonce: [9; 32], issued, expires: issued + ACTS, asks }
    }

    fn input(tx: u8, index: u32, signer: TAddr) -> TInput {
        TInput {
            tx: [tx; 64],
            index,
            key: [0; T_KEY].into(),
            other: [0; T_ADDR],
            signature: [0; T_SIGNATURE].into(),
            locked: None,
            fallback: None,
            multi: None,
            unsigned: Some((signer, [0; 64])),
        }
    }

    /// The transaction an account at `home` makes the call by, for a fee of 1,000 of the payer's.
    fn made(home: TAddr) -> Tx {
        let gives = vec![Asset::Token(OARS, 20), boat(1)];
        let full = Full {
            to: To::At(CONTRACT),
            words: vec![10, 255],
            coins: 3 * DEPOSIT,
            lays: 0,
            gives,
            back: home,
            least: (0, vec![]),
            until: 9,
            most: 400_000,
            names: full::Names::new(),
        };
        let out = |value, t_addr| TOutput { value, t_addr };
        Tx {
            version: tx::VERSION,
            anchor: [0; 64],
            not_before: 1,
            reveal: [0; 32],
            pool: 0,
            nullifiers: vec![],
            outputs: vec![],
            moves: vec![],
            t_inputs: vec![input(1, 0, home), input(2, 0, home), input(9, 2, PAYER)],
            t_outputs: vec![out(DEPOSIT, home), out(50_000, home), out(89_000, PAYER)],
            fee: 1_000,
            proof: vec![],
            bond: None,
            carried: vec![(0, Asset::Token(OARS, 7))],
            calls: vec![],
            full: Some(full),
            seals: vec![],
        }
    }

    #[test]
    fn a_request_for_a_call_has_one_form_and_lasts_as_an_action_does() {
        let request = asked([6; T_ADDR], call());
        let text = request.text();
        assert_eq!((text.lines().next(), text.lines().count()), (Some("null0z call 1"), 13));
        assert_eq!(Request::parse(&text), Some(request.clone()));
        let link = request.link("/nlz/call");
        assert!(link.starts_with("nlz:call?v=1&site="));
        assert_eq!(Request::asked(&link, &[0; T_ADDR]), Some((request.clone(), "/nlz/call".into())));
        let bare = Call { words: vec![], coins: 0, tokens: vec![], objects: vec![], payer: None, ..call() };
        let bare = asked([6; T_ADDR], bare);
        assert!(bare.text().ends_with("\nwords: 0\ncoins: 0\ntokens: 0\nobjects: 0\npayer: 0\n"));
        assert_eq!(Request::parse(&bare.text()), Some(bare));
        let theirs = Call { payer: call().payer.map(|payer| Payer { calls: true, ..payer }), ..call() };
        let theirs = asked([6; T_ADDR], theirs);
        assert!(theirs.text().ends_with(" calls\n"));
        assert_eq!(Request::parse(&theirs.text()), Some(theirs));

        let id = hex(&boat(1).id());
        let (oars, rest) = (token_text(&OARS), t_text(&PAYER));
        let two = format!("objects: {id}, {id}");
        let five = format!(
            "tokens: {}",
            [1, 2, 3, 4].map(|n| format!("{n} {}", oars.replacen("oar", &format!("oar{n}"), 1))).join(", ")
        );
        for (from, to) in [
            ("null0z call 1", "null0z call 2"),
            ("words: 0aff", "words: 0AFF"),
            ("words: 0aff", "words: "),
            ("coins: 30000", "coins: 030000"),
            (&*format!("objects: {id}"), &*two),
            (&*format!("tokens: 20 {oars}"), &*format!("tokens: 20 {oars}, 5 {oars}")),
            (&*format!("tokens: 20 {oars}"), &*five),
            (" 2 90000 5000 ", " 02 90000 5000 "),
            (" 2 90000 5000 ", " 4294967296 90000 5000 "),
            (" 2 90000 5000 ", " 2 5999 5000 "),
            (" 2 90000 5000 ", " 2 4000 5000 "),
            (&*rest, &*format!("{rest} 1")),
            (&*rest, &*format!("{rest} calls calls")),
        ] {
            let other = text.replacen(from, to, 1);
            assert!(other != text && Request::parse(&other).is_none(), "{from} -> {to}");
        }
        assert!(
            Request::parse(&text.replacen(" 2 90000 5000 ", " 2 6000 5000 ", 1)).is_some(),
            "a coin's worth is left"
        );
        let long = |n| Request::parse(&asked([6; T_ADDR], Call { words: vec![1; n], ..call() }).text()).is_some();
        assert_eq!([long(WORDS), long(WORDS + 1)], [true, false]);
        assert_eq!(
            [1, 200].map(|late| request.signs(request.expires + late)),
            [true, false],
            "by a clock that is fast"
        );
        assert!(Request::parse(&Request { expires: request.expires + 1, ..request }.text()).is_none(), "for longer");
    }

    /// One change to a transaction, and why it is not the call then.
    type Bent = (fn(&mut Tx), &'static str);

    #[test]
    fn a_transaction_makes_the_call_asked_for_and_nothing_else() {
        let (_, home) = account();
        assert_eq!(call().does(&home, &made(home)), Ok(()));
        let bent: [Bent; 26] = [
            (|tx| tx.full = None, "calls no contract"),
            (|tx| tx.nullifiers = vec![[1; 64]], "does something beside the call"),
            (|tx| tx.bond = Some(tx::Bond::Leave([1; 64])), "does something beside the call"),
            (|tx| tx.calls = vec![tx::Called { code: vec![1], args: vec![] }], "does something beside the call"),
            (|tx| full(tx).to = To::At(PAYER), "another call"),
            (|tx| full(tx).words = vec![10], "another call"),
            (|tx| full(tx).back = PAYER, "gives another what comes back"),
            (|tx| full(tx).until = tx.not_before + STANDS + 1, "may wait too long to be mined"),
            (|tx| full(tx).coins += 1, "gives the contract something else"),
            (|tx| full(tx).gives[0] = Asset::Token(OARS, 21), "gives the contract something else"),
            (|tx| full(tx).gives[1] = boat(2), "gives the contract something else"),
            (|tx| full(tx).gives.push(boat(2)), "gives the contract something else"),
            (|tx| drop(full(tx).gives.pop()), "gives the contract something else"),
            (|tx| tx.t_inputs.clear(), "spends nothing"),
            (|tx| tx.t_inputs[2].index = 3, "does not spend the payer's coin in its place"),
            (|tx| tx.t_inputs[2].unsigned = Some((CONTRACT, [0; 64])), "does not spend the payer's coin in its place"),
            (|tx| tx.t_inputs.swap(1, 2), "does not spend the payer's coin in its place"),
            (|tx| tx.t_outputs.clear(), "gives the payer nothing back"),
            (|tx| tx.fee = 5_001, "costs the payer more than it said"),
            (|tx| tx.t_outputs[2].value -= 1, "takes more of the payer than the fee"),
            (|tx| tx.t_outputs[2].t_addr = CONTRACT, "takes more of the payer than the fee"),
            (|tx| tx.carried.push((2, boat(9))), "gives the payer something"),
            (|tx| drop(tx.t_inputs.drain(..2)), "spends another's coin"),
            (|tx| tx.t_inputs[1] = input(2, 0, CONTRACT), "spends another's coin"),
            (|tx| tx.t_outputs[1].t_addr = PAYER, "pays another"),
            (|tx| tx.t_outputs[0].t_addr = CONTRACT, "pays another"),
        ];
        for (at, (bend, why)) in bent.into_iter().enumerate() {
            let mut tx = made(home);
            bend(&mut tx);
            assert_eq!(call().does(&home, &tx), Err(why), "{at}");
        }
        // With no payer all of it is the account's.
        let alone = Call { payer: None, ..call() };
        assert_eq!(alone.does(&home, &made(home)), Err("spends another's coin"));
        let mut tx = made(home);
        tx.t_inputs.pop();
        tx.t_outputs.pop();
        assert_eq!(alone.does(&home, &tx), Ok(()));
        let place = Err("does not spend the payer's coin in its place");
        assert_eq!(call().does(&home, &tx), place);
        // Whose coin comes first makes the call: the payer only where it was asked for so.
        let theirs = Call { payer: call().payer.map(|payer| Payer { calls: true, ..payer }), ..call() };
        let mut tx = made(home);
        tx.t_inputs.rotate_right(1);
        assert_eq!([theirs.does(&home, &tx), theirs.does(&home, &made(home))], [Ok(()), place]);
        assert_eq!(call().does(&home, &tx), place);
        tx.t_inputs.truncate(1);
        assert_eq!(theirs.does(&home, &tx), Err("spends another's coin"));
    }

    fn full(tx: &mut Tx) -> &mut Full {
        tx.full.as_mut().unwrap()
    }

    #[test]
    fn a_site_takes_the_answer_with_the_transaction_that_makes_the_call() {
        let (keys, home) = account();
        let request = asked(home, call());
        let (link, now) = (request.link("/nlz/call"), request.issued + 5);
        let answer = Answer::sign(&keys, request.clone(), now, [1; 32]).unwrap();
        let sent = answered(&answer, &made(home));
        let (of, tx) = called(SITE, &link, &sent, now).unwrap();
        assert_eq!((of, tx.id()), (answer.clone(), made(home).id()));
        assert!(back(&answer, tx).is_none(), "the site signs for its coin");
        let alone = Answer { request: asked(home, Call { payer: None, ..call() }), ..answer.clone() };
        let bare = back(&alone, made(home)).unwrap();
        assert!(bare.t_inputs.iter().all(TInput::bare) && Tx::decode(&bare.encode()).is_some());
        let why = |site: &str, link: &str, text: &str, now| called(site, link, text, now).err();
        let not = "no answer to this request: another's, ended, or not signed by its address";
        assert_eq!(why("https://other.example", &link, &sent, now), Some(not));
        assert_eq!(why(SITE, &link, &sent, request.expires + 200), Some(not));
        let other = Request { nonce: [8; 32], ..request.clone() }.link("/nlz/call");
        assert_eq!(why(SITE, &other, &sent, now), Some(not));
        let mut more = made(home);
        more.fee = 5_001;
        assert_eq!(why(SITE, &link, &answered(&answer, &more), now), Some("costs the payer more than it said"));
        for text in [answer.text(), sent.replace("transaction: ", "transaction: 0"), sent.replace("transaction", "tx")]
        {
            assert_eq!(
                why(SITE, &link, &text, now),
                Some(if text == answer.text() { "not an answer" } else { "not an answer to a call" })
            );
        }
        let sign_in = Request { asks: Asks::SignIn("Sign in".into()), ..request };
        let link = sign_in.link("/in");
        let answer = Answer::sign(&keys, sign_in, now, [1; 32]).unwrap();
        assert_eq!(why(SITE, &link, &answered(&answer, &made(home)), now), Some("not an answer to a call"));
    }
}
