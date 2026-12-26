//! An action a site asks an account to approve: seventeen lines after a request's first, the same for every site. What
//! the wallet must understand to say what leaves the account, for whom and for how much has a line and words of its
//! own; what only the site knows, its things and what it keeps for the account, is named in the site's own words. For
//! one of those the wallet has a sentence ([`Action::ends_account`]).

use crate::{hex, unhex};
use hash::Digest;
use keys::TAddr;
use tx::address::{t_parse, t_text};
use tx::{FREEZABLE, PLACES, PUBLIC_ONLY, Token};

/// Most characters in a site's word, and in a token's name.
const WORD: usize = 16;
/// Most costs of one kind in an action.
pub(crate) const COSTS: usize = 4;
/// What stands for a thing's kind where the action is on a token.
const TOKEN: &str = "token";
/// The coin, which no word of a site's may pass for.
const COIN: &str = "nlz";

/// What an action does, in the wallet's own sense of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Does something of the site's with a thing of the account's, which stays the account's.
    Use,
    /// Offers something for coins.
    Offer,
    /// Buys from an offer.
    Buy,
    /// Takes back what is left of an offer.
    Cancel,
    /// Gives a thing to another account.
    Give,
    /// Makes a token of what the site keeps for the account.
    Claim,
    /// Puts a thing the site keeps on the chain.
    Mint,
    /// Gives a thing on the chain back to the site to keep.
    Return,
    /// Ends a thing for good.
    Destroy,
}

/// Each kind's name, the lines it cannot do without and the lines it may have beside them. `action`, `what`, `nlz`,
/// `fee` and `transaction` may stand in all; `object` or `token` stands as `what` says.
#[rustfmt::skip]
const KINDS: [(Kind, &str, &[&str], &[&str]); 9] = [
    (Kind::Use,     "use",     &["word", "count"],                  &["with", "part", "deposit", "pays", "uses"]),
    (Kind::Offer,   "offer",   &["count", "price"],                 &["to", "deposit"]),
    (Kind::Buy,     "buy",     &["count", "price", "offer", "to"],  &["deposit"]),
    (Kind::Cancel,  "cancel",  &["offer"],                          &[]),
    (Kind::Give,    "give",    &["count", "to"],                    &[]),
    (Kind::Claim,   "claim",   &["count", "uses"],                  &["deposit"]),
    (Kind::Mint,    "mint",    &["count"],                          &["deposit"]),
    (Kind::Return,  "return",  &["count"],                          &[]),
    (Kind::Destroy, "destroy", &["count"],                          &[]),
];

/// An action, line by line. A line that is not used is 0: here 0, `None` or empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    /// What it does.
    pub action: Kind,
    /// In a `use`, the site's word for it.
    pub word: Option<String>,
    /// The site's word for the kind of thing it is on: `None` for a token.
    pub what: Option<String>,
    /// The thing's number.
    pub object: u64,
    /// In a `use`, a second thing's number.
    pub with: u64,
    /// In a `use`, the site's word for the part of the thing.
    pub part: Option<String>,
    /// The token it is on.
    pub token: Option<Token>,
    /// How many of the thing or the token.
    pub count: u64,
    /// The offer's number.
    pub offer: u64,
    /// Who receives, who alone may buy, or who is paid.
    pub to: Option<TAddr>,
    /// The price of one, in the coin's smallest unit as the three after it.
    pub price: u64,
    /// All the coins that leave the account.
    pub nlz: u64,
    /// Of them, the chain's fee.
    pub fee: u64,
    /// Of them, the deposit in what the chain keeps, which comes back.
    pub deposit: u64,
    /// What it costs in tokens.
    pub pays: Vec<(u64, Token)>,
    /// What it costs in what the site keeps for the account, by the site's words.
    pub uses: Vec<(u64, String)>,
    /// The ID of the transaction it goes with. It covers what that spends and makes, so the wallet compares a draft of it
    /// with this request, and no other draft passes for it.
    pub transaction: Option<Digest>,
}

impl Action {
    /// Reads the seventeen lines by `field`, which gives the value of the next line if it has that name.
    pub(crate) fn read(mut field: impl FnMut(&str) -> Option<String>) -> Option<Self> {
        let kind = field("action")?;
        let action = Self {
            action: KINDS.iter().find(|(_, name, ..)| *name == kind)?.0,
            word: some(field("word")?),
            what: Some(field("what")?).filter(|what| what != TOKEN),
            object: number(&field("object")?)?,
            with: number(&field("with")?)?,
            part: some(field("part")?),
            token: some(field("token")?).map_or(Some(None), |text| token(&text).map(Some))?,
            count: number(&field("count")?)?,
            offer: number(&field("offer")?)?,
            to: some(field("to")?).map_or(Some(None), |text| t_parse(&text).map(Some))?,
            price: number(&field("price")?)?,
            nlz: number(&field("nlz")?)?,
            fee: number(&field("fee")?)?,
            deposit: number(&field("deposit")?)?,
            pays: costs(&field("pays")?, token)?,
            uses: costs(&field("uses")?, |word| Some(word.to_owned()))?,
            transaction: some(field("transaction")?).map_or(Some(None), |id| unhex(&id).map(Some))?,
        };
        action.sound().then_some(action)
    }

    /// The seventeen lines, each its name and its value.
    pub(crate) fn lines(&self) -> [(&'static str, String); 17] {
        let or = |text: Option<String>, none: &str| text.unwrap_or_else(|| none.to_owned());
        let costs = |costs: Vec<String>| or(Some(costs.join(", ")).filter(|costs| !costs.is_empty()), "0");
        let kind = KINDS.iter().find(|(kind, ..)| *kind == self.action).map_or("", |(_, name, ..)| name);
        [
            ("action", kind.to_owned()),
            ("word", or(self.word.clone(), "0")),
            ("what", or(self.what.clone(), TOKEN)),
            ("object", self.object.to_string()),
            ("with", self.with.to_string()),
            ("part", or(self.part.clone(), "0")),
            ("token", or(self.token.as_ref().map(token_text), "0")),
            ("count", self.count.to_string()),
            ("offer", self.offer.to_string()),
            ("to", or(self.to.as_ref().map(t_text), "0")),
            ("price", self.price.to_string()),
            ("nlz", self.nlz.to_string()),
            ("fee", self.fee.to_string()),
            ("deposit", self.deposit.to_string()),
            ("pays", costs(self.pays.iter().map(|(n, token)| format!("{n} {}", token_text(token))).collect())),
            ("uses", costs(self.uses.iter().map(|(n, word)| format!("{n} {word}")).collect())),
            ("transaction", or(self.transaction.as_ref().map(|id| hex(id)), "0")),
        ]
    }

    /// Whether it ends the account at the site: a `use` with the word `delete`, of an `account`. The wallet says it in a
    /// sentence of its own, so it has no line beside those and the account's number.
    #[must_use]
    pub fn ends_account(&self) -> bool {
        (self.word.as_deref(), self.what.as_deref()) == (Some("delete"), Some("account"))
    }

    /// The price of all of them, `price` times `count`, if it is an amount.
    #[must_use]
    pub fn total(&self) -> Option<u64> {
        self.price.checked_mul(self.count)
    }

    /// Whether it needs a transaction: coins or tokens leave the account or come to it, or the chain takes a thing or
    /// gives one back. The signature over this request moves none of them. Another action has one where its thing lies on
    /// the chain and the site pays the fee.
    fn moves(&self) -> bool {
        self.nlz > 0
            || !self.pays.is_empty()
            || self.token.is_some()
            || matches!(self.action, Kind::Mint | Kind::Return)
    }

    /// Whether every line its kind needs is there and no other, the words are words, and the coins add up.
    fn sound(&self) -> bool {
        let Some((_, _, needs, may)) = KINDS.iter().find(|(kind, ..)| *kind == self.action) else { return false };
        let on = if self.what.is_some() { "object" } else { "token" };
        let lines = self.lines();
        let fits = lines.iter().all(|(name, value)| match *name {
            "action" | "what" | "nlz" | "fee" | "transaction" => true,
            "object" | "token" => (value != "0") == (*name == on),
            name => value == "0" && !needs.contains(&name) || value != "0" && [*needs, *may].concat().contains(&name),
        });
        let words =
            [&self.word, &self.what, &self.part].into_iter().flatten().chain(self.uses.iter().map(|(_, word)| word));
        let words = words.into_iter().all(|text| word(text))
            && self.word.as_ref().is_none_or(|word| KINDS.iter().all(|(_, name, ..)| name != word));
        // A token is claimed, offered, bought and taken back; it is given by paying it, which needs no request.
        let trades = matches!(self.action, Kind::Offer | Kind::Buy | Kind::Cancel | Kind::Claim);
        let token = self.token.is_none() || trades;
        let token = token && (self.action != Kind::Claim || self.token.is_some());
        let one = matches!(self.action, Kind::Use | Kind::Mint | Kind::Return | Kind::Destroy);
        // A coin carries one thing: five offered at 10 each would go for 10.
        let one = one || self.what.is_some() && self.transaction.is_some() && self.action != Kind::Cancel;
        let apart = (self.with == 0 || self.with != self.object) && (!one || self.count == 1);
        let costs = distinct(&self.pays) && distinct(&self.uses);
        let bought = if self.action == Kind::Buy { self.total() } else { self.total().map(|_| 0) };
        let leaves = bought.and_then(|bought| bought.checked_add(self.fee)?.checked_add(self.deposit));
        let named = self.transaction.is_some() || !self.moves();
        // No transaction, so no coins either.
        let beside = self.with > 0 || self.part.is_some() || self.deposit > 0 || self.transaction.is_some();
        let bare = !beside && self.pays.is_empty() && self.uses.is_empty();
        let named = named && (!self.ends_account() || bare);
        fits && words && token && apart && costs && named && leaves == Some(self.nlz)
    }
}

/// Whether `text` is a word a site may use: lower-case letters, digits, single spaces and single hyphens, a letter first
/// and no space or hyphen last. Neither the coin nor `token` is one.
fn word(text: &str) -> bool {
    let parts = |text: &str| text.split([' ', '-']).all(|part| !part.is_empty());
    let plain = text.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b" -".contains(&c));
    let begins = text.starts_with(|c: char| c.is_ascii_lowercase());
    text.len() <= WORD && plain && begins && parts(text) && ![COIN, TOKEN].contains(&text)
}

/// What a line says, if it is used.
pub(crate) fn some(text: String) -> Option<String> {
    Some(text).filter(|text| text != "0")
}

/// The number `text` writes with no sign and no zero in front.
pub(crate) fn number(text: &str) -> Option<u64> {
    text.parse().ok().filter(|number: &u64| number.to_string() == text)
}

/// The token `text` names: its name, its marks, its places and its issuer's address, a space between them.
pub(crate) fn token(text: &str) -> Option<Token> {
    let mut words = text.split(' ');
    let (name, marks, places) = (words.next()?, number(words.next()?)?, number(words.next()?)?);
    let issuer = t_parse(words.next()?)?;
    let plain = name.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c));
    let marks = u8::try_from(marks).ok().filter(|marks| [0, PUBLIC_ONLY, PUBLIC_ONLY | FREEZABLE].contains(marks))?;
    let places = u8::try_from(places).ok().filter(|places| *places <= PLACES)?;
    let mut padded = [0; WORD];
    padded.get_mut(..name.len()).filter(|name| !name.is_empty() && plain)?.copy_from_slice(name.as_bytes());
    words.next().is_none().then_some(Token { issuer, name: padded, marks, places })
}

/// What [`token`] reads.
pub(crate) fn token_text(token: &Token) -> String {
    format!("{} {} {} {}", token_name(token), token.marks, token.places, t_text(&token.issuer))
}

/// A token's name without the zeros after it.
#[must_use]
pub fn token_name(token: &Token) -> String {
    String::from_utf8_lossy(&token.name).trim_end_matches('\0').to_owned()
}

/// The costs in `text`, each an amount above 0 and what `read` reads, `, ` between them: none for 0.
pub(crate) fn costs<T>(text: &str, read: impl Fn(&str) -> Option<T>) -> Option<Vec<(u64, T)>> {
    let one = |cost: &str| {
        let (amount, of) = cost.split_once(' ')?;
        Some((number(amount).filter(|amount| *amount > 0)?, read(of)?))
    };
    if text == "0" { Some(vec![]) } else { text.split(", ").map(one).collect() }
}

/// Whether there are few enough costs and no two of one thing.
pub(crate) fn distinct<T: PartialEq>(costs: &[(u64, T)]) -> bool {
    costs.len() <= COSTS
        && costs.iter().enumerate().all(|(at, (_, of))| costs[..at].iter().all(|(_, other)| other != of))
}
