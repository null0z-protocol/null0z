//! What a site asks an account to sign: to sign in, to approve an action, or to call a full contract. The request as
//! text and as an `nlz:` link, the answer a wallet gives, and the check a site runs. The account is a transparent
//! address, so a site keeps no password.
//!
//! The signature is ML-DSA-87 under a context of its own (`keys::login_sign`), over a text of one of three fixed forms
//! that names the site and the network: it spends nothing, and it is good at no other site and on no other network. No
//! rule of the chain.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod action;
mod call;
mod draft;

pub use action::{Action, Kind, token_name};
pub use call::{Call, Payer, STANDS, answered, back, called};
pub use draft::{DRAFTED, Draft, Held, Shown, kind, least, number};

use hash::{Digest, Tag, hash};
use keys::{Spend, T_ADDR, T_KEY, T_SIGNATURE, TAddr};
use tx::address::{t_parse, t_text};

/// Longest a request to sign in may be good for, in seconds: long enough to type a passphrase, short enough that a
/// request seen by someone else is of no use the next day.
pub const LASTS: u64 = 600;

/// Longest a request to approve an action or to make a call may be: what it costs is the site's price of the moment.
pub const ACTS: u64 = 120;

/// Furthest a request's start may lie ahead of the clock that reads it, in seconds: two clocks are never one.
pub const SKEW: u64 = 120;

/// A form a request has. The first line is part of what is signed, so none passes for another.
struct Form {
    /// The first line: the form's name and version.
    first: &'static str,
    /// The name its link has.
    link: &'static str,
    /// The link's version.
    version: &'static str,
    /// What its link calls the path the answer goes to.
    path: &'static str,
}

const SIGN_IN: Form = Form { first: "null0z sign-in 1", link: "login", version: "1", path: "to" };
const ACTION: Form = Form { first: "null0z action 2", link: "action", version: "2", path: "path" };
const CALL: Form = Form { first: "null0z call 1", link: "call", version: "1", path: "path" };
/// Most characters in the line a site writes for the person.
const TEXT: usize = 80;
/// Most characters in the path an answer is sent to.
const PATH: usize = 64;

/// A site's request to an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The site: `https://` and a name in the DNS, nothing after it. The answer goes there.
    pub site: String,
    /// The address that signs: the account.
    pub address: TAddr,
    /// The site's number, used once.
    pub nonce: [u8; 32],
    /// When the site made it, in seconds since 1970.
    pub issued: u64,
    /// When it ends.
    pub expires: u64,
    /// What the site asks.
    pub asks: Asks,
}

/// What a site asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asks {
    /// To sign in, with a line of the site's for the person to read.
    SignIn(String),
    /// To approve an action.
    Approve(Box<Action>),
    /// To call a full contract.
    Call(Box<Call>),
}

impl Asks {
    fn form(&self) -> &'static Form {
        match self {
            Self::SignIn(_) => &SIGN_IN,
            Self::Approve(_) => &ACTION,
            Self::Call(_) => &CALL,
        }
    }

    /// What a request of `form` asks, in the lines `field` gives.
    fn read(form: &Form, mut field: impl FnMut(&str) -> Option<String>) -> Option<Self> {
        Some(match form.link {
            "login" => Self::SignIn(field("text")?),
            "action" => Self::Approve(Box::new(Action::read(field)?)),
            _ => Self::Call(Box::new(Call::read(field)?)),
        })
    }
}

impl Request {
    /// The request in `text`, if it is of this network and in exactly the form [`Request::text`] writes: a wallet
    /// signs nothing else, so no site can have it sign words of the site's choosing.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut lines = text.strip_suffix('\n')?.split('\n');
        let first = lines.next()?;
        let mut field = |name: &str| Some(lines.next()?.strip_prefix(name)?.strip_prefix(": ")?.to_owned());
        let (site, network, address) = (field("site")?, field("network")?, t_parse(&field("address")?)?);
        let form = [&SIGN_IN, &ACTION, &CALL].into_iter().find(|form| form.first == first)?;
        let request = Self::read(form, site, address, &mut field)?;
        // The first line is compared with the rest.
        let whole = network.as_bytes() == tx::NETWORK && lines.next().is_none();
        (whole && request.sound() && request.text() == text).then_some(request)
    }

    /// The request as the text that is signed, each line ended by a line feed: eight to sign in, 24 for an action, 13 for a call.
    #[must_use]
    pub fn text(&self) -> String {
        let first = self.asks.form().first;
        let (network, address) = (String::from_utf8_lossy(tx::NETWORK), t_text(&self.address));
        let head = format!("{first}\nsite: {}\nnetwork: {network}\naddress: {address}\n", self.site);
        self.lines().iter().fold(head, |text, (name, value)| text + &format!("{name}: {value}\n"))
    }

    /// The request in an `nlz:login`, `nlz:action` or `nlz:call` link, and the path on its site the answer goes to. A link
    /// to sign in names no address: `address` signs, the wallet's own choice. The others name the account. None names a
    /// network, the wallet's own standing in its text.
    #[must_use]
    pub fn asked(link: &str, address: &TAddr) -> Option<(Self, String)> {
        let (kind, fields) = link.strip_prefix("nlz:")?.split_once('?')?;
        let mut fields = fields.split('&');
        let mut field = |name: &str| unescape(fields.next()?.strip_prefix(name)?.strip_prefix('=')?);
        let form = [&SIGN_IN, &ACTION, &CALL].into_iter().find(|form| form.link == kind)?;
        let (version, site) = (field("v")?, field("site")?);
        let named = kind != SIGN_IN.link;
        let address = if named { t_parse(&field("address")?)? } else { *address };
        let request = Self::read(form, site, address, &mut field)?;
        let path = field(form.path)?;
        let whole = version == form.version && fields.next().is_none();
        // One that names its account has one spelling, so what a site shows, keeps and is answered is one text.
        let whole = whole && (!named || request.link(&path) == link);
        (whole && self::path(&path) && request.sound()).then_some((request, path))
    }

    /// The link a site shows, as a button or a QR code, for an answer sent to `path` on the site.
    #[must_use]
    pub fn link(&self, path: &str) -> String {
        let Form { link, version, path: last, .. } = self.asks.form();
        let head = format!("nlz:{link}?v={version}&site={}", escape(&self.site));
        let signs_in = matches!(self.asks, Asks::SignIn(_));
        let head = if signs_in { head } else { format!("{head}&address={}", t_text(&self.address)) };
        let link = self.lines().iter().fold(head, |link, (name, value)| link + &format!("&{name}={}", escape(value)));
        format!("{link}&{last}={}", escape(path))
    }

    /// The request of `address` whose lines after it `field` gives, each if it is the next and has that name.
    fn read(form: &Form, site: String, address: TAddr, mut field: impl FnMut(&str) -> Option<String>) -> Option<Self> {
        Some(Self {
            site,
            address,
            nonce: unhex(&field("nonce")?)?,
            issued: field("issued")?.parse().ok()?,
            expires: field("expires")?.parse().ok()?,
            asks: Asks::read(form, field)?,
        })
    }

    /// The lines after the address, each its name and its value.
    fn lines(&self) -> Vec<(&'static str, String)> {
        let times = [("nonce", hex(&self.nonce)), ("issued", self.issued.to_string())];
        let mut lines = [&times[..], &[("expires", self.expires.to_string())]].concat();
        match &self.asks {
            Asks::SignIn(text) => lines.push(("text", text.clone())),
            Asks::Approve(action) => lines.extend(action.lines()),
            Asks::Call(call) => lines.extend(call.lines()),
        }
        lines
    }

    /// Whether the request has begun and not ended at `now`, in seconds since 1970, on the clock of the site that
    /// takes the answer.
    #[must_use]
    pub fn open(&self, now: u64) -> bool {
        self.issued <= now.saturating_add(SKEW) && now < self.expires
    }

    /// Whether a wallet may sign the request at `now` on its own clock: while it is open, and any but one to sign in
    /// [`SKEW`] past its end, or a clock two minutes fast would refuse them all. The site's clock decides.
    #[must_use]
    pub fn signs(&self, now: u64) -> bool {
        let late = if matches!(self.asks, Asks::SignIn(_)) { 0 } else { SKEW };
        self.issued <= now.saturating_add(SKEW) && now < self.expires.saturating_add(late)
    }

    /// What is signed: the hash of the text.
    #[must_use]
    pub fn digest(&self) -> Digest {
        hash(Tag::Login, &[self.text().as_bytes()])
    }

    /// Whether the site and the line for the person are of the forms allowed, and the request ends soon enough after it
    /// begins. An action and a call were checked as they were read.
    fn sound(&self) -> bool {
        let (asks, most) = match &self.asks {
            Asks::Approve(_) | Asks::Call(_) => (true, ACTS),
            Asks::SignIn(text) => {
                let plain = |c: u8| c.is_ascii_alphanumeric() || b" .,:!?'-".contains(&c);
                ((1..=TEXT).contains(&text.len()) && text.trim() == text && text.bytes().all(plain), LASTS)
            }
        };
        let lasts = self.expires.checked_sub(self.issued).is_some_and(|lasts| (1..=most).contains(&lasts));
        site(&self.site) && asks && lasts
    }
}

/// A wallet's answer to a request: the request, what opens the address, and the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The request signed.
    pub request: Request,
    /// The address's ML-DSA-87 key.
    pub key: [u8; T_KEY],
    /// What the address holds beside that key (`keys::t_other`).
    pub other: TAddr,
    /// The key's signature over the request.
    pub signature: [u8; T_SIGNATURE],
}

impl Answer {
    /// The answer of `keys` to `request`, if the request names their address and may be signed at `now`, in seconds
    /// since 1970 on the wallet's clock. `randomness` must be fresh.
    #[must_use]
    pub fn sign(keys: &Spend, request: Request, now: u64, randomness: [u8; 32]) -> Option<Self> {
        if request.address != keys::t_address(keys) || !request.signs(now) {
            return None;
        }
        let (key, other) = (keys::public(keys).0, keys::t_other(keys));
        let signature = keys::login_sign(keys, &request.digest(), randomness);
        Some(Self { request, key, other, signature })
    }

    /// Whether the key is the address's, by both of its halves, and the signature is its over the request. Only an
    /// address of one key signs: one of several keys or under a lock is no hash of a key and what it keeps
    /// back, so nothing here opens it. See [`Answer::answers`] for what a site checks beside.
    #[must_use]
    pub fn holds(&self) -> bool {
        keys::t_addr(&self.key, &self.other) == self.request.address
            && keys::login_verify(&self.key, &self.request.digest(), &self.signature)
    }

    /// Whether this holds and answers `link`, the link the site itself kept when it showed it, for `site`, the
    /// site's own name, at `now` on the site's clock. The request is made again from what the site kept and
    /// compared whole, so nothing the answer says of the request is believed. The site still takes the link out
    /// of its store before it lets the address in, so that an answer counts once.
    #[must_use]
    pub fn answers(&self, site: &str, link: &str, now: u64) -> bool {
        let kept = Request::asked(link, &self.request.address);
        kept.is_some_and(|(kept, _)| kept == self.request && kept.site == site && kept.open(now)) && self.holds()
    }

    /// The answer as the text a wallet sends: the request, then three lines of hex.
    #[must_use]
    pub fn text(&self) -> String {
        let (key, other, signature) = (hex(&self.key), hex(&self.other), hex(&self.signature));
        format!("{}key: {key}\nother: {other}\nsignature: {signature}\n", self.request.text())
    }

    /// The answer in `text`, if it is in exactly the form [`Answer::text`] writes. It may not hold.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut lines = text.strip_suffix('\n')?.rsplitn(4, '\n');
        let mut field = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix(": ");
        let (signature, other, key) = (field("signature")?, field("other")?, field("key")?);
        Some(Self {
            request: Request::parse(&format!("{}\n", lines.next()?))?,
            key: unhex(key)?,
            other: unhex::<T_ADDR>(other)?,
            signature: unhex(signature)?,
        })
    }
}

/// Whether `site` is `https://` and a name in the DNS: lower-case letters, digits and hyphens in two labels or
/// more, the last beginning with a letter and not one kept for private networks. No port, no path, no user, no
/// address in numbers and no name of this computer, so a request cannot point a wallet at the person's own
/// network; and one site has one spelling. A name outside ASCII comes as punycode and is shown so.
#[must_use]
pub fn site(site: &str) -> bool {
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    };
    let named = |host: &str| {
        let last = host.rsplit('.').next().unwrap_or_default();
        let public = last.starts_with(|c: char| c.is_ascii_lowercase()) && !PRIVATE.contains(&last);
        host.len() <= 253 && host.contains('.') && host.split('.').all(label) && public
    };
    site.strip_prefix("https://").is_some_and(named) || cfg!(feature = "local") && local(site)
}

/// Whether `path` is a path on a site: a slash and what follows it, with nothing that a site or a wallet could read in two
/// ways.
#[must_use]
pub fn path(path: &str) -> bool {
    let plain = |c: u8| c.is_ascii_alphanumeric() || b"/-_.".contains(&c);
    let once = !path.contains("//") && !path.contains("..");
    path.starts_with('/') && path.len() <= PATH && once && path.bytes().all(plain)
}

/// Whether `site` is this computer with a port over `http://`: a site being built. Never in a released wallet.
fn local(site: &str) -> bool {
    let port = |port: &str| port.parse::<u16>().is_ok_and(|number| number > 0 && number.to_string() == port);
    site.strip_prefix("http://localhost:").is_some_and(port)
}

/// Last labels that name no site on the internet (RFC 6761, RFC 6762, RFC 8375 and common use).
const PRIVATE: [&str; 8] = ["local", "localhost", "internal", "lan", "home", "corp", "arpa", "onion"];

/// `bytes` in lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

/// The `N` bytes that `text` is the lower-case hex of.
fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    bytes(text)?.try_into().ok()
}

/// The bytes that `text` is the lower-case hex of.
#[must_use]
pub fn bytes(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    text.as_bytes().chunks(2).map(|pair| Some(digit(pair[0])? << 4 | digit(*pair.get(1)?)?)).collect()
}

/// `text` with every byte but letters, digits and `-._~` written as `%` and two hex digits (RFC 3986).
fn escape(text: &str) -> String {
    let plain = |c: u8| c.is_ascii_alphanumeric() || b"-._~".contains(&c);
    text.bytes()
        .fold(String::new(), |all, c| all + &if plain(c) { char::from(c).to_string() } else { format!("%{c:02X}") })
}

/// What `text` escapes, if every `%` in it is followed by two hex digits and the bytes are UTF-8.
fn unescape(text: &str) -> Option<String> {
    let (mut bytes, mut rest) = (Vec::new(), text.as_bytes());
    while let Some((&first, after)) = rest.split_first() {
        if first == b'%' {
            let digits = std::str::from_utf8(after.get(..2)?).ok()?;
            bytes.push(u8::from_str_radix(digits, 16).ok().filter(|_| !digits.starts_with('+'))?);
            rest = &after[2..];
        } else {
            bytes.push(first);
            rest = after;
        }
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(address: TAddr) -> Request {
        Request {
            site: "https://play.example".into(),
            address,
            nonce: [9; 32],
            issued: 1_797_753_600,
            expires: 1_797_753_900,
            asks: Asks::SignIn("Sign in to Example".into()),
        }
    }

    #[test]
    fn an_answer_holds_and_only_as_signed() {
        let keys = keys::transparent(&[7; 32], 0);
        let request = asked(keys::t_address(&keys));
        let at = request.issued + 5;
        let answer = Answer::sign(&keys, request.clone(), at, [1; 32]).unwrap();
        assert!(Answer::sign(&keys, request.clone(), request.expires, [1; 32]).is_none(), "ended");
        assert!(Answer::sign(&keys, request.clone(), request.issued - SKEW - 1, [1; 32]).is_none(), "not begun");
        assert!(answer.holds());
        assert_eq!(Answer::parse(&answer.text()), Some(answer.clone()), "an answer reads back");

        let elsewhere = Request { site: "https://p1ay.example".into(), ..request.clone() };
        assert!(!Answer { request: elsewhere, ..answer.clone() }.holds(), "good at no other site");
        let later = Request { expires: request.expires + 1, ..request.clone() };
        assert!(!Answer { request: later, ..answer.clone() }.holds(), "nor for longer");
        let mut bent = answer.clone();
        bent.other[0] ^= 1;
        assert!(!bent.holds(), "the key must be the address's");

        let spent = keys::t_sign(&keys, &request.digest(), [1; 32]);
        assert!(!Answer { signature: spent, ..answer.clone() }.holds(), "a spend's signature is no sign-in");
        assert!(!keys::t_verify(&answer.key, &request.digest(), &answer.signature), "and a sign-in spends nothing");

        let (site, link, now) = ("https://play.example", request.link("/nlz/login"), request.issued + 5);
        assert!(answer.answers(site, &link, now));
        assert!(!answer.answers("https://other.example", &link, now), "another site's");
        assert!(!answer.answers(site, &link, request.expires), "ended");
        let fresh = Request { nonce: [8; 32], ..request.clone() }.link("/nlz/login");
        assert!(!answer.answers(site, &fresh, now), "an answer to another request of the same site");
        let several = keys::t_multi(1, &[request.address]);
        let claimed = Request { address: several, ..request.clone() };
        assert!(!Answer { request: claimed, ..answer.clone() }.holds(), "no address of several keys signs in");

        let another = keys::transparent(&[7; 32], 1);
        assert!(Answer::sign(&another, request, at, [1; 32]).is_none(), "only the address named signs");
    }

    #[test]
    fn a_request_has_one_form() {
        let request = asked([5; T_ADDR]);
        let text = request.text();
        assert_eq!(Request::parse(&text), Some(request.clone()));
        assert_eq!(text.lines().count(), 8);

        for (from, to) in [
            ("sign-in 1", "sign-in 2"),
            ("https://play.example", "https://play.example/path"),
            ("https://play.example", "https://Play.example"),
            ("https://play.example", "http://play.example"),
            ("https://play.example", "https://play.example:443"),
            ("https://play.example", "https://user@play.example"),
            ("https://play.example", "https://10.0.0.1"),
            ("https://play.example", "https://[::1]"),
            ("https://play.example", "https://router"),
            ("https://play.example", "https://printer.local"),
            ("https://play.example", "https://localhost"),
            ("https://play.example", "https://pl\u{430}y.example"),
            ("Sign in to Example", "Sign in \u{202e}to"),
            ("null0z testnet", "null0z mainnet"),
            ("sign-in 1", "action 2"),
            ("nonce: 09", "nonce: 0A"),
            ("issued: 1", "issued: 01"),
            ("expires: 1797753900", "expires: 1797754201"),
            ("Sign in to Example", "Sign in\ttoday"),
            ("Sign in to Example", " Sign in"),
            ("Sign in to Example\n", "Sign in to Example\nmore: 1\n"),
            ("Sign in to Example\n", "Sign in to Example"),
        ] {
            assert!(text.contains(from), "{from}");
            assert_eq!(Request::parse(&text.replacen(from, to, 1)), None, "{to}");
        }
        let local = Request { site: "http://localhost:4178".into(), ..request.clone() };
        assert_eq!(Request::parse(&local.text()).is_some(), cfg!(feature = "local"), "a site being built");
        assert!(request.open(request.expires - 1) && !request.open(request.expires));
        assert!(request.open(request.issued - SKEW) && !request.open(request.issued - SKEW - 1), "not yet begun");
    }

    #[test]
    fn a_link_carries_the_request_and_no_address() {
        let request = asked([5; T_ADDR]);
        let link = request.link("/nlz/login");
        assert!(link.contains("text=Sign%20in%20to%20Example") && !link.contains("address"));
        assert_eq!(Request::asked(&link, &[5; T_ADDR]), Some((request.clone(), "/nlz/login".into())));
        let mine = Request::asked(&link, &[6; T_ADDR]).unwrap().0;
        assert_eq!((mine.address, mine.nonce), ([6; T_ADDR], request.nonce), "the wallet names the address");

        for bent in [
            link.replace("v=1", "v=2"),
            link.replace("to=%2Fnlz%2Flogin", "to=https%3A%2F%2Fother.example"),
            link.replace("to=%2Fnlz%2Flogin", "to=%2F%2Fother.example"),
            link.replace("to=%2Fnlz%2Flogin", "to=%2F..%2Fx"),
            link.replace("%20", "%2"),
            link.replace("%20", "%0A"),
            format!("{link}&more=1"),
            link.replace("nlz:login", "nlz:pay"),
        ] {
            assert_eq!(Request::asked(&bent, &[5; T_ADDR]), None, "{bent}");
        }
    }

    /// Lines of an action, each its name and its value.
    type Lines<'a> = &'a [(&'a str, &'a str)];

    /// The request of an action of `kind`, if it is one: `on` names the thing or the token, `more` the rest. It names a
    /// transaction unless `more` says otherwise.
    fn of(kind: &str, on: Lines, more: Lines) -> Option<Request> {
        let id = hex(&[7; 64]);
        Request::parse(&approve([5; T_ADDR], &[&[("action", kind), ("transaction", &id)][..], on, more].concat()))
    }

    /// A request that an action be approved, of the lines given and 0 for the rest.
    fn approve(address: TAddr, lines: Lines) -> String {
        const NAMES: [&str; 17] = [
            "action",
            "word",
            "what",
            "object",
            "with",
            "part",
            "token",
            "count",
            "offer",
            "to",
            "price",
            "nlz",
            "fee",
            "deposit",
            "pays",
            "uses",
            "transaction",
        ];
        assert!(lines.iter().all(|(name, _)| NAMES.contains(name)));
        let value = |name: &str| lines.iter().rev().find(|(line, _)| *line == name).map_or("0", |(_, value)| value);
        let head = asked(address).text().replace("sign-in 1", "action 2").replace("1797753900", "1797753720");
        let head = head.split("text: ").next().unwrap().to_owned();
        NAMES.iter().fold(head, |text, name| text + &format!("{name}: {}\n", value(name)))
    }

    #[test]
    fn an_action_is_signed_for_its_own_account_and_is_no_sign_in() {
        let keys = keys::transparent(&[7; 32], 0);
        let account = keys::t_address(&keys);
        let mend = [("action", "use"), ("word", "mend"), ("what", "boat"), ("object", "412"), ("count", "1")];
        let mend = [&mend[..], &[("part", "sail"), ("uses", "20 old rope, 3 tar")]].concat();
        let text = approve(account, &mend);
        let request = Request::parse(&text).unwrap();
        assert_eq!((request.text(), text.lines().count()), (text.clone(), 24));
        let Asks::Approve(action) = &request.asks else { panic!("an action") };
        assert_eq!((action.action, action.object, action.part.as_deref()), (Kind::Use, 412, Some("sail")));
        assert_eq!(action.uses, [(20, "old rope".to_owned()), (3, "tar".to_owned())]);
        assert_eq!(action.transaction, None, "nothing of it is on the chain");

        let link = request.link("/nlz/action");
        assert_eq!(Request::asked(&link, &[0; T_ADDR]), Some((request.clone(), "/nlz/action".into())), "its account");
        let (site, now) = ("https://play.example", request.issued + 5);
        let answer = Answer::sign(&keys, request.clone(), now, [1; 32]).unwrap();
        assert_eq!(Answer::parse(&answer.text()), Some(answer.clone()), "an answer reads back");
        assert!(answer.answers(site, &link, now));
        for (one, other) in [("object=412", "object=%3412"), ("issued=1", "issued=+1"), ("expires=1", "expires=01")] {
            let other = link.replace(one, other);
            assert!(other != link && Request::asked(&other, &account).is_none(), "one spelling: {other}");
        }
        let dearer = link.replace("uses=20", "uses=21");
        assert!(dearer != link && !answer.answers(site, &dearer, now), "what was signed and nothing else");
        let another = link.replace(&t_text(&account), &t_text(&[6; T_ADDR]));
        assert!(!answer.answers(site, &another, now), "another account's request");
        assert!(!answer.answers(site, &asked(account).link("/nlz/action"), now), "no action signs in");
        let into = |asks: &Asks| Request { asks: asks.clone(), ..request.clone() };
        assert!(!Answer { request: into(&asked(account).asks), ..answer.clone() }.holds());

        // Two minutes, and two more by the wallet's clock, never by the site's.
        let end = request.expires;
        assert!(request.signs(end + SKEW - 1) && !request.signs(end + SKEW) && !request.open(end));
        assert!(!asked(account).signs(asked(account).expires), "a sign-in ends for both at once");
        assert_eq!(Request::parse(&text.replace("1797753720", "1797753721")), None, "too long");
    }

    #[test]
    fn an_account_is_deleted_by_a_request_with_nothing_beside_it() {
        let (shell, id) = (format!("1 shell 0 2 {}", t_text(&[5; T_ADDR])), hex(&[0xab; 64]));
        let beside = [
            ("with", "97"),
            ("part", "eyes"),
            ("deposit", "4"),
            ("pays", &shell),
            ("uses", "5 rope"),
            ("nlz", "4"),
            ("fee", "4"),
            ("count", "2"),
            ("transaction", &id),
        ];
        for (word, what, ends) in [("delete", "account", true), ("delete", "boat", false), ("mend", "account", false)] {
            let on = [("word", word), ("what", what), ("object", "41"), ("count", "1")];
            let bare = [("transaction", "0")];
            let Asks::Approve(action) = of("use", &on, &bare).unwrap().asks else { panic!("an action") };
            assert_eq!(action.ends_account(), ends, "{word} {what}");
            for (name, value) in beside {
                let id = ("transaction", id.as_str());
                let more = match name {
                    "deposit" | "fee" => vec![("nlz", value), (name, value), id],
                    "pays" => vec![(name, value), id],
                    _ => vec![bare[0], (name, value)],
                };
                let good = !ends && !matches!(name, "nlz" | "count");
                assert_eq!(of("use", &on, &more).is_some(), good, "{word} {what} with {name}");
            }
        }
    }

    #[test]
    fn an_action_has_the_lines_its_kind_needs_and_no_other() {
        let (one, two) = (t_text(&[5; T_ADDR]), t_text(&[6; T_ADDR]));
        let shell = format!("shell 0 2 {one}");
        let priced = [("price", "50"), ("count", "10")];
        let thing = [("what", "boat"), ("object", "412"), ("count", "1")];
        let token = [("what", "token"), ("token", shell.as_str()), ("count", "10")];
        let good: [(&str, Lines, Lines); 11] = [
            ("use", &thing, &[("word", "mend"), ("with", "97"), ("nlz", "7"), ("fee", "3"), ("deposit", "4")]),
            ("offer", &token, &priced),
            ("offer", &thing, &[("price", "50"), ("to", &two), ("nlz", "4"), ("deposit", "4")]),
            ("buy", &token, &[("price", "50"), ("offer", "88"), ("to", &two), ("nlz", "501"), ("fee", "1")]),
            ("buy", &thing, &[("price", "50"), ("offer", "88"), ("to", &two), ("nlz", "50")]),
            ("cancel", &token, &[("count", "0"), ("offer", "88")]),
            ("give", &thing, &[("to", &two)]),
            ("claim", &token, &[("uses", "12 loose shell"), ("nlz", "5"), ("fee", "1"), ("deposit", "4")]),
            ("mint", &thing, &[("nlz", "9"), ("deposit", "9")]),
            ("return", &thing, &[]),
            ("destroy", &thing, &[]),
        ];
        for (kind, on, more) in good {
            assert!(of(kind, on, more).is_some(), "{kind} {more:?}");
            let alone = [more, &[("transaction", "0")]].concat();
            assert_eq!(
                of(kind, on, &alone).is_some(),
                matches!(kind, "give" | "destroy"),
                "{kind} with no transaction"
            );
            // Without a line it needs, or with one that is not its own.
            for bare in 0..more.len() {
                let (name, _) = more[bare];
                let optional = matches!(name, "with" | "nlz" | "fee" | "deposit")
                    || [("offer", "to"), ("cancel", "count")].contains(&(kind, name));
                let zeroed = [more, &[(name, "0")]].concat();
                assert!(optional || of(kind, on, &zeroed).is_none(), "{kind} without {name}");
            }
            for (name, value) in [("word", "mend"), ("with", "97"), ("part", "sail"), ("pays", &format!("1 {shell}"))] {
                let more = [more, &[(name, value)]].concat();
                assert_eq!(of(kind, on, &more).is_some(), kind == "use", "{kind} with {name}");
            }
            if !matches!(kind, "offer" | "buy" | "cancel" | "claim") {
                let more = [more, &[("count", "1")]].concat();
                assert!(of(kind, &token, &more).is_none(), "{kind} of a token");
            }
        }
        let bad: [(&str, Lines, Lines, &str); 16] = [
            ("use", &thing, &[("word", "mend"), ("with", "412")], "a thing with itself"),
            ("use", &thing, &[("word", "mend"), ("count", "2")], "one at a time"),
            ("use", &thing, &[("word", "give")], "a word the wallet has a meaning for"),
            ("use", &thing, &[("word", "Mend")], "no capitals"),
            ("use", &thing, &[("word", "mend the old boat")], "too long"),
            ("use", &thing, &[("word", "mend  it")], "two spaces"),
            ("use", &thing, &[("word", "mend"), ("uses", "5 nlz")], "the coin is no word of a site's"),
            ("use", &thing, &[("word", "mend"), ("uses", "5 rope, 6 rope")], "one cost twice"),
            ("use", &thing, &[("word", "mend"), ("uses", "0 rope")], "a cost of nothing"),
            ("use", &thing, &[("word", "mend"), ("uses", "1 a, 1 b, 1 c, 1 d, 1 e")], "too many costs"),
            ("use", &thing, &[("word", "mend"), ("nlz", "5")], "coins that are for nothing"),
            ("offer", &thing, &[("price", "18446744073709551615"), ("count", "2")], "more than there can be"),
            ("offer", &thing, &[("price", "050")], "a zero in front"),
            ("claim", &thing, &[("uses", "12 loose shell")], "only a token is claimed"),
            ("buy", &thing, &[("price", "50"), ("offer", "8"), ("to", &two), ("nlz", "51")], "more than its price"),
            ("sell", &thing, &[], "no such kind"),
        ];
        for (kind, on, more, why) in bad {
            assert_eq!(of(kind, on, more), None, "{why}");
        }
        let bad = ["shell 2 0", "shell 0 19", "shell 0", "shell  0 0", "sh/ll 0 0", "shell 0 00"];
        for bad in bad.map(|bad| format!("{bad} {one}")).into_iter().chain(["shell 0 0".into()]) {
            let on = [("what", "token"), ("token", bad.as_str()), ("count", "10")];
            assert_eq!(of("offer", &on, &priced), None, "{bad}");
        }
        for (kind, more) in [("give", ("nlz", "0")), ("offer", ("price", "9"))] {
            let three = [("to", two.as_str()), ("count", "3"), more];
            assert!(of(kind, &thing, &three).is_none(), "{kind}: a coin carries one thing");
            assert!(of(kind, &thing, &[&three[..], &[("transaction", "0")]].concat()).is_some(), "{kind}: the site's");
        }
        for bad in [hex(&[0xab; 64]).to_uppercase(), hex(&[7; 63]), hex(&[7; 65]), "1".into()] {
            assert_eq!(of("return", &thing, &[("transaction", bad.as_str())]), None, "no ID: {bad}");
        }
        let both = [&token[..], &[("object", "412")]].concat();
        assert_eq!(of("offer", &both, &priced), None, "a token has no number");
        let claim = of("claim", &token, &[("uses", "12 loose shell")]).unwrap();
        let Asks::Approve(claim) = claim.asks else { panic!("an action") };
        assert_eq!((claim.token.as_ref().map(token_name), claim.transaction), (Some("shell".into()), Some([7; 64])));
    }

    #[test]
    fn no_bytes_make_reading_panic() {
        let sign_in = asked([5; T_ADDR]).text();
        let mend = [("action", "use"), ("word", "mend"), ("what", "boat"), ("object", "4"), ("count", "1")];
        let action = approve([5; T_ADDR], &[&mend[..], &[("uses", "20 rope")]].concat());
        assert!(Request::parse(&action).is_some());
        for text in [sign_in, action] {
            bend(&text);
        }
    }

    fn bend(request: &str) {
        let answer = format!("{request}key: 00\nother: 00\nsignature: 00\n");
        for at in 0..answer.len() {
            for with in ["", "\n", "%", "é", ": ", "\u{0}"] {
                let mut bent = answer.clone().into_bytes();
                bent.splice(at..=at, with.bytes());
                let bent = String::from_utf8_lossy(&bent);
                let _ = (Answer::parse(&bent), Request::parse(&bent), Request::asked(&bent, &[5; T_ADDR]));
                let _ = Request::asked(&format!("nlz:login?{bent}"), &[5; T_ADDR]);
                let _ = Request::asked(&format!("nlz:action?{bent}"), &[5; T_ADDR]);
            }
        }
    }
}
