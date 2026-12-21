//! Signing in to a site with a transparent address: the request a site makes, as text and as an `nlz:` link, the
//! answer a wallet gives, and the check a site runs. The address is the account, so a site keeps no password.
//!
//! The signature is ML-DSA-87 under a context of its own (`keys::login_sign`), over a text of one fixed form that
//! names the site and the network: it spends nothing, and it is good at no other site and on no other network. No
//! rule of the chain.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use hash::{Digest, Tag, hash};
use keys::{Spend, T_ADDR, T_KEY, T_SIGNATURE, TAddr};
use tx::address::{t_parse, t_text};

/// Longest a request may be good for, in seconds: long enough to type a passphrase, short enough that a request
/// seen by someone else is of no use the next day.
pub const LASTS: u64 = 600;

/// Furthest a request's start may lie ahead of the clock that reads it, in seconds: two clocks are never one.
pub const SKEW: u64 = 120;

/// The first line of a request: the form's name and version.
const FIRST: &str = "null0z sign-in 1";
/// Most characters in the line a site writes for the person.
const TEXT: usize = 80;
/// Most characters in the path an answer is sent to.
const PATH: usize = 64;

/// A site's request that an address sign in.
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
    /// What the site asks, for the person to read.
    pub text: String,
}

impl Request {
    /// The request in `text`, if it is of this network and in exactly the form [`Request::text`] writes: a wallet
    /// signs nothing else, so no site can have it sign words of the site's choosing.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut lines = text.strip_suffix('\n')?.split('\n');
        let first = lines.next()?;
        let mut field = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix(": ");
        let (site, network, address) = (field("site")?, field("network")?, field("address")?);
        let request = Self {
            site: site.into(),
            address: t_parse(address)?,
            nonce: unhex(field("nonce")?)?,
            issued: field("issued")?.parse().ok()?,
            expires: field("expires")?.parse().ok()?,
            text: field("text")?.into(),
        };
        let whole = first == FIRST && network.as_bytes() == tx::NETWORK && lines.next().is_none();
        (whole && request.sound() && request.text() == text).then_some(request)
    }

    /// The request as the text that is signed: eight lines, each ended by a line feed.
    #[must_use]
    pub fn text(&self) -> String {
        format!(
            "{FIRST}\nsite: {}\nnetwork: {}\naddress: {}\nnonce: {}\nissued: {}\nexpires: {}\ntext: {}\n",
            self.site,
            String::from_utf8_lossy(tx::NETWORK),
            t_text(&self.address),
            hex(&self.nonce),
            self.issued,
            self.expires,
            self.text
        )
    }

    /// The request in an `nlz:login` link, for `address` to sign, and the path on its site the answer goes to. The
    /// link names no address and no network: the wallet fills in its own, so a site cannot choose which key signs.
    #[must_use]
    pub fn asked(link: &str, address: &TAddr) -> Option<(Self, String)> {
        let mut fields = link.strip_prefix("nlz:login?")?.split('&');
        let mut field = |name: &str| unescape(fields.next()?.strip_prefix(name)?.strip_prefix('=')?);
        let version = field("v")?;
        let request = Self {
            site: field("site")?,
            address: *address,
            nonce: unhex(&field("nonce")?)?,
            issued: field("issued")?.parse().ok()?,
            expires: field("expires")?.parse().ok()?,
            text: field("text")?,
        };
        let to = field("to")?;
        let path = to.starts_with('/')
            && to.len() <= PATH
            && !to.contains("//")
            && !to.contains("..")
            && to.bytes().all(|c| c.is_ascii_alphanumeric() || b"/-_.".contains(&c));
        (version == "1" && fields.next().is_none() && path && request.sound()).then_some((request, to))
    }

    /// The link a site shows, as a button or a QR code, for an answer sent to the path `to` on the site.
    #[must_use]
    pub fn link(&self, to: &str) -> String {
        format!(
            "nlz:login?v=1&site={}&nonce={}&issued={}&expires={}&text={}&to={}",
            escape(&self.site),
            hex(&self.nonce),
            self.issued,
            self.expires,
            escape(&self.text),
            escape(to)
        )
    }

    /// Whether the request has begun and not ended at `now`, in seconds since 1970, on the clock of whoever asks:
    /// a wallet before it signs, a site before it lets the address in.
    #[must_use]
    pub fn open(&self, now: u64) -> bool {
        self.issued <= now.saturating_add(SKEW) && now < self.expires
    }

    /// What is signed: the hash of the text.
    #[must_use]
    pub fn digest(&self) -> Digest {
        hash(Tag::Login, &[self.text().as_bytes()])
    }

    /// Whether the site and the text are of the forms allowed and the request ends within [`LASTS`] of its start.
    fn sound(&self) -> bool {
        let text = (1..=TEXT).contains(&self.text.len())
            && self.text.trim() == self.text
            && self.text.bytes().all(|c| c.is_ascii_alphanumeric() || b" .,:!?'-".contains(&c));
        let lasts = self.expires.checked_sub(self.issued).is_some_and(|lasts| (1..=LASTS).contains(&lasts));
        site(&self.site) && text && lasts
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
    /// The answer of `keys` to `request`, if the request names their address and is open at `now`, in seconds
    /// since 1970 on the wallet's clock. `randomness` must be fresh.
    #[must_use]
    pub fn sign(keys: &Spend, request: Request, now: u64, randomness: [u8; 32]) -> Option<Self> {
        if request.address != keys::t_address(keys) || !request.open(now) {
            return None;
        }
        let (key, other) = (keys::public(keys).0, keys::t_other(keys));
        let signature = keys::login_sign(keys, &request.digest(), randomness);
        Some(Self { request, key, other, signature })
    }

    /// Whether the key is the address's, by both of its halves, and the signature is its over the request. Only an
    /// address of one key signs in: one of several keys or under a lock is no hash of a key and what it keeps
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
        let (request, rest) = text.split_at(text.match_indices('\n').nth(7)?.0 + 1);
        let mut lines = rest.strip_suffix('\n')?.split('\n');
        let mut field = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix(": ");
        let answer = Self {
            request: Request::parse(request)?,
            key: unhex(field("key")?)?,
            other: unhex::<T_ADDR>(field("other")?)?,
            signature: unhex(field("signature")?)?,
        };
        lines.next().is_none().then_some(answer)
    }
}

/// Whether `site` is `https://` and a name in the DNS: lower-case letters, digits and hyphens in two labels or
/// more, the last beginning with a letter and not one kept for private networks. No port, no path, no user, no
/// address in numbers and no name of this computer, so a request cannot point a wallet at the person's own
/// network; and one site has one spelling. A name outside ASCII comes as punycode and is shown so.
fn site(site: &str) -> bool {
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

/// Whether `site` is this computer with a port over `http://`: a site being built. Never in a released wallet.
fn local(site: &str) -> bool {
    let port = |port: &str| port.parse::<u16>().is_ok_and(|number| number > 0 && number.to_string() == port);
    site.strip_prefix("http://localhost:").is_some_and(port)
}

/// Last labels that name no site on the internet (RFC 6761, RFC 6762, RFC 8375 and common use).
const PRIVATE: [&str; 8] = ["local", "localhost", "internal", "lan", "home", "corp", "arpa", "onion"];

/// `bytes` in lower-case hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

/// The `N` bytes that `text` is the lower-case hex of.
fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let bytes: Option<Vec<u8>> =
        text.as_bytes().chunks(2).map(|pair| Some(digit(pair[0])? << 4 | digit(*pair.get(1)?)?)).collect();
    bytes?.try_into().ok()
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
            text: "Sign in to Example".into(),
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

    #[test]
    fn no_bytes_make_reading_panic() {
        let answer = format!("{}key: 00\nother: 00\nsignature: 00\n", asked([5; T_ADDR]).text());
        for at in 0..answer.len() {
            for with in ["", "\n", "%", "é", ": ", "\u{0}"] {
                let mut bent = answer.clone().into_bytes();
                bent.splice(at..=at, with.bytes());
                let bent = String::from_utf8_lossy(&bent);
                let _ = (Answer::parse(&bent), Request::parse(&bent), Request::asked(&bent, &[5; T_ADDR]));
                let _ = Request::asked(&format!("nlz:login?{bent}"), &[5; T_ADDR]);
            }
        }
    }
}
