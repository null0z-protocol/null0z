//! The client's settings file (`docs/network.md`, section 19): Tor's option names, one `Option value` a line, so a
//! torrc's lines for the options here carry over unchanged. A line that is blank or starts with `#` is skipped. An
//! option this client does not take is an error, never passed over, so no one believes a setting holds that does
//! not.

use std::io::{self, ErrorKind};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::log::Log;

/// What the settings file says, Tor's defaults where it says nothing.
#[derive(Debug, PartialEq, Eq)]
pub struct Settings {
    /// `SocksPort`, one or more: where the SOCKS5 proxy listens, each with its isolation flags.
    pub socks: Vec<Port>,
    /// `HTTPTunnelPort`, none or more: where an HTTP `CONNECT` proxy listens.
    pub http: Vec<Port>,
    /// `SocksPolicy`: which local addresses may use the proxies, the first rule that matches deciding.
    pub policy: Vec<Rule>,
    /// `SocksTimeout`: how long a local connection may take to ask, and then wait for its stream to open.
    pub socks_timeout: Duration,
    /// `CircuitBuildTimeout`: how long building the circuit may take.
    pub build_timeout: Duration,
    /// `KeepalivePeriod`: how often the link says something when it has nothing to say.
    pub keepalive: Duration,
    /// `CircuitStreamTimeout`: how long a stream waits on one circuit before it tries another (0 in Tor's file: 10 s).
    pub stream_timeout: Duration,
    /// `NewCircuitPeriod`: how often the client looks over its circuits.
    pub new_circuit_period: Duration,
    /// `MaxCircuitDirtiness`: how long after its first stream a circuit takes new ones.
    pub dirtiness: Duration,
    /// `CircuitsAvailableTimeout`: how long after the last stream a clean circuit is kept ready.
    pub available: Duration,
    /// `MaxClientCircuitsPending`: how many circuits may be built at once.
    pub pending: usize,
    /// `DormantClientTimeout`: how long without a stream before the client keeps no circuits.
    pub dormant: Duration,
    /// `HeartbeatPeriod`: how often the client logs its state; zero for never.
    pub heartbeat: Duration,
    /// `WarnPlaintextPorts`: ports whose streams are let through with a warning that they go in the clear.
    pub warn: Vec<u16>,
    /// `RejectPlaintextPorts`: ports whose streams are refused.
    pub reject: Vec<u16>,
    /// `SafeSocks`: a stream asked for by address alone is refused, since the program looked the name up itself,
    /// outside the network.
    pub safe_socks: bool,
    /// `WarnUnsafeSocks`: such a stream is let through with a warning, at most one every five minutes.
    pub warn_unsafe: bool,
    /// `TestSocks`: each SOCKS request is logged as safe, by name, or unsafe, by address.
    pub test_socks: bool,
    /// `Socks5Proxy` or `HTTPSProxy`: the proxy the client's links to nodes go through, if any.
    pub proxy: Option<Proxy>,
    /// `Log`: where the client's messages go, and from what severity.
    pub log: Log,
    /// `ControlPort`: where the control port listens, on this machine only, if anywhere.
    pub control: Option<String>,
    /// `CookieAuthFile`: where the control port's cookie is written; in the data directory if not given.
    pub cookie_file: Option<PathBuf>,
    /// `DataDirectory`: where the client keeps its guards and the cookie; the user's own if not given.
    pub data_directory: Option<PathBuf>,
    /// `EntryNodes`: the guards, by name, in place of those drawn.
    pub entry: Vec<[u8; 32]>,
    /// `ExcludeNodes`: relays never used, in any position.
    pub exclude: Vec<[u8; 32]>,
}

/// A port the client listens at for local programs, and what its streams must share to share a circuit: Tor's
/// isolation flags, written after the place (`SocksPort 127.0.0.1:9150 IsolateDestAddr SessionGroup=2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    /// The place, `address:port`; a port alone is on 127.0.0.1.
    pub at: String,
    /// `SessionGroup`: ports of one group share circuits. Each port is a group of its own unless set.
    pub session: i64,
    /// What else streams must share to share a circuit.
    pub isolate: Vec<Isolate>,
}

/// One of Tor's isolation flags: streams that differ in it never share a circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolate {
    /// `IsolateClientAddr`, on unless `NoIsolateClientAddr`: the local program's address.
    ClientAddr,
    /// `IsolateSOCKSAuth`, on unless `NoIsolateSOCKSAuth`: the SOCKS user name and password.
    SocksAuth,
    /// `IsolateDestAddr`: the host asked for.
    DestAddr,
    /// `IsolateDestPort`: the port asked for.
    DestPort,
}

/// Tor's names for the isolation flags.
#[rustfmt::skip]
const ISOLATE: [(&str, Isolate); 4] = [
    ("IsolateClientAddr", Isolate::ClientAddr),
    ("IsolateSOCKSAuth",  Isolate::SocksAuth),
    ("IsolateDestAddr",   Isolate::DestAddr),
    ("IsolateDestPort",   Isolate::DestPort),
];

impl Port {
    /// A port at `at` with Tor's default flags, its own session group.
    #[must_use]
    pub fn new(at: String, session: i64) -> Self {
        Self { at, session, isolate: vec![Isolate::ClientAddr, Isolate::SocksAuth] }
    }

    /// Whether its streams are kept apart by `flag`.
    #[must_use]
    pub fn isolates(&self, flag: Isolate) -> bool {
        self.isolate.contains(&flag)
    }
}

/// One rule of `SocksPolicy`: accept or reject the addresses that share the rule's first bits.
#[derive(Debug, PartialEq, Eq)]
pub struct Rule {
    /// Accept, or reject.
    pub accept: bool,
    /// The network, and how many of its first bits count; `None` for `*`, every address.
    pub net: Option<(IpAddr, u8)>,
}

/// A proxy the links to nodes go through. Its `Debug` leaves out the login, which is a secret.
#[derive(PartialEq, Eq)]
pub enum Proxy {
    /// A SOCKS5 proxy, with a user name and password if `Socks5ProxyUsername` and `Socks5ProxyPassword` give them.
    Socks5(String, Option<(String, String)>),
    /// An HTTPS proxy that takes `CONNECT`, with `user:password` if `HTTPSProxyAuthenticator` gives them.
    Https(String, Option<String>),
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (kind, at, login) = match self {
            Self::Socks5(at, login) => ("Socks5", at, login.is_some()),
            Self::Https(at, login) => ("Https", at, login.is_some()),
        };
        write!(f, "{kind}({at}, login: {login})")
    }
}

/// Tor's options this client refuses, and why (`docs/network.md`, section 19): a file that sets one stops the client.
#[rustfmt::skip]
const REFUSED: [(&str, &str); 20] = [
    ("StrictNodes",              "refused: there is no looser reading of ExcludeNodes here to make strict"),
    ("MiddleNodes",              "refused on public networks: a fixed middle is for test networks"),
    ("GeoIPFile",                "refused: choosing relays by country singles a client out"),
    ("GeoIPv6File",              "refused: choosing relays by country singles a client out"),
    ("GeoIPExcludeUnknown",      "refused: choosing relays by country singles a client out"),
    ("TrackHostExits",           "refused: reusing an exit for a site ties a client's visits together"),
    ("TrackHostExitsExpire",     "refused: reusing an exit for a site ties a client's visits together"),
    ("ReducedConnectionPadding", "refused: whoever pads less is told apart by it"),
    ("ReducedCircuitPadding",    "refused: whoever pads less is told apart by it"),
    ("NumEntryGuards",           "refused on public networks: the guard design is the same for every client"),
    ("NumPrimaryGuards",         "refused on public networks: the guard design is the same for every client"),
    ("GuardLifetime",            "refused on public networks: the guard design is the same for every client"),
    ("UseGuardFraction",         "refused on public networks: the guard design is the same for every client"),
    ("UseEntryGuards",           "refused: a client without a guard meets a hostile first hop sooner or later"),
    ("UseBridges",               "refused for now: bridges need a design of their own"),
    ("Bridge",                   "refused for now: bridges need a design of their own"),
    ("ClientTransportPlugin",    "refused for now: pluggable transports come with bridges"),
    ("EnforceDistinctSubnets",   "refused on public networks: the /16 rule holds for every client"),
    ("HashedControlPassword",    "refused: a password kept in a file is weaker than the cookie, which is new each start"),
    ("Sandbox",                  "refused here: it needs system calls this code does not make; use the system's own"),
];
/// What is said of an option that is neither taken nor refused.
const LATER: &str = "not an option this client takes yet (docs/network.md, section 19)";
/// Where the proxy listens if nothing says: not Tor's 9050, so the two run side by side and a browser set for one is
/// not quietly using the other (provisional).
pub const SOCKS: &str = "127.0.0.1:9055";
/// Ports Tor warns of by default: telnet, POP2, POP3 and IMAP, which send passwords in the clear.
const PLAIN: [u16; 4] = [23, 109, 110, 143];
/// The guard drops a link that says nothing for 20 minutes (the node's `SILENT`): a keepalive must come sooner.
const SILENT: Duration = Duration::from_mins(20);

impl Default for Settings {
    fn default() -> Self {
        Self {
            socks: vec![Port::new(SOCKS.into(), -1)],
            http: vec![],
            policy: vec![],
            socks_timeout: Duration::from_secs(120),
            build_timeout: Duration::from_secs(60),
            keepalive: Duration::from_secs(300),
            stream_timeout: Duration::from_secs(10),
            new_circuit_period: Duration::from_secs(30),
            dirtiness: Duration::from_mins(10),
            available: Duration::from_mins(30),
            pending: 32,
            dormant: Duration::from_hours(24),
            heartbeat: Duration::from_hours(6),
            warn: PLAIN.to_vec(),
            reject: vec![],
            safe_socks: false,
            warn_unsafe: true,
            test_socks: false,
            proxy: None,
            log: Log::default(),
            control: None,
            cookie_file: None,
            data_directory: None,
            entry: vec![],
            exclude: vec![],
        }
    }
}

impl Settings {
    /// Reads a settings file's text.
    ///
    /// # Errors
    /// On a line with an option this client does not take, or a value it cannot read, naming the line.
    pub fn read(text: &str) -> io::Result<Self> {
        let mut settings = Self::default();
        let (mut user, mut password) = (None, None);
        // Each port is a session group of its own unless it names one: these numbers are below any it can name.
        let mut sessions = (2..).map(|n: i64| -n);
        let mut socks_named = false;
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (option, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            let bad =
                |why: &str| io::Error::new(ErrorKind::InvalidInput, format!("line {}: {option}: {why}", number + 1));
            let value = value.trim();
            match option {
                "SocksPort" | "HTTPTunnelPort" => {
                    let session = sessions.next().unwrap_or_default();
                    let port = port(value, session).ok_or_else(|| bad("a place or port, then isolation flags"))?;
                    if option == "HTTPTunnelPort" {
                        settings.http.push(port);
                    } else if std::mem::replace(&mut socks_named, true) {
                        settings.socks.push(port);
                    } else {
                        settings.socks = vec![port];
                    }
                }
                "SocksPolicy" => settings.policy.extend(policy(value).ok_or_else(|| bad("not a policy"))?),
                // A timeout of zero is no timeout a socket takes: every stream would fail without a word.
                "SocksTimeout" => settings.socks_timeout = some(value).ok_or_else(|| bad("a time above zero"))?,
                "CircuitBuildTimeout" => {
                    settings.build_timeout = some(value).ok_or_else(|| bad("a time above zero"))?;
                }
                "KeepalivePeriod" => match interval(value) {
                    Some(every) if every < SILENT && !every.is_zero() => settings.keepalive = every,
                    _ => return Err(bad("a time under 20 minutes, after which the guard drops a silent link")),
                },
                "CircuitStreamTimeout" => {
                    let wait = interval(value).ok_or_else(|| bad("not a time"))?;
                    settings.stream_timeout = if wait.is_zero() { Duration::from_secs(10) } else { wait };
                }
                "NewCircuitPeriod" => match interval(value) {
                    Some(every) if !every.is_zero() => settings.new_circuit_period = every,
                    _ => return Err(bad("a time above zero")),
                },
                "MaxCircuitDirtiness" => settings.dirtiness = interval(value).ok_or_else(|| bad("not a time"))?,
                "CircuitsAvailableTimeout" => settings.available = interval(value).ok_or_else(|| bad("not a time"))?,
                "MaxClientCircuitsPending" => match value.parse() {
                    Ok(most @ 1..=1024) => settings.pending = most,
                    _ => return Err(bad("a number from 1 to 1024")),
                },
                "DormantClientTimeout" => match interval(value) {
                    Some(after) if after >= Duration::from_mins(10) => settings.dormant = after,
                    _ => return Err(bad("10 minutes or more")),
                },
                "HeartbeatPeriod" => match interval(value) {
                    Some(every) if every.is_zero() || every >= Duration::from_mins(30) => settings.heartbeat = every,
                    _ => return Err(bad("0, or 30 minutes or more")),
                },
                "SafeSocks" => settings.safe_socks = flag(value).ok_or_else(|| bad("0 or 1"))?,
                "WarnUnsafeSocks" => settings.warn_unsafe = flag(value).ok_or_else(|| bad("0 or 1"))?,
                "TestSocks" => settings.test_socks = flag(value).ok_or_else(|| bad("0 or 1"))?,
                "WarnPlaintextPorts" => settings.warn = ports(value).ok_or_else(|| bad("not a list of ports"))?,
                "RejectPlaintextPorts" => settings.reject = ports(value).ok_or_else(|| bad("not a list of ports"))?,
                "Socks5Proxy" | "HTTPSProxy" if settings.proxy.is_some() => {
                    return Err(bad("one proxy, Socks5Proxy or HTTPSProxy, given once"));
                }
                "Socks5Proxy" => settings.proxy = Some(Proxy::Socks5(value.into(), None)),
                "Socks5ProxyUsername" => user = Some(value.to_string()),
                "Socks5ProxyPassword" => password = Some(value.to_string()),
                "HTTPSProxy" => settings.proxy = Some(Proxy::Https(value.into(), None)),
                "HTTPSProxyAuthenticator" => match &mut settings.proxy {
                    Some(Proxy::Https(_, login)) if value.contains(':') => *login = Some(value.into()),
                    _ => return Err(bad("user:password, after HTTPSProxy")),
                },
                "ControlPort" if settings.control.is_some() => return Err(bad("one control port, given once")),
                "ControlPort" => {
                    settings.control = Some(control(value).ok_or_else(|| bad("a place or a port, no flags"))?);
                }
                "CookieAuthentication" if value == "1" => {}
                "CookieAuthentication" => return Err(bad("1: the control port takes no command without its cookie")),
                "CookieAuthFile" => settings.cookie_file = Some(PathBuf::from(value)),
                "DataDirectory" if !value.is_empty() => settings.data_directory = Some(PathBuf::from(value)),
                "EntryNodes" => settings.entry = names(value).ok_or_else(|| bad("relays' names, with commas"))?,
                "ExcludeNodes" => settings.exclude = names(value).ok_or_else(|| bad("relays' names, with commas"))?,
                "Log" => {
                    settings.log = Log::read(value).ok_or_else(|| bad("a severity, then stderr, stdout or file"))?;
                }
                _ => {
                    let why = REFUSED.iter().find(|(name, _)| *name == option).map_or(LATER, |(_, why)| *why);
                    return Err(bad(why));
                }
            }
        }
        match (&mut settings.proxy, user, password) {
            (Some(Proxy::Socks5(_, login)), Some(user), Some(password)) => *login = Some((user, password)),
            (_, None, None) => {}
            _ => {
                let why = "Socks5ProxyUsername and Socks5ProxyPassword go together, with Socks5Proxy";
                return Err(io::Error::new(ErrorKind::InvalidInput, why));
            }
        }
        Ok(settings)
    }

    /// Whether a proxy listening at `at` is closed to the world: on this machine, or behind a `SocksPolicy`. A
    /// proxy on a public address with no policy would carry anyone's streams out of the guard as this client's.
    #[must_use]
    pub fn closed(&self, at: IpAddr) -> bool {
        at.is_loopback() || !self.policy.is_empty()
    }

    /// Whether a local connection from `ip` may use the proxies: the first rule that matches decides, and with none
    /// it may, as in Tor, since the proxies listen on this machine unless told otherwise.
    #[must_use]
    pub fn allows(&self, ip: IpAddr) -> bool {
        self.policy
            .iter()
            .find(|rule| rule.net.is_none_or(|(net, bits)| within(ip, net, bits)))
            .is_none_or(|rule| rule.accept)
    }
}

/// A time in Tor's form: a number, then `seconds`, `minutes` or `hours` (seconds if no unit).
fn interval(text: &str) -> Option<Duration> {
    let (number, unit) = text.split_once(char::is_whitespace).unwrap_or((text, "seconds"));
    let number: u64 = number.parse().ok()?;
    let seconds = match unit.trim().trim_end_matches('s') {
        "second" | "sec" | "" => 1,
        "minute" | "min" => 60,
        "hour" => 3600,
        "day" => 86_400,
        _ => return None,
    };
    number.checked_mul(seconds).map(Duration::from_secs)
}

/// A `ControlPort` value: a place, or a port on 127.0.0.1; no flags.
fn control(text: &str) -> Option<String> {
    let local = text.parse::<u16>().is_ok();
    (!text.is_empty() && !text.contains(char::is_whitespace))
        .then(|| if local { format!("127.0.0.1:{text}") } else { text.into() })
}

/// Relays' names as Tor writes fingerprints in a list: commas between, each with `$` before it or not.
fn names(text: &str) -> Option<Vec<[u8; 32]>> {
    let names = text.split(',').map(|name| crate::name(name.trim().trim_start_matches('$')).ok());
    names.collect::<Option<Vec<_>>>().filter(|names| !names.is_empty())
}

/// A time above zero.
fn some(text: &str) -> Option<Duration> {
    interval(text).filter(|time| !time.is_zero())
}

/// Tor's yes or no: 1 or 0.
fn flag(text: &str) -> Option<bool> {
    match text {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// A `SocksPort` or `HTTPTunnelPort` value: a place or a port on 127.0.0.1, then Tor's isolation flags.
fn port(text: &str, session: i64) -> Option<Port> {
    let mut words = text.split_whitespace();
    let at = words.next()?;
    let at = if at.parse::<u16>().is_ok() { format!("127.0.0.1:{at}") } else { at.to_string() };
    let mut port = Port::new(at, session);
    for word in words {
        let named = |name: &str| ISOLATE.iter().find(|(each, _)| *each == name).map(|(_, flag)| *flag);
        if let Some(flag) = named(word) {
            port.isolate.retain(|each| *each != flag);
            port.isolate.push(flag);
        } else if let Some(flag) = word.strip_prefix("No").and_then(named) {
            port.isolate.retain(|each| *each != flag);
        } else {
            port.session = word.strip_prefix("SessionGroup=")?.parse().ok().filter(|group: &i64| *group >= 0)?;
        }
    }
    Some(port)
}

/// A comma-separated list of ports.
fn ports(text: &str) -> Option<Vec<u16>> {
    text.split(',').map(|port| port.trim().parse().ok()).collect()
}

/// `accept` or `reject` rules, comma-separated, each an address, an address with `/bits`, or `*`.
fn policy(text: &str) -> Option<Vec<Rule>> {
    text.split(',')
        .map(|rule| {
            let (verb, net) = rule.trim().split_once(char::is_whitespace)?;
            let accept = match verb {
                "accept" => true,
                "reject" => false,
                _ => return None,
            };
            let net = net.trim();
            if net == "*" {
                return Some(Rule { accept, net: None });
            }
            let (ip, bits) = net.split_once('/').unwrap_or((net, ""));
            let ip: IpAddr = ip.parse().ok()?;
            let most = if ip.is_ipv4() { 32 } else { 128 };
            let bits = if bits.is_empty() { most } else { bits.parse().ok().filter(|bits| *bits <= most)? };
            Some(Rule { accept, net: Some((ip, bits)) })
        })
        .collect()
}

/// Whether `ip` shares the first `bits` bits of `net`; addresses of the two families never do.
fn within(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    let (ip, net, length) = match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => (u128::from(ip.to_bits()), u128::from(net.to_bits()), 32),
        (IpAddr::V6(ip), IpAddr::V6(net)) => (ip.to_bits(), net.to_bits(), 128),
        _ => return false,
    };
    let shift = length - u32::from(bits);
    shift >= length || ip >> shift == net >> shift
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_torrc_reads_with_tors_defaults_where_it_is_silent() {
        let text = "# a client\nSocksPort 127.0.0.1:9150\nHTTPTunnelPort 127.0.0.1:9151\n\nSocksTimeout 2 minutes\n\
                    CircuitBuildTimeout 30\nKeepalivePeriod 5 minutes\nRejectPlaintextPorts 23, 25\n\
                    SocksPolicy accept 127.0.0.1/8, reject *\nSocks5Proxy 10.0.0.1:1080\nSocks5ProxyUsername u\n\
                    Socks5ProxyPassword p\nLog warn stderr\n";
        let settings = Settings::read(text).unwrap();
        assert_eq!(settings.socks, [Port::new("127.0.0.1:9150".into(), -2)]);
        assert_eq!(settings.http, [Port::new("127.0.0.1:9151".into(), -3)]);
        assert_eq!(settings.socks_timeout, Duration::from_secs(120));
        assert_eq!(settings.build_timeout, Duration::from_secs(30));
        assert_eq!(settings.keepalive, Duration::from_secs(300));
        assert_eq!((settings.warn, settings.reject), (PLAIN.to_vec(), vec![23, 25]));
        assert_eq!(settings.proxy, Some(Proxy::Socks5("10.0.0.1:1080".into(), Some(("u".into(), "p".into())))));
        assert_eq!(Settings::read("").unwrap(), Settings::default());
    }

    #[test]
    fn an_option_not_taken_is_an_error_not_a_silence() {
        for text in [
            "ExitNodes abc",
            "SocksTimeout soon",
            "KeepalivePeriod 30 minutes",
            "SocksPolicy allow *",
            "Socks5ProxyUsername u",
            "HTTPSProxyAuthenticator u:p",
            "SocksTimeout 0",
            "CircuitBuildTimeout 0 minutes",
            "Socks5Proxy 10.0.0.1:1080\nHTTPSProxy 10.0.0.2:3128",
        ] {
            assert!(Settings::read(text).is_err(), "{text}");
        }
        let settings = Settings::read("SafeSocks 1\nWarnUnsafeSocks 0\nTestSocks 1").unwrap();
        assert!(settings.safe_socks && !settings.warn_unsafe && settings.test_socks);
        assert!(Settings::default().warn_unsafe && Settings::default().socks[0].at == SOCKS);
        assert!(Settings::read("SafeSocks yes").is_err());
        let error = Settings::read("SocksPort 127.0.0.1:9050\nExitNodes abc").unwrap_err().to_string();
        assert!(error.contains("line 2") && error.contains("ExitNodes"), "{error}");
        let error = Settings::read("StrictNodes 1").unwrap_err().to_string();
        assert!(error.contains("refused"), "a refused option says why: {error}");
    }

    #[test]
    fn ports_take_tors_isolation_flags() {
        let text = "SocksPort 9150 IsolateDestAddr NoIsolateSOCKSAuth\nSocksPort 127.0.0.1:9152 SessionGroup=7\n\
                    MaxCircuitDirtiness 5 minutes\nCircuitStreamTimeout 0\nDormantClientTimeout 2 days";
        let settings = Settings::read(text).unwrap();
        let mut first = Port::new("127.0.0.1:9150".into(), -2);
        first.isolate = vec![Isolate::ClientAddr, Isolate::DestAddr];
        assert_eq!(settings.socks, [first, Port::new("127.0.0.1:9152".into(), 7)], "a second SocksPort adds a port");
        assert_eq!(settings.dirtiness, Duration::from_mins(5));
        assert_eq!(settings.stream_timeout, Duration::from_secs(10), "0 is Tor's own choice, 10 s");
        assert_eq!(settings.dormant, Duration::from_hours(48));
        for text in
            ["SocksPort 9150 IsolateEverything", "SocksPort 9150 SessionGroup=-1", "DormantClientTimeout 5 minutes"]
        {
            assert!(Settings::read(text).is_err(), "{text}");
        }
    }

    #[test]
    fn the_first_rule_that_matches_decides() {
        let settings =
            Settings::read("SocksPolicy accept 192.168.1.0/24, reject 192.168.0.0/16\nSocksPolicy accept ::1").unwrap();
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert!(settings.allows(ip("192.168.1.7")));
        assert!(!settings.allows(ip("192.168.2.7")));
        assert!(settings.allows(ip("10.0.0.1")), "no rule matches: accepted, as in Tor");
        assert!(settings.allows(ip("::1")));
        let none = Settings::read("SocksPolicy reject *").unwrap();
        assert!(!none.allows(ip("127.0.0.1")) && !none.allows(ip("::1")));
        // With no policy only a proxy on this machine may listen.
        let open = Settings::default();
        assert!(open.closed(ip("127.0.0.1")) && open.closed(ip("::1")));
        assert!(!open.closed(ip("0.0.0.0")) && !open.closed(ip("192.168.1.7")) && none.closed(ip("0.0.0.0")));
    }

    #[test]
    fn the_control_port_is_cookie_only() {
        let settings = Settings::read("ControlPort 9051\nCookieAuthentication 1\nCookieAuthFile c").unwrap();
        assert_eq!(settings.control.as_deref(), Some("127.0.0.1:9051"));
        assert_eq!(settings.cookie_file, Some(PathBuf::from("c")));
        for refused in [
            "CookieAuthentication 0",
            "HashedControlPassword 16:00",
            "ControlPort 9051\nControlPort 9052",
            "ControlPort 9051 GroupWritable",
        ] {
            assert!(Settings::read(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn nodes_are_named_as_tor_names_them() {
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        let settings = Settings::read(&format!("EntryNodes ${a}, {b}\nExcludeNodes {b}\nDataDirectory d")).unwrap();
        assert_eq!(settings.entry, [[0xab; 32], [0xcd; 32]]);
        assert_eq!(settings.exclude, [[0xcd; 32]]);
        assert_eq!(settings.data_directory, Some(PathBuf::from("d")));
        for refused in ["EntryNodes {us}", "EntryNodes", "ExcludeNodes ab", "DataDirectory"] {
            assert!(Settings::read(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_proxy_login_is_not_shown() {
        let text = "Socks5Proxy 10.0.0.1:1080\nSocks5ProxyUsername u\nSocks5ProxyPassword secret";
        let shown = format!("{:?}", Settings::read(text).unwrap());
        assert!(!shown.contains("secret") && shown.contains("login: true"), "{shown}");
    }
}
