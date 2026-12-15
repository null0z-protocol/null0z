//! Opens a browser already pointed at NLZ Router (`docs/network.md`, section 18), for people who cannot set a
//! SOCKS5 proxy by hand: their own Chrome, else Edge, else Firefox, in a profile of its own under the router's data
//! directory, so their usual profile is untouched and nothing set here reaches it. Firefox comes last while its
//! settings are not yet measured, so the one-click path uses only the settings that were. Firefox takes its settings
//! from the profile's `user.js`, Chrome and Edge from flags, the profile's preferences and its `Local State`. Each set
//! closes the leaks section 18 names, names looked up outside the proxy and WebRTC's packets sent around it, and asks
//! for HTTPS only, with no flag a browser warns of.

use std::fmt::Write;
use std::fs;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The page a browser opens on: it shows the address a site sees and whether that is a Null0z exit, so the first
/// page proves the browser goes by the network.
pub const PAGE: &str = "https://null0z.org/check";

/// Which browser, by how it takes its settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Mozilla Firefox: a `user.js` in its profile.
    Firefox,
    /// Google Chrome: flags.
    Chrome,
    /// Microsoft Edge: Chrome's flags.
    Edge,
}

/// A browser found on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Browser {
    /// Which browser it is.
    pub kind: Kind,
    /// Its program.
    pub program: PathBuf,
}

/// Opens the first browser found, pointed at the SOCKS5 proxy at `proxy`, in a profile under `data`, on `page`.
///
/// Chrome and Edge are checked first ([`check`]): one with Secure DNS turned off is never opened. Their Secure DNS
/// server is `watch`, a port of this program's that stays open refusing each connection, so their lookups fail.
///
/// # Errors
/// If there is no Chrome, Edge or Firefox, the profile cannot be written, the browser does not start, or it has
/// Secure DNS turned off.
pub fn open(proxy: SocketAddr, data: &Path, page: &str) -> io::Result<(Browser, Child)> {
    let browser = found().ok_or_else(|| io::Error::new(ErrorKind::NotFound, "no Chrome, Edge or Firefox was found"))?;
    let watch = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = watch.local_addr()?.port();
    if browser.kind != Kind::Firefox {
        check(&browser, proxy, data, &watch)?;
        watch.set_nonblocking(false)?;
        thread::spawn(move || watch.incoming().for_each(drop));
    }
    let child = launch(&browser, proxy, data, page, port)?;
    Ok((browser, child))
}

/// Runs `browser` headless on no page, in a profile of its own set as the real one is, until it asks its Secure DNS
/// server at `watch`, then stops it. A policy, a managed computer or parental controls turn Secure DNS off for every
/// profile, so the real one opens only if this one asked: one that would leak its lookups never loads a page. Its own
/// profile, so the real one is never stopped mid-run.
///
/// # Errors
/// If the browser does not start, its profile cannot be written, or it never asked.
pub fn check(browser: &Browser, proxy: SocketAddr, data: &Path, watch: &TcpListener) -> io::Result<()> {
    let mut profile = profile(browser.kind, data).into_os_string();
    profile.push("-check");
    let profile = PathBuf::from(profile);
    prepare(&profile, watch.local_addr()?.port())?;
    let mut child = Command::new(&browser.program)
        .args(flags(proxy, &profile))
        .args(["--headless=new", "about:blank"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let asked = secured(watch, &mut child, SECURE_WAIT);
    let _ = child.kill();
    child.wait()?;
    asked
}

/// How long a started browser has to ask its Secure DNS server: Chrome and Edge each did within 6 s, about 27 times in
/// 15 s, with no page asking for a name; with Secure DNS off, never.
pub const SECURE_WAIT: Duration = Duration::from_secs(30);

/// Waits up to `wait` for `child` to connect to `watch`, its Secure DNS server, as a browser with Secure DNS on does
/// within seconds of starting. One that ends or runs out the time without asking has it turned off, by a policy, a
/// managed computer or parental controls, whatever its profile says, and its own lookups would go to the system's
/// resolver.
///
/// # Errors
/// If the browser never asked; or if `watch` fails.
pub fn secured(watch: &TcpListener, child: &mut Child, wait: Duration) -> io::Result<()> {
    watch.set_nonblocking(true)?;
    let start = Instant::now();
    while start.elapsed() < wait && child.try_wait()?.is_none() {
        match watch.accept() {
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(100)),
            Err(error) => return Err(error),
        }
    }
    let off = "the browser has Secure DNS turned off on this computer (a policy, a managed computer or parental \
               controls), so its own name lookups would go around the proxy: it was not opened";
    Err(io::Error::other(off))
}

/// The first of Chrome, Edge and Firefox installed where each installs itself: Firefox last until its settings
/// are measured.
#[must_use]
pub fn found() -> Option<Browser> {
    [Kind::Chrome, Kind::Edge, Kind::Firefox]
        .into_iter()
        .flat_map(|kind| places(kind).into_iter().map(move |program| Browser { kind, program }))
        .find(|browser| browser.program.is_file())
}

/// Starts `browser` pointed at `proxy`, in its profile under `data`, on `page`; Chrome and Edge with their Secure DNS
/// server at port `watch` on this computer.
///
/// # Errors
/// If the profile cannot be written or the browser does not start.
pub fn launch(browser: &Browser, proxy: SocketAddr, data: &Path, page: &str, watch: u16) -> io::Result<Child> {
    let profile = profile(browser.kind, data);
    fs::create_dir_all(&profile)?;
    let mut command = Command::new(&browser.program);
    if browser.kind == Kind::Firefox {
        fs::write(profile.join("user.js"), user_js(proxy))?;
        command.arg("-profile").arg(&profile).args(["-no-remote", "-new-instance"]);
    } else {
        prepare(&profile, watch)?;
        command.args(flags(proxy, &profile));
    }
    // The browser's own messages are its, not the router's: they go to a file beside its profile, not the window.
    let log = fs::File::create(data.join("browser.log"))?;
    command.arg(page).stdout(log.try_clone()?).stderr(log).spawn()
}

/// Writes Chrome's or Edge's settings into `profile`: the WebRTC policy and HTTPS only in `Preferences`, Secure DNS at
/// port `watch` in `Local State`.
fn prepare(profile: &Path, watch: u16) -> io::Result<()> {
    // WebRTC's policy again in the profile's own settings, in case a browser stops taking it as a flag. Written
    // only into a profile not yet made: a browser keeps what it finds there and adds its own.
    let settings = profile.join("Default").join("Preferences");
    match fs::read_to_string(&settings) {
        // An account in the profile ties what it browses through the proxy to a person.
        Ok(kept) if kept.contains("\"account_info\":[{") => {
            let signed = format!(
                "the browser profile {} is signed in to an account: delete it to start anew",
                profile.display()
            );
            return Err(io::Error::new(ErrorKind::InvalidData, signed));
        }
        Ok(_) => {}
        Err(_) => {
            fs::create_dir_all(profile.join("Default"))?;
            fs::write(settings, PREFERENCES)?;
        }
    }
    let state = profile.join("Local State");
    let before = fs::read_to_string(&state).ok();
    let after = local_state(before.as_deref(), watch).ok_or_else(|| {
        let changed = format!(
            "the browser profile {} holds another Secure DNS setting: delete it to start anew",
            profile.display()
        );
        io::Error::new(ErrorKind::InvalidData, changed)
    })?;
    if before.as_deref() != Some(after.as_str()) {
        fs::write(state, after)?;
    }
    Ok(())
}

/// Chrome's and Edge's settings for a new profile: WebRTC's UDP only through the proxy, as the flag says; and
/// HTTPS only, a plain page asked for before it is opened, so an exit cannot rewrite a page unseen (section 18). Chrome
/// keeps to it; Edge reads the setting and still opens a plain page.
const PREFERENCES: &str = r#"{"webrtc": {"ip_handling_policy": "disable_non_proxied_udp",
    "multiple_routes_enabled": false, "nonproxied_udp_enabled": false}, "https_only_mode_enabled": true}"#;

/// Chrome's and Edge's Secure DNS, strict, at a port of this program's that refuses every connection: every name the
/// browser would look up itself fails, with no fallback to the system's resolver, so names go only to the proxy.
/// Without it WebRTC's STUN and TURN names went to the system's DNS, and the WebRTC policy alone did not stop it:
/// Chrome still looked up a page's TURN server, and Edge its STUN server too. In the profile's `Local State`, where
/// Chromium keeps it, it does what the flag `--host-resolver-rules=MAP * ~NOTFOUND` did, with no warning bar. The
/// port is the one `secured` watches; this is what precedes it.
const SECURE_DNS: &str = r#""dns_over_https":{"mode":"secure","templates":"https://127.0.0.1:"#;

/// A profile's `Local State` with Secure DNS at port `watch`: written whole for a new profile, put first in one an
/// earlier version made, the port changed in one this program set. `None` if Secure DNS was set to something else
/// since, which this does not undo blind.
#[must_use]
pub fn local_state(before: Option<&str>, watch: u16) -> Option<String> {
    let ours = format!("{SECURE_DNS}{watch}/dns-query\"");
    let Some(before) = before else { return Some(format!("{{{ours}}}}}")) };
    if let Some((head, tail)) = before.split_once(SECURE_DNS) {
        let (port, rest) = tail.split_once("/dns-query\"")?;
        return port.parse::<u16>().is_ok().then(|| format!("{head}{ours}{rest}"));
    }
    if before.contains("\"dns_over_https\"") {
        return None;
    }
    let rest = before.trim_start().strip_prefix('{')?;
    let comma = if rest.trim_start().starts_with('}') { "" } else { "," };
    Some(format!("{{{ours}}}{comma}{rest}"))
}

/// The profile's directory under `data`, one for each browser.
#[must_use]
pub fn profile(kind: Kind, data: &Path) -> PathBuf {
    data.join(match kind {
        Kind::Firefox => "browser-firefox",
        Kind::Chrome => "browser-chrome",
        Kind::Edge => "browser-edge",
    })
}

/// Chrome's and Edge's flags: the proxy; WebRTC's UDP only through the proxy, which has none, so no STUN packet
/// leaves; Cast off, which otherwise connected to a Cast device on the home network around the proxy; Edge's implicit
/// sign-in off, which otherwise signed a new profile in to the Windows user's Microsoft account and turned on syncing
/// its browsing (Chrome ignores the name); and a profile of its own, since a running browser ignores new flags.
/// WebRTC's switch is `webrtc-ip-handling-policy`: under `force-webrtc-ip-handling-policy`, with a STUN server named by
/// address, Chrome and Edge sent STUN around the proxy and Edge showed a page the home's addresses.
#[must_use]
pub fn flags(proxy: SocketAddr, profile: &Path) -> Vec<String> {
    vec![
        format!("--proxy-server=socks5://{proxy}"),
        "--webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--disable-features=MediaRouter,DialMediaRouteProvider,msImplicitSignin".into(),
        format!("--user-data-dir={}", profile.display()),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
    ]
}

/// Firefox's settings: the proxy with names sent through it and no way around it, WebRTC off, the lookups and
/// connections Firefox makes ahead of a click turned off, its own resolver over HTTPS off, so every name goes to the
/// proxy, and HTTPS only. Provisional until Firefox is measured as Chrome and Edge were.
#[must_use]
pub fn user_js(proxy: SocketAddr) -> String {
    let ip = proxy.ip().to_string();
    let port = proxy.port().to_string();
    #[rustfmt::skip]
    let settings: [(&str, &str); 20] = [
        ("network.proxy.type",                          "1"),
        ("network.proxy.socks",                         &ip),
        ("network.proxy.socks_port",                    &port),
        ("network.proxy.socks_version",                 "5"),
        ("network.proxy.socks_remote_dns",              "true"),
        ("network.proxy.socks5_remote_dns",             "true"),
        ("network.proxy.no_proxies_on",                 ""),
        ("network.proxy.failover_direct",               "false"),
        ("network.trr.mode",                            "5"),
        ("media.peerconnection.enabled",                "false"),
        ("network.dns.disablePrefetch",                 "true"),
        ("network.dns.disablePrefetchFromHTTPS",        "true"),
        ("network.prefetch-next",                       "false"),
        ("network.predictor.enabled",                   "false"),
        ("network.http.speculative-parallel-limit",     "0"),
        ("browser.urlbar.speculativeConnect.enabled",   "false"),
        ("browser.places.speculativeConnect.enabled",   "false"),
        ("network.captive-portal-service.enabled",      "false"),
        ("network.connectivity-service.enabled",        "false"),
        ("dom.security.https_only_mode",                "true"),
    ];
    let value = |value: &str| match value.parse::<u32>() {
        Ok(_) => value.to_owned(),
        Err(_) if ["true", "false"].contains(&value) => value.to_owned(),
        Err(_) => format!("\"{value}\""),
    };
    let mut text = String::new();
    for (name, set) in settings {
        let _ = writeln!(text, "user_pref(\"{name}\", {});", value(set));
    }
    text
}

/// Where `kind` installs itself on this kind of computer.
fn places(kind: Kind) -> Vec<PathBuf> {
    if cfg!(windows) {
        let roots = ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"].map(std::env::var_os);
        let under = match kind {
            Kind::Firefox => r"Mozilla Firefox\firefox.exe",
            Kind::Chrome => r"Google\Chrome\Application\chrome.exe",
            Kind::Edge => r"Microsoft\Edge\Application\msedge.exe",
        };
        roots.into_iter().flatten().map(|root| PathBuf::from(root).join(under)).collect()
    } else if cfg!(target_os = "macos") {
        vec![PathBuf::from(match kind {
            Kind::Firefox => "/Applications/Firefox.app/Contents/MacOS/firefox",
            Kind::Chrome => "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            Kind::Edge => "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        })]
    } else {
        let names: &[&str] = match kind {
            Kind::Firefox => &["firefox"],
            Kind::Chrome => &["google-chrome", "chromium", "chromium-browser"],
            Kind::Edge => &["microsoft-edge"],
        };
        let path = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&path).flat_map(|dir| names.iter().map(move |name| dir.join(name))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 9055);

    #[test]
    fn chrome_and_edge_take_the_measured_flags_and_a_profile_of_their_own() {
        let profile = profile(Kind::Edge, Path::new("data"));
        let flags = flags(PROXY, &profile);
        assert_eq!(flags[0], "--proxy-server=socks5://127.0.0.1:9055");
        assert_eq!(flags[1], "--webrtc-ip-handling-policy=disable_non_proxied_udp");
        assert_eq!(flags[2], "--disable-features=MediaRouter,DialMediaRouteProvider,msImplicitSignin");
        assert_eq!(flags[3], format!("--user-data-dir={}", Path::new("data").join("browser-edge").display()));
        assert!(!flags.iter().any(|flag| flag.contains("host-resolver-rules")), "the flag Chrome warns of");
    }

    #[test]
    fn secure_dns_is_written_into_a_new_profile_put_first_in_an_old_one_and_moved_to_the_new_port() {
        let set = r#"{"dns_over_https":{"mode":"secure","templates":"https://127.0.0.1:9/dns-query"}}"#;
        assert_eq!(local_state(None, 9).as_deref(), Some(set));
        assert_eq!(local_state(Some("{}"), 9).as_deref(), Some(set));
        let old = r#"{"browser":{"enabled_labs_experiments":[]},"os_crypt":{"encrypted_key":"x"}}"#;
        let new = local_state(Some(old), 9).unwrap();
        assert_eq!(new, format!("{}{}", &set[..set.len() - 1], &format!(",{}", &old[1..])));
        assert_eq!(local_state(Some(&new), 9).as_deref(), Some(new.as_str()));
        assert_eq!(local_state(Some(&new), 18569), Some(new.replace(":9/", ":18569/")));
        let changed = r#"{"dns_over_https":{"mode":"automatic","templates":""},"os_crypt":{}}"#;
        assert_eq!(local_state(Some(changed), 9), None);
        assert_eq!(local_state(Some("not a state"), 9), None);
    }

    /// A program that runs `seconds` and does nothing, standing in for a browser.
    fn stand_in(seconds: u32) -> Child {
        let mut command = if cfg!(windows) {
            let mut command = Command::new("ping");
            command.args(["-n", &(seconds + 1).to_string(), "127.0.0.1"]);
            command
        } else {
            let mut command = Command::new("sleep");
            command.arg(seconds.to_string());
            command
        };
        command.stdout(std::process::Stdio::null()).spawn().unwrap()
    }

    #[test]
    fn a_browser_that_asks_its_secure_dns_server_passes_and_one_that_never_does_or_ends_does_not() {
        let watch = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let at = watch.local_addr().unwrap();
        let mut asking = stand_in(30);
        thread::spawn(move || std::net::TcpStream::connect(at));
        assert!(secured(&watch, &mut asking, Duration::from_secs(10)).is_ok());
        assert!(asking.try_wait().unwrap().is_none());
        asking.kill().unwrap();
        let mut silent = stand_in(30);
        assert!(secured(&watch, &mut silent, Duration::from_millis(500)).is_err());
        silent.kill().unwrap();
        let mut ended = stand_in(0);
        assert!(secured(&watch, &mut ended, Duration::from_secs(10)).is_err());
    }

    #[test]
    fn firefox_is_pointed_at_the_proxy_with_names_through_it_and_webrtc_off() {
        let settings = user_js(PROXY);
        for line in [
            "user_pref(\"network.proxy.type\", 1);",
            "user_pref(\"network.proxy.socks\", \"127.0.0.1\");",
            "user_pref(\"network.proxy.socks_port\", 9055);",
            "user_pref(\"network.proxy.socks_remote_dns\", true);",
            "user_pref(\"network.proxy.no_proxies_on\", \"\");",
            "user_pref(\"media.peerconnection.enabled\", false);",
            "user_pref(\"network.trr.mode\", 5);",
            "user_pref(\"dom.security.https_only_mode\", true);",
        ] {
            assert!(settings.lines().any(|set| set == line), "{line}");
        }
        assert_eq!(settings.lines().count(), 20);
    }

    #[test]
    fn each_browser_has_a_place_to_look_on_this_computer() {
        for kind in [Kind::Firefox, Kind::Chrome, Kind::Edge] {
            assert_ne!(places(kind), Vec::<PathBuf>::new());
        }
    }
}
