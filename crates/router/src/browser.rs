//! Opens a browser already pointed at NLZ Router (`docs/network.md`, section 18), for people who cannot set a
//! SOCKS5 proxy by hand: their own Chrome, else Edge, else Firefox, in a profile of its own under the router's data
//! directory, so their usual profile is untouched and nothing set here reaches it. Firefox comes last while its
//! settings are not yet measured, so the one-click path uses only the settings that were. Firefox takes its settings
//! from the profile's `user.js`, Chrome and Edge from flags and the profile's preferences. Each set closes the leaks
//! section 18 names, names looked up outside the proxy and WebRTC's packets sent around it, and asks for HTTPS
//! only.

use std::fmt::Write;
use std::fs;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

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
/// # Errors
/// If there is no Chrome, Edge or Firefox, the profile cannot be written, or the browser does not start.
pub fn open(proxy: SocketAddr, data: &Path, page: &str) -> io::Result<(Browser, Child)> {
    let browser = found().ok_or_else(|| io::Error::new(ErrorKind::NotFound, "no Chrome, Edge or Firefox was found"))?;
    let child = launch(&browser, proxy, data, page)?;
    Ok((browser, child))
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

/// Starts `browser` pointed at `proxy`, in its profile under `data`, on `page`.
///
/// # Errors
/// If the profile cannot be written or the browser does not start.
pub fn launch(browser: &Browser, proxy: SocketAddr, data: &Path, page: &str) -> io::Result<Child> {
    let profile = profile(browser.kind, data);
    fs::create_dir_all(&profile)?;
    let mut command = Command::new(&browser.program);
    if browser.kind == Kind::Firefox {
        fs::write(profile.join("user.js"), user_js(proxy))?;
        command.arg("-profile").arg(&profile).args(["-no-remote", "-new-instance"]);
    } else {
        // WebRTC's policy again in the profile's own settings, in case a browser stops taking it as a flag. Written
        // only into a profile not yet made: a browser keeps what it finds there and adds its own.
        let settings = profile.join("Default").join("Preferences");
        if !settings.exists() {
            fs::create_dir_all(profile.join("Default"))?;
            fs::write(settings, PREFERENCES)?;
        }
        command.args(flags(proxy, &profile));
    }
    // The browser's own messages are its, not the router's: they go to a file beside its profile, not the window.
    let log = fs::File::create(data.join("browser.log"))?;
    command.arg(page).stdout(log.try_clone()?).stderr(log).spawn()
}

/// Chrome's and Edge's settings for a new profile: WebRTC's UDP only through the proxy, as the flag says; and
/// HTTPS only, a plain page asked for before it is opened, so an exit cannot rewrite a page unseen (section 18). Chrome
/// keeps to it; Edge reads the setting and still opens a plain page.
const PREFERENCES: &str = r#"{"webrtc": {"ip_handling_policy": "disable_non_proxied_udp",
    "multiple_routes_enabled": false, "nonproxied_udp_enabled": false}, "https_only_mode_enabled": true}"#;

/// The profile's directory under `data`, one for each browser.
#[must_use]
pub fn profile(kind: Kind, data: &Path) -> PathBuf {
    data.join(match kind {
        Kind::Firefox => "browser-firefox",
        Kind::Chrome => "browser-chrome",
        Kind::Edge => "browser-edge",
    })
}

/// Chrome's and Edge's flags: the proxy; every name the browser would look up itself made to fail, so names go
/// only to the proxy (without it STUN's names went to the system's DNS); WebRTC's UDP only through the proxy, which
/// has none, so no STUN packet leaves; and a profile of its own, since a running browser ignores new flags. WebRTC's
/// switch is `webrtc-ip-handling-policy`: under `force-webrtc-ip-handling-policy`, measured 2026-12-14 on a STUN
/// server named by address, Chrome and Edge sent STUN around the proxy and Edge showed a page the home's addresses.
#[must_use]
pub fn flags(proxy: SocketAddr, profile: &Path) -> Vec<String> {
    vec![
        format!("--proxy-server=socks5://{proxy}"),
        format!("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {}", proxy.ip()),
        "--webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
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
        assert_eq!(flags[1], "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1");
        assert_eq!(flags[2], "--webrtc-ip-handling-policy=disable_non_proxied_udp");
        assert_eq!(flags[3], format!("--user-data-dir={}", Path::new("data").join("browser-edge").display()));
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
