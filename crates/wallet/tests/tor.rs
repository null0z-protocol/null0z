//! `wallet --tor` as a person runs it: a payment channel's link to its relay goes by the proxy or not at all
//! (`src/main.rs`, `reach`).

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Runs `relay-open`, which needs no words and links to the relay first, by the proxy at `proxy`: it must fail,
/// and within 20 seconds, as no relay ever answers it here.
fn open(proxy: SocketAddr, relay: SocketAddr) {
    let mut wallet = Command::new(env!("CARGO_BIN_EXE_wallet"))
        .args(["--tor", &proxy.to_string(), "relay-open", &relay.to_string(), "no channel file"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let begun = Instant::now();
    let ended = loop {
        if let Some(status) = wallet.try_wait().unwrap() {
            break status;
        }
        if begun.elapsed() > Duration::from_secs(20) {
            wallet.kill().unwrap();
            panic!("still running after 20 s: it waits on a link it should not have");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!ended.success());
}

/// A relay that no one should reach, and its address.
fn relay() -> (TcpListener, SocketAddr) {
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    relay.set_nonblocking(true).unwrap();
    let at = relay.local_addr().unwrap();
    (relay, at)
}

/// Whether no connection ever came to `relay`: one made and closed again still waits to be taken.
fn unseen(relay: &TcpListener) -> bool {
    relay.accept().is_err_and(|why| why.kind() == ErrorKind::WouldBlock)
}

#[test]
fn a_channels_relay_is_asked_of_the_proxy_and_never_linked_to_directly() {
    let (relay, to) = relay();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = proxy.local_addr().unwrap();
    let (tell, told) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = proxy.accept().unwrap();
        stream.read_exact(&mut [0; 3]).unwrap();
        stream.write_all(&[5, 0]).unwrap();
        // Version, connect, nothing, a name follows, its length; then the name and the port. Then it hangs up.
        let mut head = [0; 5];
        stream.read_exact(&mut head).unwrap();
        let mut name = vec![0; usize::from(head[4]) + 2];
        stream.read_exact(&mut name).unwrap();
        tell.send(name).unwrap();
    });
    open(at, to);
    let asked = told.recv_timeout(Duration::from_secs(1)).expect("the proxy was asked for the relay");
    assert_eq!(asked, [b"127.0.0.1", &to.port().to_be_bytes()[..]].concat());
    assert!(unseen(&relay));
}

#[test]
fn with_the_proxy_down_a_channels_command_fails_and_links_to_no_relay() {
    let (relay, to) = relay();
    // A port that was free a moment ago, with no one at it.
    let down = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    open(down, to);
    assert!(unseen(&relay));
}
