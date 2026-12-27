//! `wallet serve` as the app runs it: when its input closes it ends at once, a following under way or not
//! (`src/serve.rs`).

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn serve_ends_within_three_seconds_of_its_input_closing_while_a_node_never_answers() {
    let folder = std::env::temp_dir().join(format!("coin-serve-end-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    // A node that takes the link and never says a word: a following waits on it for up to a minute.
    let node = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = node.local_addr().unwrap();
    let held = std::thread::spawn(move || (0..4).filter_map(|_| node.accept().ok()).collect::<Vec<_>>());
    let mut serve = Command::new(env!("CARGO_BIN_EXE_wallet"))
        .args(["serve", &folder.join("store").to_string_lossy(), &at.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = serve.stdin.take().unwrap();
    input.write_all(b"{\"id\":1,\"call\":\"new\",\"passphrase\":\"one\"}\n").unwrap();
    // Its answer, then a second for the following to reach the node, which never answers it.
    // The following may tell its state first.
    let mut lines = BufReader::new(serve.stdout.take().unwrap()).lines().map(Result::unwrap);
    let answer = lines.find(|line| line.starts_with(r#"{"id":1,"#)).unwrap();
    assert!(answer.starts_with(r#"{"id":1,"ok""#), "{answer}");
    drop(lines);
    std::thread::sleep(Duration::from_secs(1));
    let closed = Instant::now();
    drop(input);
    let ended = loop {
        if let Some(status) = serve.try_wait().unwrap() {
            break status;
        }
        if closed.elapsed() > Duration::from_secs(10) {
            serve.kill().unwrap();
            panic!("still running 10 s after its input closed");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let took = closed.elapsed();
    assert!(ended.success() && took < Duration::from_secs(3), "{ended} after {took:?}");
    drop(held);
    std::fs::remove_dir_all(&folder).unwrap();
}
