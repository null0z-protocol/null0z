//! The machine as a process, for the test that starts one.

fn main() -> std::io::Result<()> {
    calls::apart::serves(std::io::stdin().lock(), std::io::stdout().lock())
}
