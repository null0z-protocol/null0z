//! What NLZ Router offers other programs (`docs/network.md`, section 18): opening a browser already pointed at it,
//! which the program `nlz-router --browser` and the desktop app share; and reading what a program asks the proxy, which
//! the fuzz targets reach.

pub mod browser;
pub mod socks;
