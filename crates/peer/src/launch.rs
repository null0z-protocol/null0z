//! The launch guards (`docs/network.md`, section 14): until `END` a client's first hop is drawn from this list
//! alone, an operator evenly and then one of its relays, and if none of those answers the client stops rather than
//! try another relay. The list is compiled into the release, so the release's signatures under ML-DSA-87 and
//! SLH-DSA stand behind it. The public test network's holds the project's servers; other builds hold none, and
//! have no launch rule.

/// The launch guards: each relay's operator and its name. One operator's relays are one family (`kin`), never two
/// hops of a path. The public test network's servers are listed as operators of their own, so a path can be made
/// of them; all are the project's, and the labels are for the draw alone: nothing may count them as independent
/// operators (a share cap, a claim of so many operators).
#[rustfmt::skip]
pub const GUARDS: &[(&str, [u8; 32])] = if cfg!(feature = "public-test-network") { &[
    ("server 1", named("9d8623d35a3aed44bb54378f34a5e84fc16ceae79493b3d0ecbbbc8ab75769e3")),
    ("server 2", named("1f054ba6578664a6ce990f6e838b4fa08568ead6eefc97f11ed18c2242070029")),
    ("server 3", named("9488cda017da1892e635a222aae5f7530e86e25dd82743f212171dcac37b4c79")),
    ("node 5",   named("4f9c5781722c45e78e262e0c6703febddae3d34f8b07ec9fa99df93cd1c6357b")),
] } else { &[] };

/// When the launch guards end: 2027-12-14 00:00 UTC, in seconds since 1970.
pub const END: u64 = 1_828_742_400;

/// Whether the launch rule holds at `now`, in seconds since 1970.
#[must_use]
pub fn on(now: u64) -> bool {
    !GUARDS.is_empty() && now < END
}

/// Whether `name` is a launch guard's.
#[must_use]
pub fn listed(name: &[u8; 32]) -> bool {
    GUARDS.iter().any(|(_, guard)| guard == name)
}

/// Whether `a` and `b` are two launch guards of one operator: one party would see both ends of a path holding both.
#[must_use]
pub fn kin(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let operator = |name: &[u8; 32]| GUARDS.iter().find(|(_, guard)| guard == name).map(|(operator, _)| *operator);
    operator(a).is_some() && operator(a) == operator(b)
}

/// The launch guard `lot` draws among `names`: one of the operators listed among them, evenly, then one of its
/// relays among them; none if no name is listed. Drawing the operator first keeps one operator with many relays
/// from holding most clients' first hops.
#[must_use]
pub fn drawn(names: &[[u8; 32]], lot: u64) -> Option<[u8; 32]> {
    let listed: Vec<(&str, [u8; 32])> = GUARDS.iter().filter(|(_, name)| names.contains(name)).copied().collect();
    let mut operators: Vec<&str> = listed.iter().map(|(operator, _)| *operator).collect();
    operators.sort_unstable();
    operators.dedup();
    let count = operators.len() as u64;
    let operator = *operators.get(usize::try_from(lot.checked_rem(count)?).ok()?)?;
    let relays: Vec<[u8; 32]> = listed.iter().filter(|(of, _)| *of == operator).map(|(_, name)| *name).collect();
    relays.get(usize::try_from((lot / count) % relays.len() as u64).ok()?).copied()
}

/// A name from its 64 hex digits, at compile time.
const fn named(hex: &str) -> [u8; 32] {
    let digits = hex.as_bytes();
    assert!(digits.len() == 64, "a name is 64 hex digits");
    let mut name = [0; 32];
    let mut at = 0;
    while at < 32 {
        name[at] = (digit(digits[2 * at]) << 4) | digit(digits[2 * at + 1]);
        at += 1;
    }
    name
}

/// A hex digit's value; anything else stops the build.
const fn digit(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("not a hex digit"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_read_from_hex() {
        let name = named("9d8623d35a3aed44bb54378f34a5e84fc16ceae79493b3d0ecbbbc8ab75769e3");
        assert_eq!((name[0], name[1], name[31]), (0x9d, 0x86, 0xe3));
    }

    #[test]
    fn nothing_is_drawn_from_names_not_listed() {
        assert_eq!(drawn(&[[7; 32]], 5), None);
        assert_eq!(drawn(&[], 0), None);
    }

    #[test]
    fn only_one_operators_relays_are_kin() {
        assert!(!kin(&[7; 32], &[7; 32]), "a relay not listed has no operator");
        for (operator, name) in GUARDS {
            for (other, next) in GUARDS {
                assert_eq!(kin(name, next), operator == other);
            }
        }
    }

    #[test]
    fn the_rule_ends_at_the_years_end() {
        assert!(!on(END));
        assert_eq!(on(END - 1), !GUARDS.is_empty());
    }

    #[test]
    fn every_listed_relay_is_drawn_and_only_from_those_given() {
        let names: Vec<[u8; 32]> = GUARDS.iter().map(|(_, name)| *name).chain([[7; 32]]).collect();
        let drawn: Vec<[u8; 32]> = (0..64).filter_map(|lot| drawn(&names, lot)).collect();
        assert_eq!(drawn.len(), if GUARDS.is_empty() { 0 } else { 64 });
        for (_, name) in GUARDS {
            assert!(drawn.contains(name));
        }
        assert!(drawn.iter().all(listed));
    }
}
