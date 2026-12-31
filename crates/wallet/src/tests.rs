//! The wallet's tests: spends proven and checked, stores sealed and read back, chains followed.

use super::*;
use crate::fees::{PROVEN, TOGETHER, together};
use crate::ledger::{FULL, SEEN};
use crate::node::STATE;
use crate::relays::{again, grouped, untaken, went};
#[cfg(feature = "test-network")]
use crate::spending::LAST;
use crate::spending::denominated;
use crate::trade::{self, Trade};
use hash::{Tag, hash};
use keys::TAddr;
use note::Lock;
use peer::{Message, Notice};
use state::Block;
use std::collections::HashSet;
use std::io::Error;
use std::net::TcpStream;
use std::sync::Arc;

mod deed;

#[test]
fn a_second_asking_shares_no_link_with_the_first_and_gives_no_relay_both_ends() {
    let notice = |i: u8| Notice {
        key: Box::new([i; peer::AM_KEY]),
        bond: [i; 64],
        place: std::net::SocketAddr::from(([10, i, 0, 1], 1)),
        route: [i; route::KEY],
        time: 0,
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    let name = |notice: &Notice| keys::node_name(&notice.key);
    for count in 3..=6_u8 {
        let others: Vec<Notice> = (1..=count).map(notice).collect();
        for (a, b, lot) in (0..usize::from(count))
            .flat_map(|a| (0..usize::from(count)).map(move |b| (a, b)))
            .filter(|(a, b)| a != b)
            .flat_map(|(a, b)| (0..5_u8).map(move |lot| (a, b, lot)))
        {
            let (stalled, last) = (name(&others[a]), name(&others[b]));
            let were: [&[route::Name]; 3] = [&[stalled], &[last], &[]];
            let [middle, end] =
                again(&others, &[], stalled, were, &[lot; 32], &[!lot; 32]).expect("three others suffice");
            let (middle, end) = (name(&middle), name(&end));
            assert!(middle != stalled && middle != last && end != stalled && end != middle);
        }
    }
    // A relay in the stalled middle's part of the network, and one in the stalled last's, are kept off the places
    // where they would join the two ends: the first is never last, the second never the middle.
    let (mut kin, mut near) = (notice(5), notice(6));
    kin.place = std::net::SocketAddr::from(([10, 1, 9, 9], 1));
    near.place = std::net::SocketAddr::from(([10, 2, 9, 9], 1));
    let others = [notice(1), notice(2), notice(3), notice(4), kin, near];
    let (kin, near) = (name(&others[4]), name(&others[5]));
    for lot in 0..20_u8 {
        let were: [&[route::Name]; 3] = [&[name(&others[0])], &[name(&others[1])], &[]];
        let [middle, end] = again(&others, &[], were[0][0], were, &[lot; 32], &[!lot; 32]).unwrap();
        assert!(![name(&others[0]), name(&others[1]), kin, near].contains(&name(&middle)));
        assert!(![name(&others[0]), kin].contains(&name(&end)));
    }
    // On a link that asked by two paths each relay keeps the place it had, whichever stalls, and one that lacked a block
    // is no last either.
    let (four, [a, b, c, d]) = (&others[..4], [0, 1, 2, 3].map(|i| name(&others[i])));
    for lot in 0..20_u8 {
        let drawn = |lacking: &[route::Name]| {
            again(four, &[], c, [&[a, c], &[b, d], lacking], &[lot; 32], &[!lot; 32]).unwrap().map(|on| name(&on))
        };
        assert!([[a, b], [a, d]].contains(&drawn(&[])));
        assert_eq!(drawn(&[b]), [a, d]);
    }
    // With two others there is none: the only pair is the stalled one.
    let two = [notice(1), notice(2)];
    assert!(again(&two, &[], name(&two[0]), [&[name(&two[0])], &[name(&two[1])], &[]], &[0; 32], &[0; 32]).is_none());
}

#[test]
fn no_owner_holds_two_places_of_a_path() {
    let notice = |i: u8| Notice {
        key: Box::new([i; peer::AM_KEY]),
        bond: [i; 64],
        place: std::net::SocketAddr::from(([10, i, 0, 1], 1)),
        route: [i; route::KEY],
        time: 0,
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    let name = |notice: &Notice| keys::node_name(&notice.key);
    // Relays 1, 2 and 3 are one owner's, each in a part of the network of its own.
    let notices: Vec<Notice> = (1..=6).map(notice).collect();
    let owners = [7, 7, 7, 4, 5, 6].map(|owner| [owner; keys::T_ADDR]);
    let registered: Vec<_> = notices.iter().zip(owners).map(|(notice, owner)| (name(notice), owner, 1)).collect();
    let ones =
        |path: &[Notice]| path.iter().filter(|notice| owners[usize::from(notice.key[0]) - 1] == owners[0]).count();
    for lot in 0..64_u8 {
        let path = first(notices.clone(), &[], &registered, 10 * money::WEEK, &[lot; 32]);
        assert_eq!((path.len(), ones(&path) <= 1), (3, true));
        let (stalled, last) = (name(&notices[3]), name(&notices[4]));
        let both = again(&notices, &registered, stalled, [&[stalled], &[last], &[]], &[lot; 32], &[!lot; 32]).unwrap();
        assert!(ones(&both) <= 1, "nor both ends of a second asking");
    }
}

#[test]
fn a_wallet_keeps_three_first_relays_apart_goes_by_them_in_turn_and_never_draws_a_fourth() {
    let notice = |i: u8| Notice {
        key: Box::new([i; peer::AM_KEY]),
        bond: [i; 64],
        place: std::net::SocketAddr::from(([10, i, 0, 1], 1)),
        route: [i; route::KEY],
        time: 0,
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    let name = |notice: &Notice| keys::node_name(&notice.key);
    let notices: Vec<Notice> = (1..=6).map(notice).collect();
    let registered: Vec<_> = notices.iter().map(|notice| (name(notice), [notice.key[0]; keys::T_ADDR], 1)).collect();
    let (height, now, day) = (10 * money::WEEK, 2_000_000_000, 86_400);
    let held = kept_firsts(vec![], &notices, &registered, height, now, &[1; 32]);
    let names: Vec<[u8; 32]> = held.iter().map(|(name, _)| *name).collect();
    assert_eq!((names.len(), names.iter().collect::<HashSet<_>>().len()), (KEPT, KEPT));
    assert!(held.iter().all(|(_, drawn)| *drawn <= now && *drawn > now - TERM / 10), "moved back, a tenth at most");
    assert_eq!(
        kept_firsts(held.clone(), &notices, &registered, height, now + day, &[2; 32]),
        held,
        "kept as they were"
    );
    // Every path goes by the first kept, and by the next only when the first has no notice; with none, by none.
    for lot in 0..16_u8 {
        let path = first(notices.clone(), &names, &registered, height, &[lot; 32]);
        assert_eq!((path.len(), name(&path[0])), (3, names[0]));
    }
    let without = |gone: &[[u8; 32]]| notices.iter().filter(|n| !gone.contains(&name(n))).cloned().collect::<Vec<_>>();
    assert_eq!(name(&first(without(&names[..1]), &names, &registered, height, &[0; 32])[0]), names[1]);
    assert!(first(without(&names), &names, &registered, height, &[0; 32]).is_empty(), "no fourth is drawn");
    // Down is no reason to drop one; its term's end, or the chain no longer registering it, is.
    assert_eq!(kept_firsts(held.clone(), &without(&names[..1]), &registered, height, now + day, &[2; 32]), held);
    let unregistered: Vec<_> = registered.iter().filter(|(of, ..)| *of != names[0]).copied().collect();
    let after = kept_firsts(held.clone(), &notices, &unregistered, height, now + day, &[2; 32]);
    assert_eq!((after.len(), after[..2] == held[1..]), (KEPT, true));
    assert!(!after.iter().any(|(name, _)| *name == names[0]));
    // A kept relay that is down keeps its owner's others out of a new draw: relays 1 and 4 are one owner's.
    let mut owned = registered.clone();
    owned[3].1 = owned[0].1;
    let one = vec![(name(&notices[0]), now)];
    for lot in 0..32_u8 {
        let drawn = kept_firsts(one.clone(), &notices[1..], &owned, height, now, &[lot; 32]);
        assert!(drawn.iter().all(|(of, _)| *of != name(&notices[3])), "one owner's relays are one first");
    }
    // One beside them is of another owner and another part of the network, whether they have a notice or not.
    let (of, near) = (|at: usize| name(&notices[at]), notice(7));
    let near = Notice { place: std::net::SocketAddr::from(([10, 2, 7, 1], 1)), ..near };
    owned.push((name(&near), [7; keys::T_ADDR], 1));
    let stand = [&notices[1..], std::slice::from_ref(&near)].concat();
    for lot in 0..32_u8 {
        let beside = another(&[of(0), of(1)], &stand, &owned, height, &[lot; 32]).unwrap();
        assert!([of(2), of(4), of(5)].contains(&name(&beside)), "not 1 or 2, 4 of 1's owner, or 7 beside 2");
        assert_eq!(another(&[of(0), of(1)], &stand, &owned, height, &[lot; 32]), Some(beside), "one lot draws one");
    }
    assert!(another(&[of(0), of(1), of(2), of(4), of(5)], &stand, &owned, height, &[0; 32]).is_none());
    let ended = kept_firsts(held, &notices, &registered, height, now + TERM, &[2; 32]);
    assert!(ended.iter().all(|(_, drawn)| *drawn > now + TERM - TERM / 10), "at their term's end, drawn anew");
}

/// A relay signs its own key for packets, so it may give one that is none. The next kept relay is gone by meanwhile and
/// no other drawn: a relay could otherwise make a wallet draw anew.
#[test]
fn a_first_relay_with_no_key_for_packets_is_passed_over_stays_kept_and_is_gone_by_again() {
    let notice = |i: u8, route: [u8; route::KEY]| {
        let identity = keys::Identity::new([i; 32]);
        let mut notice = Notice {
            key: Box::new(*identity.key()),
            bond: [i; 64],
            place: std::net::SocketAddr::from(([10, i, 0, 1], 1)),
            route,
            time: 0,
            signature: Box::new([0; peer::AM_SIGNATURE]),
        };
        *notice.signature = identity.notice(&notice.signed(), [i; 32]);
        notice
    };
    let name = |notice: &Notice| keys::node_name(&notice.key);
    let notices: Vec<Notice> = (1..=5).map(|i| notice(i, route::Keys::new([i; 64], [i; 32]).public())).collect();
    let owner = |notice: &Notice| [notice.bond[0]; keys::T_ADDR];
    let mut bonds = 5u64.to_le_bytes().to_vec();
    for relay in &notices {
        // The entry as the state is saved: no flag, no check's top, six numbers, no name before, no cut and what its
        // two returns are made with.
        bonds.extend([&relay.bond[..], &name(relay), &owner(relay), &[0], &[0; 32 + 6 * 8 + 8 + 1 + 6 * 64]].concat());
    }
    let bonds = coinbase::Bonds::decode(&mut &bonds[..]).unwrap();
    let registered: Vec<_> = notices.iter().map(|relay| (name(relay), owner(relay), 1)).collect();
    let (height, now) = (10 * money::WEEK, 2_000_000_000);
    let stand = |notices: &[Notice]| backed(notices.to_vec(), &bonds);
    let held = kept_firsts(vec![], &stand(&notices), &registered, height, now, &[1; 32]);
    let names: Vec<[u8; 32]> = held.iter().map(|(name, _)| *name).collect();
    let begins = |notices: &[Notice]| name(&first(stand(notices), &names, &registered, height, &[2; 32])[0]);
    let mut spoiled = notices.clone();
    let at = notices.iter().position(|notice| name(notice) == names[0]).unwrap();
    spoiled[at] = notice(notices[at].bond[0], [0xff; route::KEY]);
    assert_eq!((stand(&notices).len(), stand(&spoiled).len()), (5, 4));
    assert_eq!((begins(&notices), begins(&spoiled)), (names[0], names[1]));
    let after = kept_firsts(held.clone(), &stand(&spoiled), &registered, height, now + 86_400, &[3; 32]);
    assert_eq!(after, held, "it stays kept and none is drawn in its place");
    let names: Vec<[u8; 32]> = after.iter().map(|(name, _)| *name).collect();
    let again = first(stand(&notices), &names, &registered, height, &[4; 32]);
    assert_eq!(name(&again[0]), names[0], "with a key again it is the first again");
    // Of two notices of one relay the later stands, whichever comes first.
    let mut later = Notice { time: 1, ..notices[0].clone() };
    *later.signature = keys::Identity::new([1; 32]).notice(&later.signed(), [1; 32]);
    let two = [notices[0].clone(), later.clone()];
    assert_eq!((stand(&two), stand(&[later.clone(), two[0].clone()])), (vec![later.clone()], vec![later]));
}

#[test]
fn a_relay_that_leaves_a_third_out_at_each_reading_is_found_at_the_second() {
    let at = 2_000_000_000;
    let notice = |i: u8, time| Notice {
        key: Box::new([i; peer::AM_KEY]),
        bond: [i; 64],
        place: std::net::SocketAddr::from(([10, i, 0, 1], 1)),
        route: [i; route::KEY],
        time,
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    let notices: Vec<Notice> = (1..=9).map(|i| notice(i, at)).collect();
    let name = |notice: &Notice| keys::node_name(&notice.key);
    let since: Vec<_> = notices.iter().map(|notice| (name(notice), [notice.key[0]; keys::T_ADDR], 1)).collect();
    let names = |known: &[([u8; 32], u64)]| known.iter().map(|(name, _)| *name).collect::<Vec<_>>();
    let all = known(vec![], &notices, &since, at);
    // A third is let pass; the next third is held against all nine, and not against the six it named.
    assert_eq!(left_out(&notices[..6], &names(&all)), None);
    let six = known(all, &notices[..6], &since, at + 1);
    assert_eq!((six.len(), left_out(&notices[..4], &names(&six))), (9, Some(5)));
    // One whose bond ended goes at once, and one with no new notice after two weeks, though its old one is said.
    assert_eq!(known(six.clone(), &notices[..6], &since[..8], at + 2).len(), 8);
    assert_eq!(known(six.clone(), &notices[..6], &since, at + KNOWN - 1).len(), 9);
    assert_eq!(known(six.clone(), &notices[..6], &since, at + KNOWN).len(), 0);
    let new: Vec<Notice> = (1..=6).map(|i| notice(i, at + KNOWN)).collect();
    assert_eq!(names(&known(six.clone(), &new, &since, at + KNOWN)), names(&six)[..6]);
    // Older ones named again have none forgotten, and one dated ahead is known no longer for it.
    let old: Vec<Notice> = (1..=9).map(|i| notice(i, 0)).collect();
    assert_eq!(known(six, &old, &since, at + KNOWN - 1).len(), 9);
    let ahead = known(vec![], &[notice(1, u64::MAX)], &since, at);
    assert_eq!(known(ahead, &[], &since, at + KNOWN).len(), 0);
}

#[test]
fn a_first_relay_is_one_aged_on_the_chain_or_among_the_earliest_and_a_group_counts_once() {
    let notice = |i: u8, place: [u8; 4]| Notice {
        key: Box::new([i; peer::AM_KEY]),
        bond: [i; 64],
        place: std::net::SocketAddr::from((place, 1)),
        route: [i; route::KEY],
        time: 0,
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    let named = |notice: &Notice, owner: u8, since: u64| (keys::node_name(&notice.key), [owner; keys::T_ADDR], since);
    let firsts = |notices: &[Notice], registered: &[([u8; 32], TAddr, u64)], height: u64| {
        (0..64_u8)
            .map(|lot| first(notices.to_vec(), &[], registered, height, &[lot; 32]))
            .inspect(|path| assert_eq!(path.len(), 3))
            .map(|path| keys::node_name(&path[0].key))
            .collect::<Vec<_>>()
    };
    let week = money::WEEK;
    // Four relays apart, registered at 10, 10, 11 and 40; at 2 periods past 11, a late one has not aged.
    let notices: Vec<Notice> = (1..=4).map(|i| notice(i, [10, i, 0, 1])).collect();
    let name = |at: usize| keys::node_name(&notices[at].key);
    let mut registered: Vec<_> =
        notices.iter().zip([(1, 10), (2, 10), (3, 11), (4, 40)]).map(|(n, (owner, at))| named(n, owner, at)).collect();
    let drawn = firsts(&notices, &registered, 11 + 2 * week);
    assert!(!drawn.contains(&name(3)), "a relay bonded later is not first before it ages");
    assert!((0..3).all(|at| drawn.contains(&name(at))));
    // Once it has aged it may be.
    assert!(firsts(&notices, &registered, 40 + 2 * week).contains(&name(3)));
    // Before any has aged, the earliest three groups: never the late one, even in an early one's /16 or family.
    assert!(!firsts(&notices, &registered, 41).contains(&name(3)));
    let (near, kin) = (notice(5, [10, 1, 7, 7]), notice(6, [10, 6, 0, 1]));
    registered.extend([named(&near, 9, 40), named(&kin, 1, 40)]);
    let (near_name, kin_name) = (keys::node_name(&near.key), keys::node_name(&kin.key));
    let more = [notices.clone(), vec![near, kin]].concat();
    let early = firsts(&more, &registered, 41);
    assert!(!early.contains(&near_name) && !early.contains(&kin_name));
    // Aged, seven relays in one /16 are one group of four: drawn about a quarter of the time, not seven of
    // eleven.
    let crowd: Vec<Notice> = (20..26).map(|i| notice(i, [10, 3, i, 1])).collect();
    registered.extend(crowd.iter().zip(20..).map(|(notice, owner)| named(notice, owner, 10)));
    let all = [more, crowd.clone()].concat();
    let drawn = firsts(&all, &registered, 40 + 2 * week);
    let of_crowd = drawn.iter().filter(|name| crowd.iter().any(|n| keys::node_name(&n.key) == **name)).count();
    assert!(of_crowd + drawn.iter().filter(|n| **n == name(2)).count() < 32, "the /16 of seven counts once");
    let groups = grouped(&all.iter().collect::<Vec<_>>(), &registered);
    assert_eq!(groups[0], groups[4], "a relay in another's /16 is its group");
    assert_eq!(groups[0], groups[5], "one owner's relays in two /16s are one group");
    assert_ne!(groups[0], groups[1]);
    // A late owner with one relay in the /16 of each of two early groups would join them and make the late one
    // third, the cutoff 40: grouped by registration, it joins nothing, and the cutoff stays 11.
    let late = 40;
    let (x, y) = (notice(30, [10, 1, 9, 9]), notice(31, [10, 2, 9, 9]));
    let notices = [notices.clone(), vec![x.clone(), y.clone()]].concat();
    let mut registered: Vec<_> =
        notices[..4].iter().zip([(1, 10), (2, 10), (3, 11), (4, late)]).map(|(n, (o, at))| named(n, o, at)).collect();
    registered.extend([named(&x, 30, late), named(&y, 30, late)]);
    let drawn = firsts(&notices, &registered, late + 1);
    assert!((0..3).all(|at| drawn.contains(&name(at))));
    assert!(drawn.iter().all(|first| [name(0), name(1), name(2)].contains(first)), "no late relay is first");
}

use note::send;

const SEED: Seed = [5; 32];

#[test]
fn the_fee_is_the_floor_until_blocks_are_half_full_then_doubles_each_eighth() {
    let mut ledger = Ledger::new(Viewer::new(&[0; 32], 0));
    let at = |ledger: &mut Ledger, held: usize| {
        ledger.busy = std::iter::repeat_n(held, SEEN).collect();
        ledger.scale()
    };
    assert_eq!(ledger.scale(), 1, "no block read yet");
    assert_eq!(
        [0, FULL / 2, FULL * 5 / 8, FULL * 3 / 4, FULL, 3 * FULL].map(|held| at(&mut ledger, held)),
        [1, 1, 2, 4, 16, 16]
    );
    // A view read back, or copied to pay by, asks the fee the one it came from shows.
    let kept = Ledger::decode(Viewer::new(&[0; 32], 0), &ledger.encode()).unwrap();
    assert_eq!((kept.scale(), &kept.busy), (16, &ledger.busy));
    ledger.gone = vec![(3, ([1; 64], 0))];
    let copy = ledger.copied().unwrap();
    assert!(copy.scale() == 16 && copy.gone == ledger.gone && copy.encode() == ledger.encode());
}

#[test]
fn a_seed_locked_opens_only_under_its_passphrase() {
    let seed: Seed = [7; 32];
    let text = lock(&seed, "correct horse", [3; 28]).unwrap();
    assert_eq!(unlock(&text, "correct horse").as_deref(), Ok(&seed));
    // Invariant: another passphrase, changed text or cut text gives no seed, and the text does not hold it.
    assert_eq!(unlock(&text, "correct horsf").err(), Some(Unlocked::Passphrase));
    assert_eq!(unlock(&text, "").err(), Some(Unlocked::Passphrase));
    let bent = text.replacen(&text[40..41], if &text[40..41] == "0" { "1" } else { "0" }, 1);
    assert!(bent == text || unlock(&bent, "correct horse").is_err());
    assert_eq!(unlock(&text[..text.len() - 2], "correct horse").err(), Some(Unlocked::NotSealed));
    assert!(!text.contains(&"07".repeat(8)));
    // Fresh randomness gives another text for the same seed and passphrase.
    assert_ne!(lock(&seed, "correct horse", [4; 28]).as_ref(), Some(&text));
    assert_eq!(lock(&seed, "café", [3; 28]), None, "a letter typed as other bytes elsewhere");
    assert_eq!(unlock(&text, " correct horse\r").as_deref(), Ok(&seed), "spaces around it are not part of it");
}

#[test]
fn a_seal_says_why_it_does_not_open_and_one_from_before_its_version_still_opens() {
    let seed: Seed = [7; 32];
    // A seal from before: the salt, the nonce and the seed sealed in the first parameters, this network's checksum.
    let cipher = crate::backup::stretched("one", &[3; 16], (64 * 1024, 3, 1)).unwrap();
    let sealed = aes_gcm::aead::Aead::encrypt(&cipher, &[3; 12].into(), &seed[..]).unwrap();
    let before = crate::text::coded('w', &[&[3; 28][..], &sealed].concat());
    assert_eq!(unlock(&before, "one").as_deref(), Ok(&seed));
    let elsewhere = crate::text::coded_for('w', b"another network", &[&[3; 28][..], &sealed].concat());
    assert_eq!(unlock(&elsewhere, "one").err(), Some(Unlocked::OtherNetwork));
    // A seal's parameters are bound: one changed, or past what a wallet asks, does not open.
    let text = lock(&seed, "one", [3; 28]).unwrap();
    let bytes = crate::text::decoded_for('w', b"", 86, &text).unwrap();
    let sealed_with = |at: usize, value: u8| {
        let mut changed = bytes.clone();
        changed[at] = value;
        crate::text::coded_for('w', b"", &changed)
    };
    assert_eq!(unlock(&sealed_with(0, 2), "one").err(), Some(Unlocked::Unknown), "a newer version");
    assert_eq!(unlock(&sealed_with(4, 0x40), "one").err(), Some(Unlocked::Unknown), "4 GiB of memory");
    assert_eq!(unlock(&sealed_with(5, 4), "one").err(), Some(Unlocked::Passphrase), "four passes, not sealed so");
}

#[test]
fn words_round_trip() {
    let words = words(&SEED);
    assert_eq!(words.split(' ').count(), 24);
    assert_eq!(*seed(&words).unwrap(), SEED);
    assert_eq!(*seed(&format!("  {}\n", words.replace(' ', "   "))).unwrap(), SEED, "spacing does not matter");
}

/// The BIP39 English vector for 32 bytes of 0x7f (trezor/python-mnemonic vectors.json).
#[test]
fn standard_vector() {
    let expected = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage \
                    worth useful legal winner thank year wave sausage worth title";
    assert_eq!(*words(&[0x7f; 32]), expected);
}

#[test]
fn a_wrong_word_is_caught() {
    let words = words(&SEED);
    let mut list: Vec<&str> = words.split(' ').collect();
    list.swap(0, 1);
    assert!(seed(&list.join(" ")).is_none() || list[0] == list[1], "two words swapped breaks the checksum");
    assert!(seed(&words.replacen(list[2], "zzzz", 1)).is_none(), "an unknown word");
    assert!(seed("legal winner").is_none(), "too few words");
}

#[test]
fn scanning_finds_only_our_notes() {
    let ours = keys::addresses(&SEED, [0, 1]);
    let theirs = keys::address(&[6; 32], 0);
    let note =
        |value, rho: u8| Note { value, thing: note::Thing::NONE, rho: [rho; 64], memo: [0; note::MEMO], lock: None };
    let outputs = [
        send(&note(5, 1), &ours[1], [1; 32]),
        send(&note(6, 2), &theirs, [1; 32]),
        send(&note(7, 3), &ours[0], [1; 32]),
    ];
    let found = Viewer::new(&SEED, 2).scan((10u64..).zip(&outputs));
    let summary: Vec<(u64, u32, u64)> = found.iter().map(|o| (o.position, o.address, o.note.value)).collect();
    assert_eq!(summary, [(10, 1, 5), (12, 0, 7)]);
    assert_eq!(found[0].nullifier, note::nullifier(&found[0].note, &keys::nk(&SEED), &found[0].r));
}

/// More outputs than one thread tries, a few of them the wallet's: each has its own notes, in the outputs' order.
#[test]
fn many_outputs_tried_at_once_are_found_as_one_after_the_other() {
    let (ours, theirs) = (keys::address(&SEED, 0), keys::address(&[6; 32], 0));
    let all = 0..101_u8;
    assert!(all.len() > 3 * SHARE);
    let mine = |at: u8| at.is_multiple_of(31);
    let outputs: Vec<Output> = all
        .clone()
        .map(|at| {
            let (value, rho) = (u64::from(at) + 1, [at; 64]);
            let note = Note { value, thing: note::Thing::NONE, rho, memo: [0; note::MEMO], lock: None };
            send(&note, if mine(at) { &ours } else { &theirs }, [1; 32])
        })
        .collect();
    let found = Viewer::new(&SEED, 1).each(&outputs.iter().collect::<Vec<_>>());
    let values: Vec<Vec<u64>> = found.iter().map(|of| of.iter().map(|coin| coin.note.value).collect()).collect();
    let right = all.map(|at| if mine(at) { vec![u64::from(at) + 1] } else { vec![] });
    assert_eq!(values, right.collect::<Vec<_>>());
}

#[test]
fn a_disclosure_opens_one_payment_and_no_other() {
    let to = keys::addresses(&SEED, [0, 1]);
    let note =
        |value, rho: u8, lock| Note { value, thing: note::Thing::NONE, rho: [rho; 64], memo: [0; note::MEMO], lock };
    let lock = note::Lock { hash: [1; 32], height: 9, refund: [2; 64], with: note::LockHash::Sha256 };
    let outputs = [
        send(&note(5, 1, None), &to[1], [1; 32]),
        send(&note(5, 2, None), &to[1], [1; 32]),
        send(&note(7, 3, Some(Terms::Swap(lock))), &to[0], [1; 32]),
    ];
    let found = Viewer::new(&SEED, 2).scan((10u64..).zip(&outputs));
    let shown = Disclosure::of(&SEED, &found[0]).unwrap();
    assert_eq!((shown.position, shown.value, shown.owner, shown.rho), (10, 5, to[1].owner, [1; 64]));
    assert_eq!(shown.cm(), outputs[0].cm);
    assert_ne!(shown.cm(), outputs[1].cm, "the same amount to the same address is another payment");
    assert!(Disclosure::of(&SEED, &found[2]).is_none(), "a locked note is not disclosed");
    // A changed amount or address opens nothing, and neither does a thing the note does not hold.
    assert_ne!(Disclosure { value: 6, ..shown.clone() }.cm(), outputs[0].cm);
    assert_ne!(Disclosure { thing: note::Thing { amount: 1, asset: [0; 64] }, ..shown.clone() }.cm(), outputs[0].cm);
    assert_ne!(Disclosure { owner: to[0].owner, ..shown.clone() }.cm(), outputs[0].cm);
    let text = shown.text();
    assert_eq!(text.len(), 1 + 2 * (24 + 4 * 64 + 4));
    assert!(Disclosure::parse(&text) == Some(shown));
    assert!(Disclosure::parse(&text.replacen('0', "1", 1)).is_none(), "a wrong digit");
    assert!(Disclosure::parse(&text.replacen('d', "t", 1)).is_none(), "another kind of text");
}

#[test]
fn a_report_discloses_the_plain_notes_of_its_period() {
    let to = keys::address(&SEED, 0);
    let note = |value: u8, lock| Note {
        value: value.into(),
        thing: note::Thing::NONE,
        rho: [value; 64],
        memo: [0; note::MEMO],
        lock,
    };
    let lock = Lock { hash: [1; 32], height: 9, refund: [2; 64], with: LockHash::Sha256 };
    let notes = [note(1, None), note(2, None), note(3, Some(Terms::Swap(lock))), note(4, None), note(5, None)];
    let outputs = notes.map(|note| send(&note, &to, [1; 32]));
    let found = Viewer::new(&SEED, 1).scan((10u64..).zip(&outputs));
    let report = report(&SEED, &found, &(11..14));
    let shown: Vec<Disclosure> = report.lines().map(|line| Disclosure::parse(line).unwrap()).collect();
    let summary: Vec<(u64, u64)> = shown.iter().map(|d| (d.position, d.value)).collect();
    assert_eq!(summary, [(11, 2), (13, 4)], "the period's notes, but for the locked one");
    assert_eq!(shown[1].cm(), outputs[3].cm);
}

#[test]
fn a_node_named_must_show_it_is_that_node() {
    // The name given with a node's place is checked against the signature it sends first.
    let (right, wrong) = (keys::Identity::new([1; 32]), keys::Identity::new([2; 32]));
    let name = keys::node_name(right.key());
    for (identity, holds) in [(right, true), (wrong, false)] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let node = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let (mut seal, _open) = link::accept(&mut stream, std::array::from_fn(|_| 3)).unwrap();
            let signature = identity.sign(seal.name(), [4; 32]);
            let am = Message::Am(Box::new(*identity.key()), Box::new(signature), peer::PROTOCOL);
            seal.send(&mut stream, &am.encode()).unwrap();
        });
        let wallet = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
        assert_eq!(wallet.pinned(&name).is_ok(), holds);
        node.join().unwrap();
    }
}

#[test]
fn a_newer_protocol_counts_from_two_bonded_relays_or_one_named_at_the_start() {
    let relays = [91, 92].map(|seed| keys::Identity::new([seed; 32]));
    let [one, two] = [0, 1].map(|at: usize| keys::node_name(relays[at].key()));
    let (both, first, other) = ([(one, 10), (two, 10)], [(one, 10)], [([93; 32], 10)]);
    // `relay` says on a link that it runs `more` protocols past this wallet's; the wallet asked for `asked`.
    let says = |relay: usize, asked: [u8; 32], more: u32| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut stream = listener.accept().unwrap().0;
                let (mut seal, _open) = link::accept(&mut stream, std::array::from_fn(|_| 3)).unwrap();
                let signature = relays[relay].sign(seal.name(), [4; 32]);
                let am = Message::Am(Box::new(*relays[relay].key()), Box::new(signature), peer::PROTOCOL + more);
                seal.send(&mut stream, &am.encode()).unwrap();
            });
            let wallet = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
            assert_eq!(wallet.pinned(&asked).is_ok(), asked == [one, two][relay]);
        });
    };
    assert!(!outdated(&both, &[one]), "no relay was asked yet");
    says(0, two, 1);
    assert!(!outdated(&both, &[one, two]), "posing as another proves nothing");
    says(0, one, 1);
    says(0, one, u32::MAX - peer::PROTOCOL);
    assert!(
        !outdated(&both, &[]) && !outdated(&both, &[two]),
        "one relay's word, however often and high, is not enough"
    );
    assert!(outdated(&both, &[one]) && outdated(&first, &[one]), "but a node named at the start is");
    assert!(!outdated(&other, &[one]), "with a bond alone");
    says(1, two, 1);
    assert!(outdated(&both, &[]), "two relays are enough");
    assert!(!outdated(&first, &[]), "both with a bond");
    says(1, two, 0);
    assert!(!outdated(&both, &[]) && outdated(&both, &[one]), "one says the wallet's own again");
    says(0, one, 0);
    assert!(!outdated(&both, &[one, two]), "and the other");
}

#[test]
fn a_node_that_gives_block_0_for_every_height_is_left_at_the_second() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let node = std::thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        let (mut seal, mut open) = link::accept(&mut stream, [3; 32]).unwrap();
        let mut asked = 0;
        while let Ok(bytes) = open.receive(&mut stream) {
            if matches!(Message::decode(&bytes), Some(Message::GetHeaders(_))) {
                asked += 1;
                let same = Message::Headers(vec![state::genesis().header]);
                seal.send(&mut stream, &same.encode()).unwrap();
            }
        }
        asked
    });
    let mut wallet = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
    wallet.checkpoint = Some((9, [1; 64], [0; 64]));
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    assert!(wallet.follow(&mut ledger, clock, |_: &[u8; 32], _: &[u8]| [0; 32]).is_err());
    drop(wallet);
    assert_eq!(node.join().unwrap(), 2);
}

#[test]
fn change_is_known_by_its_rho_and_left_out_of_a_report() {
    // An output of the wallet's own payment, whose `rho` points to it, is not a payment received.
    let (to, sent) = (keys::address(&SEED, 0), [7; 64]);
    let note = |rho| Note { value: 5, thing: note::Thing::NONE, rho, memo: [0; note::MEMO], lock: None };
    let outputs = [note(note::rho(&sent, 1)), note([8; 64])].map(|note| send(&note, &to, [1; 32]));
    let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs));
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    let paid = Paid {
        nullifier: sent,
        id: None,
        owner: [0; 64],
        amount: 1,
        fee: 0,
        at: 0,
        mined: None,
        memo: [0; MEMO],
        public: false,
        open: false,
        ended: false,
        deed: None,
    };
    ledger.paid.push(paid);
    assert_eq!(found.iter().map(|coin| ledger.change(coin)).collect::<Vec<_>>(), [true, false]);
}

#[test]
fn a_backup_wallet_finds_and_may_later_spend_what_was_saved() {
    const HEIR: Seed = [6; 32];
    let (own, backup) = (keys::address(&SEED, 1), keys::address(&HEIR, 0));
    let rhos = [[1; 64], [2; 64]];
    let outputs = save(&SEED, 1, &backup, 70, &rhos, 1_000, [1; 32]);
    // The saving wallet finds its note and spends it with its secret, at any time.
    let mine = Viewer::new(&SEED, 2).scan((20u64..).zip(&outputs));
    let lock = mine[0].note.swap().cloned().unwrap();
    assert_eq!((mine.len(), mine[0].address, mine[0].note.value), (1, 1, 70));
    assert!(note::unlocks(&lock, &secret(&SEED, &rhos[0])) && !note::unlocks(&lock, &secret(&SEED, &rhos[1])));
    assert!(!stale(&mine[0], 1_000 + SAVE - RENEW - 1) && stale(&mine[0], 1_000 + SAVE - RENEW));
    // The backup wallet, from its words alone, finds the same note and may spend it from the lock's height.
    let heir = Viewer::new(&HEIR, 1);
    let found = heir.scan((20u64..).zip(&outputs));
    let saved = heir.saved(&found);
    assert_eq!((found.len(), saved.len(), saved[0].note.value, saved[0].owner), (1, 1, 70, own.owner));
    assert_eq!((saved[0].cm, saved[0].nullifier), (outputs[0].cm, mine[0].nullifier));
    assert_eq!(saved[0].note.swap(), Some(&lock));
    assert!(!note::refundable(&lock, 1_000 + SAVE - 1) && note::refundable(&lock, 1_000 + SAVE));
    // A pointer to a note that comes back to someone else is not this wallet's, nor is a memo that is not one.
    let other = save(&SEED, 1, &keys::address(&[7; 32], 0), 70, &rhos, 1_000, [1; 32]);
    let mut pointer = Note { value: 0, thing: note::Thing::NONE, rho: [3; 64], memo: found[0].note.memo, lock: None };
    let stranger = heir.scan([(0, &other[1])]);
    assert!(stranger.is_empty() && heir.saved(&mine).is_empty());
    pointer.memo[0] ^= 1;
    assert!(heir.saved(&heir.scan([(0, &send(&pointer, &backup, [1; 32]))])).is_empty());
}

/// `outputs` in a new tree: its root, and the path of each.
fn planted(outputs: &[Output]) -> (Digest, Vec<[Digest; DEPTH]>) {
    let (mut tree, mut paths) = (tree::Tree::default(), Vec::new());
    for output in outputs {
        let leaf = tree::leaf(&output.cm, &output.cm2);
        tree.append(leaf);
        tree::follow((0..).zip(&mut paths), &tree, &leaf);
        paths.push(tree.path());
    }
    (tree.root(), paths)
}

#[test]
fn change_is_made_of_common_values_in_the_room_the_shape_has() {
    assert_eq!(denominated(0, 4, 1), Vec::<u64>::new());
    assert_eq!(denominated(4_070_301, 2, 1), [4_070_301], "a payment in a shape of 2: the change whole");
    assert_eq!(denominated(4_070_301, 2, 0), [4_000_000, 70_301], "a payment to no one: split, never the sum");
    assert_eq!(denominated(4_070_301, 4, 1), [4_000_000, 70_000, 301]);
    assert_eq!(denominated(4_070_301, 16, 1), [4_000_000, 70_000, 300, 1]);
}

#[test]
fn a_spend_pays_gives_change_and_fills_the_shape() {
    const THEM: Seed = [6; 32];
    let (ours, theirs) = (keys::addresses(&SEED, [0, 1]), keys::address(&THEM, 0));
    let note =
        |value, rho: u8| Note { value, thing: note::Thing::NONE, rho: [rho; 64], memo: [0; note::MEMO], lock: None };
    let outputs = [
        send(&note(40, 1), &ours[1], [1; 32]),
        send(&note(9, 2), &theirs, [1; 32]),
        send(&note(60, 3), &ours[0], [1; 32]),
        send(&note(5, 4), &ours[0], [1; 32]),
    ];
    let (anchor, paths) = planted(&outputs);
    let found = Viewer::new(&SEED, 2).scan((0u64..).zip(&outputs));
    let coins: Vec<_> = found.iter().map(|coin| (coin, paths[usize::try_from(coin.position).unwrap()])).collect();
    let memo = std::array::from_fn(|i| b"rent"[i % 4]);
    let pay = |coins, value, fee, anchor| {
        let to = [(theirs.clone(), value, memo)];
        spend(&SEED, Payment { coins, to: &to, fee, ..Payment::default() }, anchor, 8, [2; 32])
    };
    let (tx, witness) = pay(&coins[..2], 70, 3, anchor).unwrap();
    assert_eq!((tx.nullifiers.len(), tx.outputs.len(), tx.fee, tx.not_before), (2, 2, 3, 8));
    assert_eq!(tx.nullifiers, [found[0].nullifier, found[1].nullifier]);
    assert!(spend::holds(&tx, 0, &witness));
    let values = |seed, outputs: &[Output]| -> Vec<u64> {
        Viewer::new(seed, 1).scan((0u64..).zip(outputs)).iter().map(|o| o.note.value).collect()
    };
    assert_eq!((values(&THEM, &tx.outputs), values(&SEED, &tx.outputs)), (vec![70], vec![27]));
    assert_eq!(Viewer::new(&THEM, 1).scan((0u64..).zip(&tx.outputs))[0].note.memo, memo);
    // With its proof it crosses the wire and a node's check passes, for these amounts only.
    let mut proven = Tx::decode(&prove(tx, 0, &witness).encode()).unwrap();
    assert!(proof::checks(&proven, 0) && !proof::checks(&proven, 1));
    proven.fee += 1;
    assert!(!proof::checks(&proven, 0), "another fee");
    // Three coins take the next shape, filled with a dummy input and outputs of value 0.
    let (tx, _) = pay(&coins, 100, 5, anchor).unwrap();
    assert_eq!((tx.nullifiers.len(), tx.outputs.len()), (4, 4));
    assert_eq!(values(&SEED, &tx.outputs), [0, 0, 0]);
    assert!(pay(&coins, 101, 5, anchor).is_none(), "too little");
    assert!(pay(&coins[..2], 70, 3, [9; 64]).is_none(), "another root");
    let far = [(coins[0].0, paths[1]), coins[1]];
    assert!(pay(&far, 70, 3, anchor).is_none(), "another note's path");
    // From the pool before, a payment keeps its change there; a payment to no one is the move of its notes.
    let later = |to: &[(keys::Address, u64, [u8; MEMO])]| {
        let pay = Payment { coins: &coins[..2], to, fee: 3, ..Payment::default() };
        // The next pool's opening where a release names one; with none, the one pool stays the newest.
        spend(&SEED, pay, anchor, money::OPENINGS.first().map_or(money::PERIOD, |(opens, _)| *opens), [2; 32])
            .unwrap()
            .0
    };
    let paying = later(&[(theirs.clone(), 70, memo)]);
    assert!(paying.pool == 0 && paying.moves.is_empty() && values(&SEED, &paying.outputs) == [27]);
    let moving = later(&[]);
    let moved = moving.moves.iter().map(|made| made.value).collect::<Vec<_>>();
    assert_eq!((moving.pool, moved.is_empty()), (0, money::OPENINGS.is_empty()));
    assert!(moved.is_empty() || moved == [97]);
}

#[test]
fn what_a_note_holds_beside_its_coins_stays_with_the_wallet_that_spends_them() {
    const THEM: Seed = [6; 32];
    let (own, theirs) = (keys::address(&SEED, 0), keys::address(&THEM, 0));
    let token = |name, amount| {
        let token = tx::Token { issuer: [7; keys::T_ADDR], name: [name; 16], marks: 0, places: 0 };
        tx::Asset::Token(token, amount)
    };
    let thing = |name, amount| note::Thing { amount, asset: token(name, 1).id() };
    let x = [9; 32];
    let hash = note::locked_by(LockHash::Sha256, &x);
    let lock = note::Lock { hash, height: 90, refund: theirs.owner, with: LockHash::Sha256 };
    let note = |value, thing, rho: u8| Note { value, thing, rho: [rho; 64], memo: [0; note::MEMO], lock: None };
    let mut locked = note(20, thing(2, 7), 5);
    locked.lock = Some(Terms::Swap(lock));
    let outputs = [
        send(&note(40, thing(1, 5), 1), &own, [1; 32]),
        send(&note(60, thing(1, 3), 2), &own, [1; 32]),
        send(&note(0, thing(2, 2), 3), &own, [1; 32]),
        send(&note(50, note::Thing::NONE, 4), &own, [1; 32]),
        send(&locked, &own, [1; 32]),
    ];
    let (anchor, paths) = planted(&outputs);
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    ledger.notes = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs)).into_iter().zip(paths).collect();
    assert_eq!(ledger.notes.len(), 5, "one of no coins that holds a thing is a note like any other");
    // A payment of coins takes such notes last, and those of one thing alone: it has room for no more.
    let chosen = |ledger: &Ledger, amount| {
        let (chosen, _) = choose(&ledger.notes, 2, amount, 0, 0)?;
        Some(chosen.iter().map(|(coin, _)| coin.position).collect::<Vec<_>>())
    };
    assert_eq!(chosen(&ledger, 50), Some(vec![3]), "the largest, but for one that holds something");
    assert_eq!(chosen(&ledger, 51), Some(vec![3, 1]));
    assert_eq!(chosen(&ledger, 150), Some(vec![3, 1, 0]));
    assert_eq!(chosen(&ledger, 151), None);

    let coins: Vec<_> = ledger.notes.iter().map(|(coin, path)| (coin, *path)).collect();
    let pay = |coins: &[Spent<'_>], to: &[(Address, u64, [u8; MEMO])], swap| {
        let pay = Payment { coins, public: &[], to, t_to: vec![], fee: 3, swap, save: None, bond: None, passing: None };
        spend(&SEED, pay, anchor, 8, [2; 32])
    };
    let found = |seed, tx: &Tx| -> Vec<(u64, note::Thing)> {
        let found = Viewer::new(seed, 1).scan((0u64..).zip(&tx.outputs));
        found.iter().filter(|coin| !coin.note.empty()).map(|coin| (coin.note.value, coin.note.thing.clone())).collect()
    };
    let to = [(theirs.clone(), 70, [0; MEMO])];
    let (tx, witness) = pay(&coins[..2], &to, None).unwrap();
    assert!(found(&THEM, &tx) == [(70, note::Thing::NONE)] && found(&SEED, &tx) == [(27, thing(1, 8))]);
    assert!(proof::checks(&prove(tx, 0, &witness), 0));
    let (all, _) = pay(&coins[..2], &[(theirs.clone(), 97, [0; MEMO])], None).unwrap();
    assert!(found(&SEED, &all) == [(0, thing(1, 8))], "with no coins left");
    assert!(pay(&coins[1..4], &to, None).is_none(), "two things in one payment");
    // A locked note claimed with its secret, whatever its payer put in it.
    let (claimed, _) = pay(&coins[4..], &[], Some(Swap::Claim(x))).unwrap();
    assert_eq!(found(&SEED, &claimed).iter().map(|(_, thing)| thing.amount).sum::<u64>(), 7);

    // The store keeps them, and what they are once it is known.
    let kept = Ledger::decode(Viewer::new(&SEED, 1), &ledger.encode()).unwrap();
    let held = |ledger: &Ledger| ledger.things().map(|(coin, form)| (coin.position, form)).collect::<Vec<_>>();
    assert_eq!(held(&kept), [(0, None), (1, None), (2, None), (4, None)]);
    ledger.forms = forms(&token(1, 1).encode()).unwrap();
    assert_eq!(held(&ledger)[..3], [(0, Some(token(1, 5))), (1, Some(token(1, 3))), (2, None)]);
    // Among the notes a wallet chooses from, one of a second thing, or with more of the first than one note can hold,
    // does not stand in the way of the others.
    for thing in [thing(2, 1), thing(1, u64::MAX)] {
        ledger.notes[0].0.note.thing = thing;
        assert_eq!((chosen(&ledger, 110), chosen(&ledger, 111)), (Some(vec![3, 1]), None));
    }
}

#[test]
fn a_token_goes_in_is_paid_and_comes_out_and_the_rest_stays_with_the_wallet() {
    const THEM: Seed = [6; 32];
    let token = |amount| {
        let token = tx::Token { issuer: [7; keys::T_ADDR], name: [1; 16], marks: 0, places: 0 };
        tx::Asset::Token(token, amount)
    };
    let thing = |amount| note::Thing { amount, asset: token(1).id() };
    let note = |value, thing, rho: u8| Note { value, thing, rho: [rho; 64], memo: [0; MEMO], lock: None };
    let own = keys::address(&SEED, 0);
    let outputs = [
        send(&note(40, thing(5), 1), &own, [1; 32]),
        send(&note(60, thing(3), 2), &own, [1; 32]),
        send(&note(50, note::Thing::NONE, 3), &own, [1; 32]),
    ];
    let (anchor, paths) = planted(&outputs);
    let notes = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs));
    let notes: Vec<Coin> = notes.into_iter().zip(paths).collect();
    let picks = |place, passing, amount| {
        let (coins, _, paid) = holding(&notes, (place, passing), (1, amount, 0), 0)?;
        Some((coins.iter().map(|(coin, _)| coin.position).collect::<Vec<_>>(), paid))
    };
    assert_eq!(picks(1, 3, 10), Some((vec![1], 10)), "the note named");
    assert_eq!(picks(1, 4, 10), Some((vec![1, 0], 10)), "then another that holds the same");
    assert_eq!(picks(0, 5, 70), Some((vec![0, 2], 70)), "then coins alone");
    assert_eq!(picks(0, 5, 91), Some((vec![0, 2], 90)), "all there is, but no other note of the thing");
    assert_eq!((picks(0, 9, 10), picks(2, 1, 10)), (None, None));

    let coins = holding(&notes, (0, 6), (1, 10, 0), 0).unwrap().0;
    let made = |coins: &[Spent<'_>], public: &[Public], to: &[(Address, u64, [u8; MEMO])], open: u64, passing| {
        let t_to =
            [open].into_iter().filter(|value| *value > 0).map(|value| TOutput { value, t_addr: [3; keys::T_ADDR] });
        let (t_to, passing) = (t_to.collect(), Some(passing));
        let pay = Payment { coins, public, to, t_to, fee: 3, swap: None, save: None, bond: None, passing };
        let (tx, witness) = spend(&SEED, pay, anchor, 8, [2; 32])?;
        assert!(spend::holds(&tx, public.iter().map(|coin| coin.value).sum(), &witness));
        let of = |seed| {
            let found = Viewer::new(seed, 1).scan((0u64..).zip(&tx.outputs));
            found.iter().map(|coin| (coin.note.value, coin.note.thing.amount)).filter(|has| *has != (0, 0)).collect()
        };
        Some((of(&THEM), of(&SEED), tx.crosses()?)) as Option<(Vec<(u64, u64)>, Vec<(u64, u64)>, tx::Crosses)>
    };
    let to = [(keys::address(&THEM, 0), 10, [0; MEMO])];
    let crosses = |enters, leaves| tx::Crosses { asset: token(1).id(), enters, leaves };
    assert_eq!(made(&coins, &[], &to, 0, Passing::Paid(6)), Some((vec![(10, 6)], vec![(87, 2)], tx::Crosses::NONE)));
    // With no one else to pay there is room for change of common values, and what is left goes in the first.
    let left = Some((vec![], vec![(70, 2), (7, 0)], crosses(0, 6)));
    assert_eq!(made(&coins, &[], &[], 20, Passing::Leaving(token(6))), left);
    let public = [Public { tx: [4; 64], index: 0, address: 0, value: 30 }];
    let entered = Some((vec![], vec![(20, 4), (7, 0)], crosses(4, 0)));
    assert_eq!(made(&[], &public, &[], 0, Passing::Entering(token(4))), entered);
    // More than the notes hold, none of it, and out with no output for it.
    assert!(
        made(&coins, &[], &to, 0, Passing::Paid(9)).is_none() && made(&coins, &[], &to, 0, Passing::Paid(0)).is_none()
    );
    assert!(made(&coins, &[], &to, 0, Passing::Leaving(token(1))).is_none());
}

#[test]
fn who_holds_only_the_note_a_token_came_in_pays_it_on_and_takes_it_into_the_open() {
    const DEPOSIT: u64 = tx::asset::DEPOSIT;
    let thing = note::Thing { amount: 5, asset: [9; 64] };
    let holds = |values: &[u64]| -> Vec<Coin> {
        let note = |(value, n): (&u64, u8)| {
            let thing = if n == 0 { thing.clone() } else { note::Thing::NONE };
            let note = Note { value: *value, thing, rho: [n; 64], memo: [0; MEMO], lock: None };
            send(&note, &keys::address(&SEED, 0), [1; 32])
        };
        let outputs: Vec<_> = values.iter().zip(0..).map(note).collect();
        let paths = planted(&outputs).1;
        Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs)).into_iter().zip(paths).collect()
    };
    let pays = |values: &[u64], paying, scale| {
        holding(&holds(values), (0, 5), paying, scale).map(|(coins, fee, paid)| (coins.len(), fee, paid))
    };
    // What `item-pay` sends along pays many hands on, each with what the fee leaves of it.
    let (sent, step) = (2 * DEPOSIT, tx::STEP);
    assert_eq!(pays(&[sent], (1, sent, 0), 1), Some((1, step, sent - step)));
    assert_eq!(pays(&[step], (1, sent, 0), 1), Some((1, step, 0)), "down to nothing");
    assert_eq!(pays(&[step - 1], (1, sent, 0), 1), None, "but not without the fee");
    // And takes it into the open, at ten times the least fee too.
    let open = tx::open_bytes(0, 0, 1, 1) + 100;
    assert_eq!(pays(&[sent], (0, DEPOSIT, open), 10), Some((1, 10 * step, DEPOSIT)));
    // A third note would take the next shape, whose fee is a step more than the note holds.
    assert_eq!(pays(&[step, 500, 400], (1, sent, 0), 1), Some((2, step, 500)));
    // Where a part is paid on, the rest keeps as much, unless coins beside it are enough for both.
    let part = |values: &[u64], paying| holding(&holds(values), (0, 2), paying, 1).map(|(_, _, paid)| paid);
    assert_eq!(part(&[sent], (1, sent, 0)), Some((sent - step) / 2));
    assert_eq!(part(&[sent, 2 * sent], (1, sent, 0)), Some(sent));
    assert_eq!(part(&[sent], (0, DEPOSIT, open)), Some(DEPOSIT), "a part into the open takes what it needs");
}

#[test]
fn the_fewest_largest_notes_are_chosen_with_the_fee_of_their_shape() {
    let step = tx::STEP;
    let address = keys::address(&SEED, 0);
    let note = |value, rho: u8| Note { value, thing: note::Thing::NONE, rho: [rho; 64], memo: [0; MEMO], lock: None };
    let values = [step, 5 * step, 0, 3 * step, 2 * step];
    let mut outputs: Vec<Output> =
        (1..).zip(values).map(|(i, value)| send(&note(value, i), &address, [1; 32])).collect();
    outputs.extend(save(&SEED, 0, &keys::address(&[6; 32], 0), 90 * step, &[[8; 64], [9; 64]], 1, [1; 32]));
    let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs));
    let found: Vec<Coin> = found.into_iter().map(|coin| (coin, [[0; 64]; DEPTH])).collect();
    let chosen = |pays, amount| {
        let (coins, fee) = choose(&found, pays, amount, 0, 1)?;
        Some((coins.iter().map(|(coin, _)| coin.note.value / step).collect::<Vec<_>>(), fee / step))
    };
    assert_eq!(chosen(1, 4 * step), Some((vec![5], 1)));
    assert_eq!(chosen(1, 4 * step + 1), Some((vec![5, 3], 1)), "the fee is held too");
    assert_eq!(chosen(1, 8 * step), Some((vec![5, 3, 2], 2)), "three notes take the next shape");
    assert_eq!(chosen(2, 4 * step), Some((vec![5, 3], 2)), "two payments and the change take it too");
    assert_eq!(chosen(1, 9 * step), Some((vec![5, 3, 2, 1], 2)));
    assert_eq!(chosen(1, 9 * step + 1), None, "the saved note and the empty one are left alone");
    assert_eq!((fee(16, 15, 0), fee(17, 1, 0), fee(1, 16, 0)), (Some(8 * step), None, None));
    // With the largest in the next pool, a transaction takes one pool's notes, the newest pool's first.
    let mut found = found;
    found[1].0.pool = 1;
    let chosen = |pays, amount| {
        let (coins, fee) = choose(&found, pays, amount, 0, 1)?;
        Some((coins.iter().map(|(coin, _)| coin.note.value / step).collect::<Vec<_>>(), fee / step))
    };
    assert_eq!(chosen(1, 4 * step), Some((vec![5], 1)), "the newest pool first");
    assert_eq!(chosen(1, 6 * step), None, "never two pools in one");
}

/// About one payment in four of those a shape of 2 would do for makes room for more, the same whenever it is asked
/// about, and none the wallet has not the fee for.
#[test]
fn some_payments_are_of_the_shape_of_a_contracts_call() {
    let (step, address) = (tx::STEP, keys::address(&SEED, 0));
    let note =
        |rho: u8| Note { value: 5 * step, thing: note::Thing::NONE, rho: [rho; 64], memo: [0; MEMO], lock: None };
    let outputs: Vec<Output> = (0..200).map(|rho| send(&note(rho), &address, [1; 32])).collect();
    let (anchor, paths) = planted(&outputs);
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs));
    let mut wide = vec![];
    for coin in found.into_iter().zip(paths) {
        ledger.notes = vec![coin];
        match ledger.room(1, step) {
            2 => wide.append(&mut ledger.notes),
            room => assert_eq!(room, 1),
        }
    }
    assert!((30..70).contains(&wide.len()), "{} of 200", wide.len());
    ledger.notes = wide;
    ledger.notes.truncate(1);
    assert_eq!([ledger.room(1, 3 * step), ledger.room(1, 3 * step + 1)], [2, 1], "the larger fee is held, or not");
    assert_eq!([ledger.room(3, step), ledger.room(2, step)], [3, 2], "none where a payment has the shape anyway");
    // What fills the room is a note of no value, back to the wallet.
    let (coins, fee) = choose(&ledger.notes, 2, step, 0, 1).unwrap();
    let to = [(keys::address(&[6; 32], 0), step, [0; MEMO]), (address, 0, [0; MEMO])];
    let pay = Payment { coins: &coins, to: &to, fee, ..Payment::default() };
    let (tx, _) = spend(&SEED, pay, anchor, 8, [2; 32]).unwrap();
    assert_eq!((fee, tx.nullifiers.len(), tx.outputs.len()), (2 * step, 4, 4));
}

#[test]
fn a_payment_larger_than_one_transaction_holds_goes_in_parts() {
    let (step, address) = (tx::STEP, keys::address(&SEED, 0));
    let note =
        |rho: u8| Note { value: 10 * step, thing: note::Thing::NONE, rho: [rho; 64], memo: [0; MEMO], lock: None };
    let outputs: Vec<Output> = (1..=40).map(|i| send(&note(i), &address, [1; 32])).collect();
    let (anchor, paths) = planted(&outputs);
    let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs));
    let found: Vec<Coin> = found
        .into_iter()
        .map(|coin| {
            let path = paths[usize::try_from(coin.position).unwrap()];
            (coin, path)
        })
        .collect();
    let shown = |amount| {
        let parts = parts(&found, 1, amount * step, 0, 1)?;
        Some(parts.iter().map(|(coins, fee, paid)| (coins.len(), fee / step, paid / step)).collect::<Vec<_>>())
    };
    assert_eq!(shown(50), Some(vec![(6, 8, 50)]), "one transaction when one holds it, as choose chooses");
    assert_eq!(shown(300), Some(vec![(16, 8, 150), (16, 8, 150)]), "the largest shape's notes, round, then the rest");
    assert_eq!(shown(400), None, "the notes hold 400 less the fees");
    let all = parts(&found, 1, 300 * step, 0, 1).unwrap();
    let spent: std::collections::BTreeSet<_> =
        all.iter().flat_map(|(coins, ..)| coins.iter().map(|(coin, _)| coin.nullifier)).collect();
    assert_eq!(spent.len(), 32, "no note in two");
    let last = parts(&found, 1, 120 * step + 1, 0, 5).unwrap();
    let paid: Vec<u64> = last.iter().map(|(.., paid)| *paid).collect();
    assert_eq!(paid, [119 * step + 1, step], "the last part is what an output in the open holds");
    // Each part is a payment of its own to the payee, the last with its change.
    let theirs = keys::address(&[6; 32], 0);
    for (coins, fee, paid) in &all {
        let to = [(theirs.clone(), *paid, [0; MEMO])];
        let pay = Payment { coins, to: &to, fee: *fee, ..Payment::default() };
        let (tx, witness) = spend(&SEED, pay, anchor, 8, [2; 32]).unwrap();
        assert!(spend::holds(&tx, 0, &witness));
    }
}

#[test]
fn a_shielding_larger_than_an_address_takes_the_others_one_address_a_transaction() {
    let coin = |index, address, value| Public { tx: [2; 64], index, address, value };
    let mut coins = vec![coin(0, 0, 10_000), coin(1, 0, 10_000), coin(2, 0, 10_000), coin(3, 1, 50_000)];
    coins.extend((4..304).map(|i| coin(i, 2, 20_000)));
    let moved = |parts: &[(Vec<Public>, u64, u64)]| {
        parts.iter().map(|(these, fee, change)| total(these).unwrap() - fee - change).sum::<u64>()
    };
    let from = |parts: &[(Vec<Public>, u64, u64)]| parts.iter().map(|(these, ..)| these[0].address).collect::<Vec<_>>();
    let whole = shieldings(&coins, 0, None, 0, 1).unwrap();
    assert_eq!((whole.len(), whole[0].0.len(), whole[0].2), (1, 3, 0), "with no amount, one address's coins");
    let exact = shieldings(&coins, 0, Some(30_000 - whole[0].1), 0, 1).unwrap();
    assert_eq!((from(&exact), moved(&exact)), (vec![0], 30_000 - whole[0].1), "an address that holds just the amount");
    let one = shieldings(&coins, 0, Some(20_000), 0, 1).unwrap();
    assert_eq!((from(&one), moved(&one)), (vec![0], 20_000));
    assert!(one[0].2 > 0, "the rest is change");
    let many = shieldings(&coins, 0, Some(3_000_000), 0, 1).unwrap();
    let addresses = vec![0, 2, 2, 2, 2];
    assert_eq!((from(&many), moved(&many)), (addresses, 3_000_000), "the address named, then those that hold most");
    let alone = |(these, ..): &(Vec<Public>, u64, u64)| these.iter().all(|coin| coin.address == these[0].address);
    assert!(many.iter().all(|part| part.0.len() <= PROVEN && alone(part)), "one address a transaction");
    assert_eq!(shieldings(&coins, 0, Some(7_000_000), 0, 1), None, "they hold 6,080,000");
}

/// The next block on `state`, its reward to `miner`, also applied to `state`.
#[test]
fn the_release_carries_the_state_its_checkpoint_names() {
    let Some((height, id, ..)) = chain::CHECKPOINT else {
        return assert_eq!(STATE.len(), 0, "a state of no block");
    };
    let ledger = Ledger::from_state(Viewer::new(&SEED, 1), Some(height), chain::CHECKPOINT, STATE).unwrap();
    assert_eq!((ledger.end.height, ledger.end.id), (height + 1, id));
}

#[test]
fn a_wallet_born_after_the_checkpoint_starts_from_the_state_any_view_makes() {
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let mut views = [[1; 32], [2; 32], SEED].map(|seed| Ledger::new(Viewer::new(&seed, 2)));
    for _ in 0..4 {
        let made = block(&mut state, &miner, vec![]);
        assert!(views.iter_mut().all(|view| view.add(Block::decode(&made.encode()).unwrap(), NOW, WORK)));
    }
    let [one, two, mut whole] = views;
    let made = one.chained().encode();
    assert!(made == two.chained().encode(), "the same bytes from any view that owns nothing");
    assert!(made == whole.chained().encode(), "and from one that mined every block");
    let (height, id, named) = (3, one.end.id, hash(Tag::Checkpoint, &[&made]));
    let born = |birthday, checkpoint, bytes: &[u8]| {
        Ledger::from_state(Viewer::new(&SEED, 2), birthday, Some(checkpoint), bytes)
    };
    let mut started = born(Some(3), (height, id, named), &made).unwrap();
    assert!(born(Some(2), (height, id, named), &made).is_none(), "born before it");
    assert!(born(None, (height, id, named), &made).is_none(), "no birthday");
    assert!(born(Some(3), (height, id, named), &made[1..]).is_none(), "not the state named");
    assert!(born(Some(3), (height, [1; 64], named), &made).is_none(), "not the checkpoint's block");
    assert!(Ledger::born(Viewer::new(&SEED, 2), Some(3)).end.height == 0, "no checkpoint built in: block 0");
    let altered = |alters: &dyn Fn(&mut Ledger)| {
        let mut on = Ledger::decode(Viewer::new(&SEED, 2), &made).unwrap();
        alters(&mut on);
        crate::node::same(&on, &one)
    };
    assert!(altered(&|_| ()).is_ok(), "read on from the state alone it is what the whole chain comes to");
    assert!(altered(&|on| on.end.total += 1).is_err() && altered(&|on| _ = on.busy.pop_back()).is_err());
    // It reads on as the view that read from the first block.
    let next = block(&mut state, &miner, vec![]);
    assert!(started.add(Block::decode(&next.encode()).unwrap(), NOW, WORK) && whole.add(next, NOW, WORK));
    assert!(started.chained().encode() == whole.chained().encode());
}

fn block(state: &mut state::State, miner: &Address, txs: Vec<Tx>) -> Block {
    let height = state.height();
    if height == 0 {
        let block = state::genesis(); // every chain's first
        state.apply(&block, &[0; 32], block.header.time, |_| true, &state::Machine::here()).unwrap();
        return block;
    }
    let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
    let header = chain::Header {
        version: state::VERSION,
        height,
        prev: state.tip(),
        time: chain::GENESIS_TIME + height * chain::TARGET,
        difficulty: state.difficulty(chain::GENESIS_TIME + height * chain::TARGET),
        tree: state.tree_after(&txs).unwrap(),
        state: state.root(),
        last: [0; 64],
        txs: [0; 64],
        nonce: 0,
    };
    let coinbase = coinbase::pay(height, &[(miner.clone(), money::reward(height) + fees)], [1; 32]);
    let mut block = Block {
        header,
        coinbase,
        reports: vec![],
        wrongs: vec![],
        txs,
        merge: vec![],
        results: vec![],
        link: None,
        round: 0,
    };
    block.header.txs = block.txs_root();
    state.apply(&block, &[0; 32], block.header.time, |_| true, &state::Machine::here()).unwrap();
    Block::decode(&block.encode()).unwrap()
}

/// Adds `block` to `ledger`, and to copies of it with so many notes of strangers before the block's own and after them that
/// several threads try the outputs, each of the block's own at the last place of one thread's share and at the first of
/// the next: the wallet has the same notes from each, with their places in the tree.
fn adds_in_any_crowd(ledger: &mut Ledger, block: &Block) {
    let holds = |ledger: &Ledger| {
        let contracts = ledger.contracts.iter().flat_map(|known| known.held.iter().map(|(_, coin)| coin));
        let all = ledger.notes.iter().chain(&ledger.backs).chain(contracts);
        let there = |(coin, path): &Coin| {
            let cm = note::commit(&coin.note, &coin.owner, &coin.r);
            let root = ledger.anchor_of(coin.pool);
            assert!(tree::holds(&root, &tree::leaf(&cm, &coin.cm2), coin.position, path));
            coin.nullifier
        };
        all.map(there).collect::<Vec<_>>()
    };
    // A contract's note that comes back to the wallet is in both those lists, and neither counts in its balance; in no list
    // is a note twice, and none of theirs is among the wallet's own.
    let counted_once = |ledger: &Ledger| {
        let once = |coins: &mut dyn Iterator<Item = &Coin>| {
            let all: Vec<Digest> = coins.map(|(coin, _)| coin.nullifier).collect();
            all.iter().collect::<HashSet<_>>().len() == all.len()
        };
        let contracts = || ledger.contracts.iter().flat_map(|known| known.held.iter().map(|(_, coin)| coin));
        once(&mut ledger.notes.iter().chain(&ledger.backs)) && once(&mut ledger.notes.iter().chain(contracts()))
    };
    let before = ledger.copied().unwrap();
    assert!(ledger.add(Block::decode(&block.encode()).unwrap(), NOW, WORK));
    let own: usize = block.txs.iter().map(|tx| tx.outputs.len()).sum();
    assert!(counted_once(ledger));
    if own == 0 {
        return;
    }
    let crowd = |at: u8| {
        let note = Note { value: 1, thing: note::Thing::NONE, rho: [at; 64], memo: [0; note::MEMO], lock: None };
        send(&note, &keys::address(&[6; 32], 0), [1; 32])
    };
    let crowd: Vec<Output> = (0..u8::try_from(3 * SHARE).unwrap()).map(crowd).collect();
    // One output before them all: the reward that matures.
    for first in [SHARE, 2 * SHARE].into_iter().flat_map(|edge| edge - own - 1..edge) {
        let crowded = |tree: Digest| {
            let mut block = Block::decode(&block.encode()).unwrap();
            let strangers = |outputs: &[Output]| {
                let (nullifiers, seals) = (vec![[9; 64], [8; 64]], vec![]);
                let tx = Tx::decode(&block.txs[0].encode()).unwrap();
                let copied = |Output { cm, cm2, kem, sealed }: &Output| Output {
                    cm: *cm,
                    cm2: *cm2,
                    kem: kem.clone(),
                    sealed: sealed.clone(),
                };
                let outputs = outputs.iter().map(copied).collect();
                Tx { nullifiers, seals, outputs, moves: vec![], ..tx }
            };
            let (one, two) = (strangers(&crowd[..first]), strangers(&crowd[first..]));
            block.txs.insert(0, one);
            block.txs.push(two);
            block.header.tree = tree;
            block.header.txs = block.txs_root();
            block
        };
        // Once for the tree its header names.
        let mut unnamed = before.copied().unwrap();
        assert!(!unnamed.trusted(crowded([0; 64]), NOW));
        let tree = tree::over(&(0..=unnamed.newest()).map(|pool| unnamed.anchor_of(pool)).collect::<Vec<_>>());
        let mut copy = before.copied().unwrap();
        assert!(copy.trusted(crowded(tree), NOW));
        assert_eq!(holds(&copy), holds(ledger), "{first} before it");
        assert!(counted_once(&copy), "{first} before it");
    }
}

/// A clock no header is ahead of, and work that meets any difficulty.
const NOW: u64 = u64::MAX;
const WORK: fn(&[u8; 32], &[u8]) -> [u8; 32] = |_, _| [0; 32];

/// How long a block takes in its turn, its work apart, by a wallet of a thousand notes and by one of none: the pace a
/// long reading may show the last relay.
#[test]
#[ignore = "a timing: run alone, with --nocapture"]
fn a_block_by_a_wallet_of_a_thousand_notes_and_by_one_of_none() {
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let mut wallets = [SEED, [6; 32]].map(|seed| (Ledger::new(Viewer::new(&seed, 1)), vec![]));
    for height in 0..money::MATURITY + 1_200 {
        let next = block(&mut state, &miner, vec![]).encode();
        for (ledger, took) in &mut wallets {
            let next = Block::decode(&next).unwrap();
            let began = std::time::Instant::now();
            assert!(ledger.add(next, NOW, WORK), "block {height}");
            took.push(began.elapsed());
        }
    }
    for (ledger, took) in &mut wallets {
        let mut last = took.split_off(took.len() - 200);
        last.sort();
        println!(
            "{} notes: a block of one output in {:?}, {:?} to {:?}",
            ledger.notes.len(),
            last[100],
            last[20],
            last[180]
        );
    }
}

#[test]
fn a_ledger_follows_rewards_as_they_mature_and_a_payment_from_one_wallet_to_another() {
    const THEM: Seed = [6; 32];
    let (mut state, miner, theirs) = (state::State::default(), keys::address(&SEED, 1), keys::address(&THEM, 0));
    let (mut ours, mut them) = (Ledger::new(Viewer::new(&SEED, 2)), Ledger::new(Viewer::new(&THEM, 1)));
    for _ in 0..=money::MATURITY + 1 {
        let next = block(&mut state, &miner, vec![]);
        assert!(them.add(Block::decode(&next.encode()).unwrap(), NOW, WORK) && ours.add(next, NOW, WORK));
    }
    let held = |ledger: &Ledger| ledger.notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>();
    assert_eq!((ours.notes.len(), held(&ours)), (1, money::reward(1)), "the first block pays nothing");
    assert_eq!((ours.end.height, ours.anchor()), (state.height(), state.tree().root()));

    let (coins, fee) = choose(&ours.notes, 1, 7, 0, 1).unwrap();
    let pay = Payment { coins: &coins, to: &[(theirs, 7, [0; MEMO])], fee, ..Payment::default() };
    let (mut tx, _) = spend(&SEED, pay, ours.anchor(), ours.end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    // The list of payments sent: a payment in it is marked once a block spends its note.
    let (nullifier, owner, at) = (tx.nullifiers[0], keys::address(&THEM, 0).owner, ours.end.height);
    let paid = Paid {
        nullifier,
        id: None,
        owner,
        amount: 7,
        fee,
        at,
        mined: None,
        memo: [4; MEMO],
        public: false,
        open: false,
        ended: false,
        deed: None,
    };
    let open = Paid { nullifier: [6; 64], open: true, ..paid.clone() };
    ours.paid = vec![paid.clone(), Paid { nullifier: [5; 64], public: true, ..paid.clone() }, open.clone()];
    let ours_tx = tx.encode();
    let paying = block(&mut state, &miner, vec![tx]);
    assert!(them.add(Block::decode(&paying.encode()).unwrap(), NOW, WORK) && ours.add(paying, NOW, WORK));
    assert_eq!(held(&ours), money::reward(1) + money::reward(2) - 7 - fee, "another reward, less what was paid");
    assert_eq!((ours.paid[0].mined, ours.paid[1].mined), (Some(at), None));
    // The reward it spent stays in the history; the change is no payment received.
    let got = ours.received.iter().map(|got| (got.height, got.value, got.mined)).collect::<Vec<_>>();
    assert_eq!(got, [(1, money::reward(1), true)]);
    let mut unread = Ledger::new(Viewer::new(&THEM, 1));
    let third = block(&mut state, &miner, vec![]);
    assert!(!unread.add(Block::decode(&third.encode()).unwrap(), NOW, WORK), "a block that is not the first");
    assert!(ours.add(third, NOW, WORK));

    // The view is kept sealed, and read back it goes on where it stopped.
    let (key, theirs) = (store_key(&SEED), store_key(&THEM));
    let sealed = store(&key, Kept::View, &ours.encode(), [3; 12]);
    assert!(stored(&theirs, Kept::View, &sealed).is_none() && stored(&key, Kept::View, &sealed[1..]).is_none());
    let mut kept = Ledger::decode(Viewer::new(&SEED, 2), &stored(&key, Kept::View, &sealed).unwrap()).unwrap();
    assert!(kept.encode() == ours.encode() && Ledger::decode(Viewer::new(&SEED, 2), &sealed).is_none());
    assert_eq!(kept.paid, ours.paid);
    let again = Ledger::decode(Viewer::new(&SEED, 2), &ours.encode()).unwrap().again(None);
    assert_eq!(
        (again.end.height, again.notes.len(), &again.paid[..]),
        (0, 0, &[paid.clone(), ours.paid[1].clone(), open][..])
    );
    let after = block(&mut state, &miner, vec![]);
    assert!(kept.add(Block::decode(&after.encode()).unwrap(), NOW, WORK) && ours.add(after, NOW, WORK));
    assert!(kept.encode() == ours.encode() && held(&kept) == held(&ours));
    // A note in a transaction sent is not chosen again for as long as a node would take its anchor, and a coin sent
    // in the open never is until it is spent.
    let spent = kept.notes.iter().max_by_key(|(coin, _)| coin.note.value).unwrap().0.nullifier;
    let largest = |ledger: &Ledger| choose(ledger.free(), 1, 7, 0, 1).unwrap().0[0].0.nullifier;
    kept.sent = vec![sending(1, &kept, Some(0), spent), sending(2, &kept, None, [8; 64])];
    assert_ne!(largest(&kept), spent);
    for _ in 0..25 {
        assert!(kept.add(block(&mut state, &miner, vec![]), NOW, WORK));
    }
    assert_eq!((kept.sent.len(), kept.unsent(&spent)), (2, false), "it can still be mined");
    let mut next = block(&mut state, &miner, vec![]);
    let whole = Block::decode(&next.encode()).unwrap();
    next.txs = vec![Tx::decode(&ours_tx).unwrap()];
    assert!(!kept.add(next, NOW, WORK), "a block that is not its header's");
    assert!(kept.add(whole, NOW, WORK), "a block refused leaves the view as it was");
    assert_eq!((them.notes.len(), held(&them)), (1, 7));
}

/// Only with the test network's short term: 52,416 blocks elsewhere.
#[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a term is 520 blocks")]
#[test]
#[cfg(feature = "test-network")]
fn a_bond_is_posted_from_notes_and_comes_back_as_one_the_words_alone_find() {
    let (mut state, miner) = (state::State::default(), keys::address(&[8; 32], 0));
    let owner = keys::t_address(&keys::transparent(&SEED, BONDS.start));
    let claim =
        tx::Claim::new(&keys::Identity::new([7; 32]), &owner, chain::GENESIS_TIME + tx::Claim::LASTS / 2, [1; 32]);
    let view = || {
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        ledger.bond_addrs = vec![owner];
        ledger
    };
    let (mut ours, mut blocks) = (view(), vec![]);
    // Every block goes to the wallet as it comes, and its tree must be the header's.
    let mut next = |state: &mut state::State, ours: &mut Ledger, to: &Address, txs: Vec<Tx>| {
        let made = block(state, to, txs);
        blocks.push(made.encode());
        assert!(ours.add(made, NOW, WORK), "block {}", state.height() - 1);
        // The view saved and opened again goes on as it was, between a return's block and the next too.
        *ours = Ledger::decode(Viewer::new(&SEED, 1), &ours.encode()).unwrap();
    };
    let first = keys::address(&SEED, 0);
    (0..2).for_each(|_| next(&mut state, &mut ours, &first, vec![]));
    (0..=money::MATURITY).for_each(|_| next(&mut state, &mut ours, &miner, vec![]));

    let value = 5 * money::COIN;
    let (coins, fee) = choose(&ours.notes, 0, value + 9_000, 0, 1).unwrap();
    let t_to = vec![TOutput { value: 9_000, t_addr: owner }];
    let bond = Some(Posting { claim, address: BONDS.start, value });
    let pay_it =
        Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond, passing: None };
    let (mut tx, _) = spend(&SEED, pay_it, ours.anchor(), ours.end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    let (at, change) = (tx.id(), money::reward(1) - value - 9_000 - fee);
    next(&mut state, &mut ours, &miner, vec![tx]);
    let held = |ledger: &Ledger| ledger.notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>();
    assert_eq!((held(&ours), ours.returns.len()), (change, 2), "its coins are the chain's to hold");
    let end = ours.bonds().map(|(entry, bond)| (*entry == at).then_some(bond.end)).next().flatten().unwrap();

    // A coin at the owner's address signs the leave, and what the fee leaves comes back there.
    let (signs, leave) = (ours.signs.clone(), Some(tx::Bond::Leave(at)));
    let back = vec![TOutput { value: 9_000 - 1_000, t_addr: owner }];
    let tx = pay(&SEED, &signs, back, leave, 1_000, ours.end.height, [3; 32]).unwrap();
    next(&mut state, &mut ours, &miner, vec![tx]);
    assert_eq!(ours.signs.iter().map(|coin| coin.value).collect::<Vec<_>>(), [8_000]);
    assert!(ours.bonds().all(|(_, bond)| bond.leaving));

    while state.height() <= end {
        next(&mut state, &mut ours, &miner, vec![]);
    }
    // Relays vote by then (`money::VOTES_FROM`), so a wrong vote may still be shown and nothing comes back yet.
    while state.height() <= end + money::HOLD {
        next(&mut state, &mut ours, &miner, vec![]);
    }
    assert_eq!(held(&ours), change, "minted in the last block it answers for, in a tree from the next");
    next(&mut state, &mut ours, &miner, vec![]);
    assert_eq!((held(&ours), ours.returns.len(), ours.bonds().count()), (change + value, 0, 0));

    // The chain read again from the words gives the same, and the note that came back is spent like any other.
    let mut again = view();
    for bytes in &blocks {
        assert!(again.add(Block::decode(bytes).unwrap(), NOW, WORK));
    }
    assert_eq!(held(&again), held(&ours));
    let returned: Vec<_> = again.notes.iter().filter(|(coin, _)| coin.note.value == value).collect();
    let [(coin, path)] = returned[..] else { panic!("one note of the bond's value") };
    let coins = [(coin, *path)];
    let anchor = again.anchor_of(coin.pool);
    let to = [(miner.clone(), 7, [0; MEMO])];
    let pay = Payment { coins: &coins, to: &to, fee, ..Payment::default() };
    assert!(spend(&SEED, pay, anchor, again.end.height, [4; 32]).is_some());
}

#[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a root is good for 200 blocks")]
#[test]
fn a_payment_sent_waits_for_as_long_as_a_block_can_take_it() {
    let (mut state, miner, theirs) = (state::State::default(), keys::address(&SEED, 0), keys::address(&[6; 32], 0));
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    let grow = |ledger: &mut Ledger, state: &mut state::State, to: u64| {
        while ledger.end.height < to {
            assert!(ledger.add(block(state, &miner, vec![]), NOW, WORK));
        }
    };
    let held = |ledger: &Ledger| ledger.sent.iter().map(|sent| sent.key[0]).collect::<Vec<_>>();
    grow(&mut ledger, &mut state, money::MATURITY + 5);
    // A payment from the newest pool and its notes, one in the open, and one from a pool nothing is paid into.
    let (to, at) = ([(theirs, 7, [0; MEMO])], ledger.end.height);
    let (coins, fee) = choose(ledger.free(), 1, 7, 0, 1).unwrap();
    let pay = Payment { coins: &coins, to: &to, fee, ..Payment::default() };
    let (tx, _) = spend(&SEED, pay, ledger.anchor(), at, [2; 32]).unwrap();
    let sent = Sent::of(&tx, at);
    assert_eq!((sent.key, sent.pool, sent.aged), (tx.nullifiers[0], Some(tx.pool), None));
    assert_eq!(sent.spends, tx.nullifiers);
    let leaves =
        Tx { t_outputs: vec![TOutput { value: 1, t_addr: keys::t_address(&keys::transparent(&SEED, 0)) }], ..tx };
    let sealed = money::OPENINGS.get(leaves.pool as usize).map(|(_, sealed)| *sealed);
    assert_eq!(Sent::of(&leaves, at).aged, sealed, "too old once its pool is sealed, and never with one pool");
    let ours = sent.key[0];
    ledger.sent = vec![sent, sending(1, &ledger, None, [1; 64]), sending(2, &ledger, Some(9), [2; 64])];
    let last = at + (state::ANCHORS + SETTLED) as u64;
    grow(&mut ledger, &mut state, last);
    assert_eq!(held(&ledger), [ours, 1, 2], "its anchor may still be taken, if the chain goes back a little");
    grow(&mut ledger, &mut state, last + 1);
    assert_eq!(held(&ledger), [1, 2], "the two others can be mined still");
    ledger.sent[1].aged = Some(last);
    grow(&mut ledger, &mut state, last + SETTLED as u64 + 1);
    assert_eq!(held(&ledger), [1], "its pool is too old for it");
    // A call is held no longer than a block may take it, or its coins would wait for ever.
    let back = keys::t_address(&keys::transparent(&SEED, 0));
    let full = tx::Full {
        to: tx::To::At(back),
        words: vec![],
        coins: 0,
        lays: 0,
        gives: vec![],
        back,
        least: (0, vec![]),
        until: 41,
        most: 0,
        names: tx::full::Names::new(),
    };
    let coin = Public { tx: [5; 64], index: 0, address: 0, value: 90_000 };
    let pays = crate::pay(&SEED, &[coin], vec![TOutput { value: 80_000, t_addr: back }], None, 10_000, 9, [3; 32]);
    let mut called = pays.unwrap();
    assert_eq!(Sent::of(&called, 9).aged, None);
    called.full = Some(full);
    assert_eq!(Sent::of(&called, 9).aged, Some(42));
}

/// A site may pay the fee of an action and call what fails: with no coin of the wallet's in it, nothing cancels it.
#[test]
fn a_thing_in_an_action_that_no_coin_cancels_is_free_for_another() {
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    let coin = |tx: u8, value| Public { tx: [tx; 64], index: 0, address: 0, value };
    let [thing, large, small] = [coin(1, 70_000), coin(2, 50_000), coin(3, 1)];
    ledger.public = vec![large.clone(), small.clone()];
    let sent = |key, at, coins: &[&Public]| Sent {
        key: [key; 64],
        at,
        pool: None,
        ends: None,
        aged: None,
        id: None,
        spends: coins.iter().map(|coin| coin.mark()).collect(),
    };
    // Whether a payment may take the thing, and whether an action may.
    let mut free = |height, sent: Vec<Sent>| {
        (ledger.end.height, ledger.sent) = (height, sent);
        [ledger.unsent(&thing.mark()), ledger.takes(&thing.mark())]
    };
    let [neither, action] = [[false, false], [false, true]];
    assert_eq!(free(9, vec![]), [true, true]);
    assert_eq!(free(10, vec![sent(7, 9, &[&thing])]), neither, "it may still be on its way");
    assert_eq!(free(9 + AGAIN, vec![sent(7, 9, &[&thing])]), action);
    assert_eq!(free(99, vec![sent(7, 9, &[&thing, &small])]), action, "a coin worth no fee cancels nothing");
    assert_eq!(free(99, vec![sent(7, 9, &[&thing, &large])]), neither, "this one is cancelled first");
    assert_eq!(free(99, vec![sent(7, 9, &[&thing]), sent(8, 98, &[&thing])]), neither, "and goes into one at a time");
    assert_eq!(free(99, vec![sent(7, 98, &[&large])]), [true, true], "another's coins");
}

#[test]
fn a_payment_in_the_open_that_waits_is_cancelled_by_one_of_its_coins_paid_back() {
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let own = [0, CHANGE].map(|address| keys::t_address(&keys::transparent(&SEED, address)));
    let stranger = keys::t_address(&keys::transparent(&[9; 32], 0));
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    (ledger.t_addrs, ledger.change_addrs) = (vec![own[0]], vec![own[1]]);
    let mut blocks = vec![];
    let mut add = |ledger: &mut Ledger, txs| {
        let next = block(&mut state, &miner, txs);
        blocks.push(next.encode());
        assert!(ledger.add(next, NOW, WORK));
    };
    (0..=money::MATURITY + 1).for_each(|_| add(&mut ledger, vec![]));
    let out = |value, t_addr| TOutput { value, t_addr };
    let (coins, fee) = choose(&ledger.notes, 0, 5_000_000, 0, 1).unwrap();
    let t_to = vec![out(2_000_000, own[0]), out(3_000_000, own[0])];
    let leave =
        Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond: None, passing: None };
    let (mut tx, _) = spend(&SEED, leave, ledger.anchor(), ledger.end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    let private = Sent { at: 0, ..Sent::of(&tx, 0) };
    ledger.sent = vec![private.clone()];
    assert_eq!(ledger.cancels(&private.key), None, "one with an anchor ends by itself");
    add(&mut ledger, vec![tx]);
    let height = ledger.end.height;
    let paid = |coins: &[Public], to, fee| pay(&SEED, coins, to, None, fee, height, [3; 32]).unwrap();
    let waits = paid(&ledger.public, vec![out(4_990_000, stranger)], 10_000);
    ledger.sent = vec![Sent::of(&waits, height)];
    ledger.paid = vec![Paid { open: true, ..Paid::sent(waits.id(), [0; 64], (4_990_000, 10_000, height), [0; MEMO]) }];
    for _ in 0..AGAIN {
        assert_eq!(ledger.cancels(&waits.id()), None, "it may still be on its way");
        add(&mut ledger, vec![]);
    }
    let (coin, fee) = ledger.cancels(&waits.id()).unwrap();
    assert_eq!((coin.value, ledger.cancelled(&waits.id())), (3_000_000, false), "the largest of its own");
    let all = ledger.public.clone();
    ledger.public.retain(|small| *small == coin);
    for (left, cancels) in [(tx::LEAST, true), (tx::LEAST - 1, false)] {
        ledger.public[0].value = fee + left;
        assert_eq!(ledger.cancels(&waits.id()).is_some(), cancels, "what goes back is what an output holds");
    }
    ledger.public = all;
    let back = paid(&[coin], vec![out(3_000_000 - fee, own[1])], fee);
    assert!(back.fee >= tx::fee_floor(0, back.transparent()), "a node takes it");
    ledger.sent.push(Sent::of(&back, ledger.end.height));
    // The cancel is sent again and the payment is not; neither's coins pay for another till one is mined.
    assert_eq!([&waits, &back].map(|tx| ledger.cancelled(&tx.id())), [true, false]);
    assert!(ledger.cancels(&waits.id()).is_none() && ledger.waits(&ledger.paid[0]) && ledger.loose().count() == 0);
    let [raced, mut early, stored] = [(); 3].map(|()| Ledger::decode(Viewer::new(&SEED, 1), &ledger.encode()).unwrap());
    add(&mut ledger, vec![back]);
    // The store, of an earlier block, lists both still.
    ledger.sent_since(&stored);
    assert!(ledger.sent.is_empty() && !ledger.waits(&ledger.paid[0]) && ledger.paid[0].mined.is_none());
    // Said of it from then on, also by a view that takes it in after the cancel's block, and by one read again.
    let read = || Ledger::decode(Viewer::new(&SEED, 1), &ledger.encode()).unwrap();
    let (kept, mut late) = (read(), read());
    late.paid.clear();
    late.sent_since(&stored);
    assert_eq!([&ledger, &kept, &late, &read().again(None)].map(|view| view.paid[0].ended), [true; 4]);
    let mut held: Vec<u64> = ledger.loose().map(|coin| coin.value).collect();
    held.sort_unstable();
    assert_eq!(held, [2_000_000, 3_000_000 - fee], "all of it is back but the fee");
    assert!(state.admits(&waits, |_| true).is_err(), "and the payment can never be mined");
    // On the same chain with the payment mined first, it stands and the cancel is the one that ends.
    let mut other = state::State::default();
    for bytes in &blocks[..blocks.len() - 1] {
        let next = Block::decode(bytes).unwrap();
        other.apply(&next, &[0; 32], next.header.time, |_| true, &state::Machine::here()).unwrap();
    }
    let height = other.height();
    let next = block(&mut other, &miner, vec![waits]).encode();
    // So it does for a view from before it was made, which takes its block before it takes it in from the store.
    (early.sent, early.paid) = (vec![], vec![]);
    for mut view in [raced, early] {
        assert!(view.add(Block::decode(&next).unwrap(), NOW, WORK));
        view.sent_since(&stored);
        assert_eq!((view.sent.len(), view.paid[0].mined, view.loose().count()), (0, Some(height), 0));
        assert!(!view.paid[0].ended, "its own coins went to itself");
        let again = view.again(None);
        assert_eq!((again.paid[0].mined, again.paid[0].ended), (None, false), "on another chain it is not cancelled");
    }
}

#[test]
#[cfg(feature = "test-network")]
fn audit_161_a_note_worth_no_more_than_its_moves_fee_is_no_move() {
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    ledger.end.height = money::OPENINGS[0].1;
    let fee = fee_at(1, 0, 0, ledger.scale()).unwrap();
    let note = |value, nullifier| {
        let note = Note { value, thing: note::Thing::NONE, rho: [nullifier; 64], memo: [0; MEMO], lock: None };
        let (r, cm2, nullifier, owner) = (Zeroizing::new([0; 64]), [0; 64], [nullifier; 64], [0; 64]);
        let coin =
            Owned { pool: 0, position: 0, height: 1, address: 0, owner, note, r, cm2, nullifier, returned: false };
        (coin, [[0; 64]; DEPTH])
    };
    ledger.notes = vec![note(fee, 1), note(fee + 1, 2)];
    let due: Vec<u64> = ledger.due().iter().map(|(coin, _)| coin.note.value).collect();
    assert_eq!(due, [fee + 1], "the dust first in the notes stops nothing behind it");
}

#[test]
fn wallets_that_last_read_at_different_blocks_of_one_step_save_the_same_block() {
    let step = STEP;
    let saved: Vec<_> = (2 * step + SETTLED as u64..3 * step + SETTLED as u64).map(saved_at).collect();
    assert!(saved.iter().all(|at| *at == Some(2 * step)), "one step, one block");
    assert_eq!(saved_at(3 * step + SETTLED as u64), Some(3 * step));
    assert_eq!((saved_at(SETTLED as u64 - 1), saved_at(SETTLED as u64)), (None, Some(0)));
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    ledger.end.height = 2 * step + 1;
    assert!(rounded(&ledger));
    ledger.end.height += 1;
    assert!(!rounded(&ledger));
}

/// A ledger at `height` with a note of pool 0 for each of `made`, the height it came in at.
fn aged(height: u64, made: &[u64]) -> Ledger {
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    ledger.end.height = height;
    let notes = made.iter().zip(0u64..).map(|(height, n)| {
        let note = Note { value: 1_000_000, thing: note::Thing::NONE, rho: [3; 64], memo: [0; MEMO], lock: None };
        let (r, nullifier) = (Zeroizing::new([0; 64]), hash::hash(hash::Tag::Lot, &[&n.to_le_bytes()]));
        let coin = Owned {
            pool: 0,
            position: n,
            height: *height,
            address: 0,
            owner: [0; 64],
            note,
            r,
            cm2: [0; 64],
            nullifier,
            returned: false,
        };
        (coin, [[0; 64]; DEPTH])
    });
    ledger.notes = notes.collect();
    ledger
}

#[test]
#[cfg(feature = "test-network")]
fn audit_141_a_note_a_payment_made_in_the_pool_before_moves_in_what_is_left_before_its_sealing() {
    // Paid from pool 0 after pool 1 opened: the notes stay in pool 0, made before it is sealed.
    let (start, turn) = money::OPENINGS[0];
    for made in [start, start + 1, turn - LAST - 1, turn - LAST, turn - LAST + 1, turn - 1] {
        let mut ledger = aged(made, &[made; 64]);
        let drawn: Vec<u64> = ledger.notes.iter().map(|(coin, _)| ledger.due_at(coin)).collect();
        let within = if turn - made > LAST { made + 1..turn } else { turn..turn + money::PERIOD };
        assert!(drawn.iter().all(|at| within.contains(at)), "made at {made}: {drawn:?}");
        // Drawn once: as the chain goes on, the height stays.
        for height in (0..20).map(|n| made + (within.end - made) * n / 20) {
            ledger.end.height = height;
            assert!(ledger.notes.iter().zip(&drawn).all(|((coin, _), at)| ledger.due_at(coin) == *at));
            assert_eq!(ledger.due().len(), drawn.iter().filter(|at| **at <= height).count());
        }
        ledger.end.height = within.end;
        assert_eq!(ledger.due().len(), 64, "all at once when their time is past");
    }
    // Spread over what is left, not all close behind the payment.
    let ledger = aged(start, &[start; 64]);
    let late = ledger.notes.iter().filter(|(coin, _)| ledger.due_at(coin) >= start + (turn - start) / 2).count();
    assert!((16..=48).contains(&late), "{late} of 64 in the second half");
}

#[test]
#[cfg(feature = "test-network")]
fn a_person_is_told_when_the_last_note_of_a_sealed_pool_can_move_and_after_how_many_moves() {
    let (opens, sealed) = money::OPENINGS[0];
    // Before its pool is sealed, a payment spends them as they are: no one waits.
    assert_eq!(aged(opens, &[1, 2]).moved_by(), None);
    // Sealed while they aged: both due now, one move each.
    assert_eq!(aged(sealed, &[1, 2]).moved_by(), Some((sealed, 2)));
    // Made in the last block before the sealing: drawn after it, and told as drawn, not as about to move.
    let ledger = aged(sealed, &[1, sealed - 1]);
    let drawn = ledger.due_at(&ledger.notes[1].0);
    assert_eq!(ledger.moved_by(), Some((drawn, 2)));
}

#[test]
#[cfg(feature = "test-network")]
fn notes_of_a_pool_sealed_as_the_next_opens_move_over_a_period_not_at_once() {
    let (opens, sealed) = money::OPENINGS[1];
    assert_eq!(opens, sealed, "the test network's second opening is an emergency's");
    let mut ledger = aged(opens, &[1, 2, 3, 4, 5, 6, 7, 8]);
    for (coin, _) in &mut ledger.notes {
        coin.pool = 1;
        coin.height = opens - 1;
    }
    let drawn: Vec<u64> = ledger.notes.iter().map(|(coin, _)| ledger.due_at(coin)).collect();
    assert!(drawn.iter().all(|at| (opens..opens + money::PERIOD).contains(at)), "{drawn:?}");
    let mut apart = drawn.clone();
    apart.sort_unstable();
    apart.dedup();
    let span = apart[apart.len() - 1] - apart[0];
    assert!(apart.len() >= 4 && span >= money::PERIOD / 2, "spread, not in one block: {drawn:?}");
}

#[test]
fn a_first_relay_not_reached_took_nothing_and_the_payment_may_go_by_another() {
    let place = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let e = hand(place, &[0; 32], None, vec![0; 8], [0; 64]).unwrap_err();
    assert!(untaken(&e), "{e}");
    // `start` tells the person by these first words which of the two may be sent again.
    assert!(!untaken(&Error::other(REFUSED)) && REFUSED.starts_with("relay:"));
    assert!(UNTAKEN.starts_with("relays: no first relay"));
}

#[test]
fn with_one_pool_no_note_moves() {
    if money::OPENINGS.is_empty() {
        let ledger = aged(10 * money::PERIOD, &[1, 2]);
        assert!(ledger.due().is_empty() && ledger.moved_by().is_none() && ledger.movable().next().is_none());
    }
}

/// A transaction sent at the end of `ledger` with its anchor in `pool`, named `key`, that spends `mark`.
fn sending(key: u8, ledger: &Ledger, pool: Option<u32>, mark: Digest) -> Sent {
    Sent { key: [key; 64], at: ledger.end.height, pool, ends: None, aged: None, id: None, spends: vec![mark] }
}

#[test]
fn what_was_sent_reads_back_whole() {
    let ledger = Ledger::new(Viewer::new(&SEED, 1));
    let ended = Sent { ends: Some(9), spends: vec![[4; 64], [5; 64]], ..sending(2, &ledger, Some(3), [0; 64]) };
    let named = Sent { id: Some([8; 64]), ..sending(3, &ledger, Some(0), [6; 64]) };
    let sent = [sending(1, &ledger, None, [3; 64]), named, ended];
    let bytes = sent.iter().flat_map(Sent::encode).collect::<Vec<_>>();
    assert_eq!(Sent::decode(&bytes).unwrap(), sent);
    assert!(Sent::decode(&bytes[..bytes.len() - 1]).is_none());
    // As a store from before the ID was kept wrote it: the count alone, no ID.
    let before = [&[1; 64][..], &[0; 8], &[255; 16], &1u64.to_le_bytes(), &[255; 4], &[3; 64]].concat();
    assert_eq!(Sent::decode(&before).unwrap(), [Sent { at: 0, ..sending(1, &ledger, None, [3; 64]) }]);
}

#[test]
fn a_payment_whose_note_another_transaction_spent_is_not_called_mined() {
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    while ledger.end.height < money::MATURITY + 5 {
        assert!(ledger.add(block(&mut state, &miner, vec![]), NOW, WORK));
    }
    // Two payments from one note, as two programs on one store made them before either was saved.
    let at = ledger.end.height;
    let made = |amount: u64, lot: u8| {
        let (coins, fee) = choose(ledger.free(), 1, amount, 0, 1).unwrap();
        let to = [(keys::address(&[6; 32], 0), amount, [0; MEMO])];
        let pay = Payment { coins: &coins, to: &to, fee, ..Payment::default() };
        let (mut tx, _) = spend(&SEED, pay, ledger.anchor(), at, [lot; 32]).unwrap();
        tx.proof = vec![1];
        (Paid::sent(tx.nullifiers[0], [0; 64], (amount, fee, at), [0; MEMO]), tx)
    };
    let ((paid, ours), (_, theirs)) = (made(7, 2), made(8, 3));
    assert_eq!(ours.nullifiers[0], theirs.nullifiers[0]);
    let sent = Sent::of(&ours, at);
    for (mined, label) in [(ours, Some(at)), (theirs, None)] {
        let (mut ledger, mut state) = (ledger.copied().unwrap(), state.clone());
        (ledger.sent, ledger.paid) = (vec![sent.clone()], vec![paid.clone()]);
        assert!(ledger.add(block(&mut state, &miner, vec![mined]), NOW, WORK));
        assert!(ledger.sent.is_empty(), "it waits no more either way");
        assert_eq!(ledger.paid[0].mined, label, "mined only if the block holds it");
        assert!(label.is_some() || !ledger.waits(&ledger.paid[0]), "the other is shown never to be mined");
    }
}

#[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a root is good for 200 blocks")]
#[test]
fn a_payment_that_ran_out_is_not_called_mined_with_the_next_of_its_note() {
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    while ledger.end.height < money::MATURITY + 5 {
        assert!(ledger.add(block(&mut state, &miner, vec![]), NOW, WORK));
    }
    let note = ledger.free().next().unwrap().0.nullifier;
    let make = |ledger: &Ledger, amount: u64, lot: u8| {
        let (coins, fee) = choose(ledger.free().filter(|(coin, _)| coin.nullifier == note), 1, amount, 0, 1).unwrap();
        let (to, at) = ([(keys::address(&[6; 32], 0), amount, [0; MEMO])], ledger.end.height);
        let pay = Payment { coins: &coins, to: &to, fee, ..Payment::default() };
        let (mut tx, _) = spend(&SEED, pay, ledger.anchor(), at, [lot; 32]).unwrap();
        tx.proof = vec![1];
        let paid = Paid::sent(tx.nullifiers[0], [lot; 64], (amount, fee, at), [0; MEMO]);
        (Paid { id: Some(tx.id()), ..paid }, tx)
    };
    let (first, old) = make(&ledger, 7, 2);
    let (mut early, mut before) = (ledger.copied().unwrap(), state.clone());
    (ledger.sent, ledger.paid) = (vec![Sent::of(&old, first.at)], vec![first.clone()]);
    while !ledger.sent.is_empty() {
        assert!(ledger.waits(&ledger.paid[0]));
        assert!(ledger.add(block(&mut state, &miner, vec![]), NOW, WORK));
    }
    let (second, new) = make(&ledger, 9, 3);
    assert_eq!((first.nullifier, first.id == second.id), (second.nullifier, false));
    // A view that still waits for the first takes the second in beside it.
    let mut behind = ledger.copied().unwrap();
    behind.sent = vec![Sent::of(&old, first.at)];
    (ledger.sent, ledger.paid) = (vec![Sent::of(&new, second.at)], vec![first.clone(), second.clone()]);
    behind.sent_since(&ledger);
    assert_eq!((behind.sent.len(), &behind.paid), (2, &ledger.paid));
    // With their IDs, and as a store from before they were kept lists them.
    for ids in [true, false] {
        let (mut ledger, mut state) = (ledger.copied().unwrap(), state.clone());
        assert_eq!(ledger.paid, [first.clone(), second.clone()], "their IDs are kept");
        if !ids {
            for paid in &mut ledger.paid {
                paid.id = None;
            }
        }
        assert_eq!([0, 1].map(|i| ledger.waits(&ledger.paid[i])), [false, true]);
        let at = ledger.end.height;
        assert!(ledger.add(block(&mut state, &miner, vec![Tx::decode(&new.encode()).unwrap()]), NOW, WORK));
        assert_eq!([0, 1].map(|i| ledger.paid[i].mined), [None, Some(at)]);
        assert!([0, 1].iter().all(|i| !ledger.waits(&ledger.paid[*i])));
    }
    // The second taken back, as one that never left: the first stays in the list.
    ledger.unsend(&Sent::of(&new, second.at));
    assert_eq!((ledger.sent.len(), &ledger.paid[..]), (0, &[first.clone()][..]));

    // On a chain that mined the first after all, that one is told and not the second. With no IDs neither is, and the
    // first is not said to be lost.
    early.sent = vec![Sent::of(&new, second.at)];
    let held = block(&mut before, &miner, vec![Tx::decode(&old.encode()).unwrap()]).encode();
    for ids in [true, false] {
        let mut early = early.copied().unwrap();
        early.paid = [&first, &second].map(|paid| Paid { id: paid.id.filter(|_| ids), ..paid.clone() }).to_vec();
        assert!(!early.unsure(&early.paid[0]), "its note is not spent");
        assert!(early.add(Block::decode(&held).unwrap(), NOW, WORK));
        assert_eq!([0, 1].map(|i| early.paid[i].mined), [ids.then_some(first.at), None]);
        assert_eq!([0, 1].map(|i| early.unsure(&early.paid[i])), [!ids, false]);
    }
    // One that waits in a store from before IDs were kept is one entry, before and after a block takes it.
    let mut waits = early.copied().unwrap();
    (waits.sent, waits.paid) = (vec![Sent::of(&old, first.at)], vec![Paid { id: None, ..first.clone() }]);
    let store = waits.copied().unwrap();
    waits.sent_since(&store);
    assert!(waits.paid.len() == 1 && waits.sent.len() == 1 && waits.waits(&waits.paid[0]));
    assert!(waits.add(Block::decode(&held).unwrap(), NOW, WORK));
    waits.sent_since(&store);
    assert_eq!((waits.sent.len(), waits.paid.len(), waits.paid[0].mined), (0, 1, Some(first.at)));
    // Nor does a merge change its ID, made with the block or after it: the proof's hash stands where the proof was, and
    // a wallet reads the merge as its hash too.
    let mut late = Block::decode(&held).unwrap();
    late.txs[0].proof = old.proof_hash().to_vec();
    late.merge = vec![7; 100];
    let mut with = Block::decode(&late.encode()).unwrap();
    with.header.txs = with.txs_root();
    assert_ne!(with.header.txs, late.header.txs);
    for merged in [late, with] {
        let read = Block::decode_unsigned(&merged.unsigned()).unwrap();
        assert!(read.merge.len() == 64 && read.txs[0].pruned());
        let mut view = store.copied().unwrap();
        view.paid = vec![first.clone()];
        assert!(view.add(read, NOW, WORK));
        assert_eq!((view.sent.len(), view.paid[0].mined), (0, Some(first.at)));
    }
}

#[test]
fn a_note_of_a_payment_that_ran_out_is_not_gone_with_the_next_of_its_first_note() {
    let (mut view, mut kept) = (Ledger::new(Viewer::new(&SEED, 1)), Ledger::new(Viewer::new(&SEED, 1)));
    (view.end.height, kept.end.height) = (100, 100);
    // The old of notes 1 and 2 ran out, the new of 1 and 3 is mined, and a third of note 2 waits.
    let of = |key: u8, id: u8, notes: &[u8]| {
        let spends = notes.iter().map(|note| [*note; 64]).collect();
        Sent { id: Some([id; 64]), spends, ..sending(key, &kept, Some(0), [0; 64]) }
    };
    let (old, new, third) = (of(1, 11, &[1, 2]), of(1, 12, &[1, 3]), of(2, 13, &[2]));
    let paid = Paid::sent([1; 64], [5; 64], (10, 1, 90), [0; MEMO]);
    view.paid = vec![Paid { id: new.id, mined: Some(95), ..paid }];
    kept.sent = vec![old, new, third.clone()];
    view.sent_since(&kept);
    assert_eq!(view.sent, [third], "or its note would pay for another");
    assert!(!view.unsent(&[2; 64]) && view.unsent(&[3; 64]));
}

#[test]
fn a_program_from_before_ids_were_kept_reads_a_store_that_has_them() {
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    let paid = |n: u8, id| Paid { id, ..Paid::sent([n; 64], [n; 64], (10, 1, u64::from(n)), [0; MEMO]) };
    ledger.paid = vec![paid(1, None), paid(2, Some([8; 64])), paid(3, Some([9; 64]))];
    ledger.sent = vec![sending(3, &ledger, Some(0), [7; 64])];
    let read = Ledger::decode(ledger.viewer.clone(), &ledger.encode()).unwrap();
    assert_eq!((read.paid, read.sent), (ledger.paid.clone(), ledger.sent.clone()));
    // To such a program an ID is one more thing sent, which spends nothing, is no payment's and is let go of at once.
    let ids = ledger.paid.iter().enumerate().filter_map(|(at, paid)| Sent::named(at, paid));
    let ids = Sent::decode(&ids.flat_map(|sent| sent.encode()).collect::<Vec<_>>()).unwrap();
    assert_eq!(ids.len(), 2);
    let idle = |sent: &Sent| sent.spends.is_empty() && sent.ends == Some(0) && sent.id.is_none();
    assert!(ids.iter().all(|sent| idle(sent) && !ledger.paid.iter().any(|paid| paid.nullifier == sent.key)));
    // Where it took a payment out of the list, the next, whose own ID it did not keep, is not given that one's.
    let gone = ledger.paid.remove(1);
    ledger.paid[1].id = None;
    ledger.sent.extend(Sent::named(1, &gone));
    let read = Ledger::decode(ledger.viewer.clone(), &ledger.encode()).unwrap();
    assert_eq!((read.paid, read.sent.len()), (ledger.paid.clone(), 1));
}

#[test]
fn a_payment_the_store_lists_and_the_view_does_not_is_taken_in_once() {
    let paid = |n: u8, mined| Paid { mined, ..Paid::sent([n; 64], [n; 64], (10, 1, 99), [0; MEMO]) };
    let (mut view, mut kept) = (Ledger::new(Viewer::new(&SEED, 1)), Ledger::new(Viewer::new(&SEED, 1)));
    view.end.height = 100;
    view.paid = vec![paid(1, Some(50))];
    kept.end.height = view.end.height - SETTLED as u64;
    // The store is of an earlier block: what the view saw mined may still wait there. One payment to two of one
    // address is listed twice.
    kept.paid = vec![paid(1, None), paid(2, None), paid(2, None)];
    kept.sent = vec![sending(1, &kept, Some(0), [5; 64]), sending(2, &kept, Some(0), [6; 64])];
    for _ in 0..2 {
        view.sent_since(&kept);
        assert_eq!(view.paid, [paid(1, Some(50)), paid(2, None), paid(2, None)]);
        assert_eq!(view.sent, kept.sent[1..], "one the view saw mined waits no more");
        assert!(view.waits(&view.paid[1]) && !view.waits(&view.paid[0]));
    }
    // One of a coin the view saw come waits while the view holds the coin, and is over once another took it.
    let coin = Public { tx: [8; 64], index: 1, address: 0, value: 5 };
    view.moves = vec![Move { tx: coin.tx, index: 1, address: 0, value: 5, height: 90, spent: false }];
    kept.sent = vec![sending(4, &kept, None, coin.mark())];
    view.sent_since(&kept);
    assert_eq!(view.sent.len(), 1, "taken by another copy of the wallet");
    view.public = vec![coin];
    view.sent_since(&kept);
    assert_eq!(view.sent.pop().unwrap().key, [4; 64]);
    // A mining reward is seen only as it goes: what spent it tells, and ends what else would have.
    view.moves = vec![Move { tx: [5; 64], index: 0, address: 0, value: 5, height: 95, spent: true }];
    kept.sent = [5, 6].map(|key| Sent { id: Some([key; 64]), ..sending(key, &kept, None, [9; 64]) }).to_vec();
    view.sent_since(&kept);
    assert_eq!(view.sent.len(), 1, "a mined cancel, or the payment it ended");
    // Where another copy of the wallet spent the reward, only the end the view saw tells.
    view.paid.push(Paid { open: true, ended: true, ..paid(7, None) });
    kept.sent = vec![sending(7, &kept, None, [10; 64])];
    view.sent_since(&kept);
    assert_eq!(view.sent.len(), 1, "one that ended");
    // One sent longer ago that the view does not list ran out since the store's block, and holds nothing.
    kept.end.height -= 1;
    kept.sent = vec![sending(3, &kept, Some(0), [7; 64])];
    view.sent_since(&kept);
    assert_eq!(view.sent.len(), 1);
}

#[test]
fn a_shieldings_fee_goes_by_the_amounts_digits_and_is_beside_it() {
    let (two, four, most) = (fee(0, 1, 0).unwrap(), fee(0, 3, 0).unwrap(), fee(0, 15, 0).unwrap());
    // 0.1 was told at the fee of 0.09999, whose digits take a shape of 4.
    assert_eq!((shield_fee(10_000_000, 0, 1), spread(0, 10_000_000, 0, 1)), (Some(two), Some(four)));
    assert_eq!((shield_fee(12_300_000, 0, 1), shield_fee(12_300_000, 0, 16)), (Some(four), Some(16 * four)));
    assert_eq!(shield_fee(u64::MAX, 0, 1), Some(most), "more digits than notes: the last note holds the rest");
    // Told one fee and paid another where the sum with the fee has fewer digits than the amount.
    assert_eq!(shield_fee(9_999_000, 0, 1), Some(four));
}

#[test]
fn a_note_a_stranger_locked_is_no_part_of_the_balance() {
    let (viewer, rho) = (Viewer::new(&SEED, 1), [5; 64]);
    let locked = |hash| {
        let lock = Lock { hash, height: 0, refund: [9; 64], with: LockHash::Sha256 };
        Note { value: 70, thing: note::Thing::NONE, rho, memo: [0; note::MEMO], lock: Some(Terms::Swap(lock)) }
    };
    // The payer can take such a note back at any height: the wallet must not show it as received.
    assert!(!viewer.spendable(&locked([7; 32])));
    assert!(viewer.spendable(&locked(note::locked_by(LockHash::Sha256, &secret(&SEED, &rho)))));
    let mut open = locked([7; 32]);
    open.lock = None;
    assert!(viewer.spendable(&open));

    // One for sale that a stranger pays to the wallet's address is found with its words and without them by nobody.
    let mut wordless = viewer.clone();
    wordless.sales = None;
    let mut on_sale = open.clone();
    on_sale.lock = Some(Terms::Sale([9; 64]));
    for (note, found) in [(&open, 1), (&on_sale, 0)] {
        let (output, _) = crate::spending::made(note, &keys::address(&SEED, 0), None, [3; 32]);
        assert_eq!([&viewer, &wordless].map(|viewer| viewer.scan([(0, &output)]).len()), [found; 2]);
    }
}

#[test]
fn a_backup_wallets_ledger_holds_what_was_saved_and_takes_it_once_the_lock_opens() {
    const HEIR: Seed = [6; 32];
    fn saved(ledger: &Ledger) -> &Coin {
        ledger.notes.iter().find(|(coin, _)| coin.note.lock.is_some()).unwrap()
    }
    let (mut state, miner, backup) = (state::State::default(), keys::address(&SEED, 0), keys::address(&HEIR, 0));
    let (mut ours, mut heir) = (Ledger::new(Viewer::new(&SEED, 1)), Ledger::new(Viewer::new(&HEIR, 1)));
    let mut mine = |txs, ours: &mut Ledger, heir: &mut Ledger| {
        let next = block(&mut state, &miner, txs);
        assert!(heir.add(Block::decode(&next.encode()).unwrap(), NOW, WORK) && ours.add(next, NOW, WORK));
    };
    (0..=money::MATURITY + 1).for_each(|_| mine(vec![], &mut ours, &mut heir));
    let (coins, fee) = choose(&ours.notes, 2, 70, 0, 1).unwrap();
    let pay = Payment { coins: &coins, fee, save: Some((&backup, 70)), ..Payment::default() };
    let (mut tx, _) = spend(&SEED, pay, ours.anchor(), ours.end.height, [2; 32]).unwrap();
    let opens = ours.end.height + SAVE;
    tx.proof = vec![1];
    mine(vec![tx], &mut ours, &mut heir);
    // The saver holds its saved note. The backup holds the same note, as another wallet's.
    let (kept, backed) = (saved(&ours), saved(&heir));
    assert_eq!((heir.notes.len(), backed.0.note.value, backed.0.nullifier), (1, 70, kept.0.nullifier));
    assert!(ours.own(&kept.0) && !heir.own(&backed.0) && backed.0.owner == miner.owner);
    assert!(choose(&heir.notes, 1, 1, 0, 1).is_none(), "a locked note is not chosen for a payment");
    assert_eq!(choose(&ours.notes, 2, 70, 0, 4).unwrap().1, 4 * fee, "a busy chain's fee is the floor's multiple");
    // The view is kept with whose note it is.
    let read = Ledger::decode(Viewer::new(&HEIR, 1), &heir.encode()).unwrap();
    assert!(read.encode() == heir.encode() && !read.own(&read.notes[0].0));
    // The backup takes it from the lock's height, not before: no secret, its own keys.
    let take = |height| {
        let coins = [(&backed.0, backed.1)];
        let pay = Payment { coins: &coins, fee: 1, ..Payment::default() };
        spend(&HEIR, pay, heir.anchor(), height, [3; 32])
    };
    assert!(take(opens - 1).is_none(), "the lock is not open");
    let (taken, witness) = take(opens).unwrap();
    assert_eq!(taken.nullifiers[0], kept.0.nullifier);
    assert!(proof::checks(&prove(taken, 0, &witness), 0));
    // The saver takes it back first: the backup's view lets go of it.
    let back = Payment { coins: &[(&kept.0, kept.1)], fee: 1, ..Payment::default() };
    let (mut tx, _) = spend(&SEED, back, ours.anchor(), ours.end.height, [4; 32]).unwrap();
    tx.proof = vec![1];
    mine(vec![tx], &mut ours, &mut heir);
    assert!(heir.notes.is_empty() && ours.notes.iter().all(|(coin, _)| coin.note.lock.is_none()));
}

#[test]
fn a_swap_note_is_the_payees_with_the_secret_and_the_payers_again_from_its_height() {
    const BOB: Seed = [8; 32];
    fn locked(ledger: &Ledger) -> &Coin {
        ledger.notes.iter().find(|(coin, _)| coin.note.lock.is_some()).unwrap()
    }
    let (mut state, miner, bob) = (state::State::default(), keys::address(&SEED, 0), keys::address(&BOB, 0));
    let (mut alice, mut bobs) = (Ledger::new(Viewer::new(&SEED, 1)), Ledger::new(Viewer::new(&BOB, 1)));
    let mut mine = |txs, alice: &mut Ledger, bobs: &mut Ledger| {
        let next = block(&mut state, &miner, txs);
        assert!(bobs.add(Block::decode(&next.encode()).unwrap(), NOW, WORK) && alice.add(next, NOW, WORK));
    };
    (0..=money::MATURITY + 1).for_each(|_| mine(vec![], &mut alice, &mut bobs));
    let x = [9; 32];
    let (hash, height) = (note::locked_by(LockHash::Keccak256, &x), alice.end.height + 10);
    let swap = Some(Swap::Lock { hash, with: LockHash::Keccak256, height });
    let to = [(bob.clone(), 70, [0; MEMO])];
    let (coins, fee) = choose(&alice.notes, 2, 70, 0, 1).unwrap();
    let pay =
        Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap, save: None, bond: None, passing: None };
    let (mut tx, _) = spend(&SEED, pay, alice.anchor(), alice.end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    mine(vec![tx], &mut alice, &mut bobs);
    // Bob holds the note as his. Alice's view holds it as another's, by the pointer she sent herself.
    let (his, hers) = (locked(&bobs), locked(&alice));
    assert!(bobs.own(&his.0) && !alice.own(&hers.0) && his.0.nullifier == hers.0.nullifier);
    assert_eq!((his.0.note.value, hers.0.note.swap().map(|lock| lock.height)), (70, Some(height)));
    // Bob claims with the secret and no other: the claim shows it, and the chain reads it.
    let claim = |secret| {
        let pay = Payment { coins: &[(&his.0, his.1)], fee: 1, swap: Some(Swap::Claim(secret)), ..Payment::default() };
        spend(&BOB, pay, bobs.anchor(), bobs.end.height, [3; 32])
    };
    assert!(claim([8; 32]).is_none());
    let (claimed, witness) = claim(x).unwrap();
    assert_eq!(claimed.reveal, x);
    let nullifier = claimed.nullifiers[0];
    let claimed = prove(claimed, 0, &witness);
    assert!(proof::checks(&claimed, 0));
    // Alice takes it back from the height, not before, with no secret.
    let refund = |at| {
        let pay = Payment { coins: &[(&hers.0, hers.1)], fee: 1, ..Payment::default() };
        spend(&SEED, pay, alice.anchor(), at, [4; 32])
    };
    assert!(refund(height - 1).is_none());
    assert_eq!(refund(height).unwrap().0.nullifiers[0], nullifier, "one of the two, never both");
    mine(vec![claimed], &mut alice, &mut bobs);
    assert!(alice.shown.contains(&x) && alice.notes.iter().all(|(coin, _)| coin.note.lock.is_none()));
}

#[test]
fn an_escrow_is_the_sellers_with_the_secret_the_arbiter_holds_and_the_buyers_again_from_its_height() {
    const SELLER: Seed = [8; 32];
    const ARBITER: Seed = [10; 32];
    fn locked(ledger: &Ledger) -> &Coin {
        ledger.notes.iter().find(|(coin, _)| coin.note.lock.is_some()).unwrap()
    }
    fn memo(text: &[u8]) -> [u8; MEMO] {
        std::array::from_fn(|i| text.get(i).copied().unwrap_or(0))
    }
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let (seller, arbiter) = (keys::address(&SELLER, 0), keys::address(&ARBITER, 0));
    let mut ledgers = [&SEED, &SELLER, &ARBITER].map(|seed| Ledger::new(Viewer::new(seed, 1)));
    let mut mine = |txs, ledgers: &mut [Ledger; 3]| {
        let next = block(&mut state, &miner, txs);
        assert!(ledgers.iter_mut().all(|ledger| ledger.add(Block::decode(&next.encode()).unwrap(), NOW, WORK)));
    };
    (0..=money::MATURITY + 1).for_each(|_| mine(vec![], &mut ledgers));
    let (now, height) = (ledgers[0].end.height, ledgers[0].end.height + 10);
    let to = [(seller.clone(), 70, memo(b"order 12")), (arbiter, escrow::LEAST, [0; MEMO])];
    let (coins, fee) = choose(&ledgers[0].notes, 3, 70 + escrow::LEAST, 0, 1).unwrap();
    let escrowed = |to: &[(Address, u64, [u8; MEMO])]| {
        let swap = Some(Swap::Escrow { height });
        let pay =
            Payment { coins: &coins, public: &[], to, t_to: vec![], fee, swap, save: None, bond: None, passing: None };
        spend(&SEED, pay, ledgers[0].anchor(), now, [2; 32])
    };
    assert!(escrowed(&to[..1]).is_none(), "an escrow pays the seller and the arbiter");
    assert!(escrowed(&[&to[..], &to[1..]].concat()).is_none(), "and no one else");
    let (mut tx, _) = escrowed(&to).unwrap();
    tx.proof = vec![1];
    mine(vec![tx], &mut ledgers);
    let [buyers, sellers, arbiters] = &ledgers;
    // The seller holds the note, locked, and reads the buyer's memo. The buyer's words make its secret again.
    let (his, theirs) = (locked(sellers), locked(buyers));
    assert!(sellers.swapped(&his.0) && !buyers.own(&theirs.0) && his.0.nullifier == theirs.0.nullifier);
    assert_eq!((his.0.note.value, &his.0.note.memo[..8]), (70, &b"order 12"[..]));
    let secret = *escrow::secret(&SEED, &theirs.0.note.rho);
    let lock = his.0.note.swap().unwrap();
    assert_eq!((lock.hash, lock.height), (note::locked_by(LockHash::Sha256, &secret), height));
    // The arbiter holds the same secret, in a note of the least value; the seller has none until released.
    assert_eq!(arbiters.carried().map(|(_, secret)| secret).collect::<Vec<_>>(), [secret]);
    assert_eq!(arbiters.notes.iter().map(|(coin, _)| coin.note.value).collect::<Vec<_>>(), [escrow::LEAST]);
    assert_eq!(sellers.carried().count(), 0);
    let roles =
        |ledger: &Ledger| ledger.escrows().iter().map(|held| (held.role, held.lock, held.released)).collect::<Vec<_>>();
    let roles: [Vec<_>; 3] = [buyers, sellers, arbiters].map(roles);
    assert_eq!(
        roles,
        [escrow::Role::Buyer, escrow::Role::Seller, escrow::Role::Arbiter].map(|role| vec![(role, lock.hash, false)])
    );
    assert_eq!(
        buyers.escrow_secret(theirs.0.position).map(|(secret, seller)| (*secret, seller)),
        Some((secret, Some(seller.owner)))
    );
    // The seller claims with it. The buyer takes it back from the height, with none.
    let claim = Payment { coins: &[(&his.0, his.1)], fee: 1, swap: Some(Swap::Claim(secret)), ..Payment::default() };
    let (claimed, witness) = spend(&SELLER, claim, sellers.anchor(), sellers.end.height, [3; 32]).unwrap();
    assert!(proof::checks(&prove(claimed, 0, &witness), 0));
    let refund = |at| {
        let coins = [(&theirs.0, theirs.1)];
        let pay = Payment { coins: &coins, fee: 1, ..Payment::default() };
        spend(&SEED, pay, buyers.anchor(), at, [4; 32])
    };
    assert!(refund(height - 1).is_none() && refund(height).is_some());
    // The buyer releases: the secret reaches the seller in a memo, and opens the seller's note there.
    let to = [(seller, escrow::LEAST, escrow::memo(&secret))];
    let (coins, fee) = choose(&buyers.notes, 1, escrow::LEAST, 0, 1).unwrap();
    let pay = Payment { coins: &coins, to: &to, fee, ..Payment::default() };
    let (mut release, _) = spend(&SEED, pay, buyers.anchor(), buyers.end.height, [5; 32]).unwrap();
    release.proof = vec![1];
    // The program lists what it sent, its memo with it: the buyer's view of its own release.
    let (nullifier, height) = (release.nullifiers[0], ledgers[0].end.height);
    ledgers[0].paid.push(Paid::sent(nullifier, to[0].0.owner, (escrow::LEAST, fee, height), to[0].2));
    mine(vec![release], &mut ledgers);
    let opens = |secret: &[u8; 32]| note::locked_by(LockHash::Sha256, secret) == lock_hash(&ledgers[1]);
    assert!(ledgers[1].carried().any(|(_, secret)| opens(&secret)));
    assert!(
        ledgers[..2].iter().all(|ledger| ledger.escrows().iter().all(|held| held.released)),
        "both see it released"
    );
}

#[test]
fn a_note_locked_under_another_hash_to_the_same_bytes_is_no_escrow_of_the_arbiters_secret() {
    // A buyer locks the seller's note under Keccak-256 to the bytes of SHA-256's hash of a secret it gives the
    // arbiter. The secret never opens it, so the seller could never claim; the lists must not show the two alike.
    const SELLER: Seed = [8; 32];
    const ARBITER: Seed = [10; 32];
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let (seller, arbiter) = (keys::address(&SELLER, 0), keys::address(&ARBITER, 0));
    let mut ledgers = [&SEED, &SELLER, &ARBITER].map(|seed| Ledger::new(Viewer::new(seed, 1)));
    let mut mine = |txs, ledgers: &mut [Ledger; 3]| {
        let next = block(&mut state, &miner, txs);
        assert!(ledgers.iter_mut().all(|ledger| ledger.add(Block::decode(&next.encode()).unwrap(), NOW, WORK)));
    };
    (0..=money::MATURITY + 1).for_each(|_| mine(vec![], &mut ledgers));
    let (now, secret) = (ledgers[0].end.height, [9; 32]);
    let swap = Some(Swap::Lock {
        hash: note::locked_by(LockHash::Sha256, &secret),
        with: LockHash::Keccak256,
        height: now + 100,
    });
    let to = [(seller, 70, [0; MEMO])];
    let (coins, fee) = choose(&ledgers[0].notes, 2, 70, 0, 1).unwrap();
    let pay =
        Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap, save: None, bond: None, passing: None };
    let (mut locked, _) = spend(&SEED, pay, ledgers[0].anchor(), now, [2; 32]).unwrap();
    locked.proof = vec![1];
    mine(vec![locked], &mut ledgers);
    let to = [(arbiter, escrow::LEAST, escrow::memo(&secret))];
    let (coins, fee) = choose(&ledgers[0].notes, 1, escrow::LEAST, 0, 1).unwrap();
    let pay = Payment { coins: &coins, to: &to, fee, ..Payment::default() };
    let (mut told, _) = spend(&SEED, pay, ledgers[0].anchor(), ledgers[0].end.height, [3; 32]).unwrap();
    told.proof = vec![1];
    mine(vec![told], &mut ledgers);
    let shown = |ledger: &Ledger| ledger.escrows().iter().map(|held| (held.lock, held.with)).collect::<Vec<_>>();
    let (sellers, arbiters) = (shown(&ledgers[1]), shown(&ledgers[2]));
    assert_eq!(sellers, [(note::locked_by(LockHash::Sha256, &secret), LockHash::Keccak256)]);
    assert_eq!(arbiters, [(sellers[0].0, LockHash::Sha256)], "the same bytes, under another hash");
    assert!(ledgers[1].notes.iter().all(|(coin, _)| !escrow::unlocks(coin, &secret)));
}

#[test]
fn an_item_is_traded_for_a_private_payment_by_two_locks_to_one_secret() {
    const SELLER: Seed = [8; 32];
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let t_addrs = [&SEED, &SELLER].map(|seed| keys::t_address(&keys::transparent(seed, 0)));
    let mut ledgers = [&SEED, &SELLER].map(|seed| Ledger::new(Viewer::new(seed, 1)));
    ledgers.iter_mut().zip(t_addrs).for_each(|(ledger, t_addr)| ledger.t_addrs = vec![t_addr]);
    let mut mine = |txs, ledgers: &mut [Ledger; 2]| {
        let next = block(&mut state, &miner, txs);
        assert!(ledgers.iter_mut().all(|ledger| ledger.add(Block::decode(&next.encode()).unwrap(), NOW, WORK)));
    };
    let kept = |ledger: &Ledger| Ledger::decode(ledger.viewer.clone(), &ledger.encode()).unwrap();
    (0..=money::MATURITY + 1).for_each(|_| mine(vec![], &mut ledgers));
    // The seller has coins in the open, and makes an object of its own.
    let (coins, fee) = choose(&ledgers[0].notes, 0, 3 * money::COIN, 0, 1).unwrap();
    let t_to = vec![TOutput { value: 3 * money::COIN, t_addr: t_addrs[1] }];
    let pay =
        Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond: None, passing: None };
    let (mut tx, _) = spend(&SEED, pay, ledgers[0].anchor(), ledgers[0].end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    mine(vec![tx], &mut ledgers);
    let thing = tx::Asset::Object { issuer: t_addrs[1], marks: 0, data: b"ticket 7".to_vec() };
    let (to, own) = (TOutput { value: thing.deposit(), t_addr: t_addrs[1] }, &ledgers[1].public);
    let made = carry(&SELLER, own, thing.clone(), (to, t_addrs[1]), (50_000, ledgers[1].end.height), [3; 32]);
    mine(vec![made.unwrap()], &mut ledgers);
    assert_eq!(
        ledgers[1].items.iter().map(|(coin, asset)| (coin.value, asset)).collect::<Vec<_>>(),
        [(tx::asset::DEPOSIT, &thing)]
    );
    assert_eq!(kept(&ledgers[1]).items, ledgers[1].items, "kept in the store");

    // The buyer pays privately, locked; the memo names where the item goes and comes back to.
    let height = ledgers[0].end.height + 60;
    let to = [(keys::address(&SELLER, 0), 70, trade::memo(&t_addrs[0], &t_addrs[1]))];
    let (coins, fee) = choose(&ledgers[0].notes, 2, 70, 0, 1).unwrap();
    let swap = Some(Swap::Trade { height });
    let pay =
        Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap, save: None, bond: None, passing: None };
    let (mut tx, _) = spend(&SEED, pay, ledgers[0].anchor(), ledgers[0].end.height, [4; 32]).unwrap();
    tx.proof = vec![1];
    mine(vec![tx], &mut ledgers);
    let [bought, sold] = [&ledgers[0], &ledgers[1]].map(Ledger::trades);
    assert_eq!((bought.len(), sold.len()), (1, 1));
    let trade = sold[0];
    assert!(
        bought[0].buyer && !trade.buyer && Trade { buyer: true, ..trade } == bought[0],
        "one trade, seen from both sides"
    );
    let secret = *ledgers[0].trade_at(trade.place).unwrap().1.unwrap();
    assert_eq!(
        (trade.lock, trade.height, trade.until()),
        (note::locked_by(LockHash::Sha256, &secret), height, height - trade::GAP)
    );
    assert!(ledgers[1].trade_at(trade.place).unwrap().1.is_none(), "the seller has no secret yet");

    // The seller locks the item where the trade says, with the fee of its claim.
    let more = trade::claim_fee(Some(&thing), ledgers[1].end.height, 1).unwrap();
    let (item, plain) = (ledgers[1].items[0].0.clone(), ledgers[1].public.clone());
    let to = TOutput { value: item.value + more, t_addr: trade.at() };
    let lock =
        give(&SELLER, (&item, thing.clone()), &plain, (to, t_addrs[1]), (50_000, ledgers[1].end.height), [5; 32]);
    mine(vec![lock.unwrap()], &mut ledgers);
    assert_eq!(ledgers[1].items.len(), 0, "locked, no longer held");
    let locks = [&ledgers[0], &ledgers[1]].map(|ledger| ledger.locks.clone());
    assert!(
        locks.iter().all(|locks| locks.len() == 1 && locks[0].asset.as_ref() == Some(&thing)),
        "both see it locked"
    );
    assert_eq!(kept(&ledgers[0]).locks, locks[0], "kept in the store");

    // Only the buyer claims, with the secret, below the height; only the seller takes it back, from it.
    let now = ledgers[0].end.height;
    let claim = trade::unlocked(&SEED, &locks[0][0], Ok(secret), (t_addrs[0], more, now), [6; 32]).unwrap();
    let refund = |at| trade::unlocked(&SELLER, &locks[1][0], Err(trade.lock), (t_addrs[1], more, at), [7; 32]).unwrap();
    let authorized = |tx: &Tx, block| tx.t_inputs[0].authorized(&trade.at(), &tx.id(), tx.not_before, block);
    assert!(authorized(&claim, trade.until() - 1) && !authorized(&claim, trade.until()));
    assert!(
        !authorized(&refund(trade.until() - 1), trade.until()) && authorized(&refund(trade.until()), trade.until())
    );
    let wrong = trade::unlocked(&SEED, &locks[0][0], Ok([1; 32]), (t_addrs[0], more, now), [6; 32]).unwrap();
    assert!(!authorized(&wrong, now), "another secret");

    // The claim gives the buyer the item, whole, and shows the seller the secret, with which it takes the payment.
    mine(vec![claim], &mut ledgers);
    assert_eq!(
        ledgers[0].items.iter().map(|(coin, asset)| (coin.value, asset)).collect::<Vec<_>>(),
        [(tx::asset::DEPOSIT, &thing)]
    );
    assert!(ledgers.iter().all(|ledger| ledger.locks.is_empty()));
    assert_eq!(kept(&ledgers[1]).opened, [secret], "kept in the store");
    let (coin, path) = ledgers[1].notes.iter().find(|(coin, _)| coin.position == trade.place).unwrap();
    assert_eq!(ledgers[1].trade_at(trade.place).unwrap().1.as_deref(), Some(&secret));
    let take = Payment { coins: &[(coin, *path)], fee: 1, swap: Some(Swap::Claim(secret)), ..Payment::default() };
    let (mut taken, _) = spend(&SELLER, take, ledgers[1].anchor(), ledgers[1].end.height, [8; 32]).unwrap();
    taken.proof = vec![1];
    mine(vec![taken], &mut ledgers);
    assert!(ledgers.iter().all(|ledger| ledger.trades().is_empty()), "the trade is done");
    assert_eq!(ledgers[1].notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>(), 69);
}

/// An offer is read back from its text, and from no text cut short or changed.
fn crosses_as_text(offer: &sale::Offer) {
    let text = offer.text();
    assert_eq!(sale::Offer::parse(&text).as_ref(), Some(offer));
    let changed =
        [&text[..text.len() - 2], "", "o", &text[1..], &text.replacen('a', "b", 1), &text.replacen('o', "d", 1)];
    assert!(changed.iter().all(|text| sale::Offer::parse(text).is_none()));
}

/// What `ledger` has for sale: each one's place, amount and price.
fn sales(ledger: &Ledger) -> Vec<(u64, u64, u64)> {
    ledger.sales().map(|(coin, price)| (coin.position, coin.note.thing.amount, price)).collect()
}

/// The seller's words alone find the price in the buyer's transaction, and nothing in one of its own.
fn finds_the_price_and_nothing_else(seller: &Ledger, sale: (u64, u64, u64), bought: &Tx, back: &Tx) {
    let mut kept = Ledger::decode(seller.viewer.clone(), &seller.encode()).unwrap();
    assert!(sales(&kept) == [sale] && kept.branches == seller.branches);
    let notes = kept.notes.len();
    let mut paid = kept.sold(std::slice::from_ref(back));
    let mut takes = |output| {
        let found = kept.viewer.scan([(0, output)]);
        kept.taken((0, 0), output, found, &mut None, &mut paid)
    };
    assert!(back.outputs.iter().all(&mut takes));
    assert_eq!((paid.len(), kept.notes.len()), (1, notes + 2), "what it took back and the change");
    // A buyer that makes only the first of the two commitments right has made a note the seller could not keep.
    let mut half = Tx::decode(&bought.encode()).unwrap();
    half.outputs[0].cm2[0] ^= 1;
    let mut paid = kept.sold(std::slice::from_ref(&half));
    let found = kept.viewer.scan([(0, &half.outputs[0])]);
    assert!(kept.taken((0, 0), &half.outputs[0], found, &mut None, &mut paid));
    assert_eq!((paid.len(), kept.notes.len()), (1, notes + 2), "it is not taken for the payment");
}

/// Two of a wallet's five tokens are offered, bought by another wallet in one proven payment, and paid for.
#[test]
fn an_item_is_sold_in_private_to_whoever_has_the_offer() {
    const SELLER: Seed = [8; 32];
    const PRICE: u64 = money::COIN / 2;
    fn made(seed: &Seed, ledger: &Ledger, pay: Payment) -> Option<(Tx, spend::Witness)> {
        spend(seed, pay, ledger.anchor(), ledger.end.height, [2; 32])
    }
    fn unproven(seed: &Seed, ledger: &Ledger, pay: Payment) -> Tx {
        Tx { proof: vec![1], ..made(seed, ledger, pay).unwrap().0 }
    }
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let t_addr = keys::t_address(&keys::transparent(&SELLER, 0));
    let mut ledgers = [&SEED, &SELLER].map(|seed| Ledger::new(Viewer::new(seed, 1)));
    ledgers[1].t_addrs = vec![t_addr];
    let mut filled = false;
    let mut mine = |txs, ledgers: &mut [Ledger; 2]| {
        let next = block(&mut state, &miner, txs);
        // The first of the blocks that only fill the tree goes through the crowds, so that sixteen notes of one payment
        // have been through them. The others are like it and go in as they are: each would take thirty-four crowds.
        let alone = next.txs.iter().any(|tx| tx.outputs.len() == 16) && std::mem::replace(&mut filled, true);
        for ledger in ledgers.iter_mut() {
            assert!(!alone || ledger.add(Block::decode(&next.encode()).unwrap(), NOW, WORK));
            if !alone {
                adds_in_any_crowd(ledger, &next);
            }
        }
    };
    (0..=money::MATURITY + 1).for_each(|_| mine(vec![], &mut ledgers));
    // The seller makes five tokens with coins in the open, and takes them into its private balance.
    let (coins, fee) = choose(&ledgers[0].notes, 0, 3 * money::COIN, 0, 1).unwrap();
    let t_to = vec![TOutput { value: 3 * money::COIN, t_addr }];
    mine(vec![unproven(&SEED, &ledgers[0], Payment { coins: &coins, t_to, fee, ..Payment::default() })], &mut ledgers);
    let token = |amount| Asset::Token(tx::Token { issuer: t_addr, name: [b'a'; 16], marks: 0, places: 0 }, amount);
    let (to, height) = (TOutput { value: 2 * money::COIN, t_addr }, ledgers[1].end.height);
    let minted = carry(&SELLER, &ledgers[1].public, token(5), (to, t_addr), (50_000, height), [3; 32]);
    mine(vec![minted.unwrap()], &mut ledgers);
    let (public, passing) = ([ledgers[1].items[0].0.clone()], Some(Passing::Entering(token(5))));
    let entering = Payment { public: &public, fee: 50_000, passing, ..Payment::default() };
    mine(vec![unproven(&SELLER, &ledgers[1], entering)], &mut ledgers);
    ledgers[1].forms = vec![token(1)];

    // Two of the five go up for sale.
    let place = ledgers[1].things().next().unwrap().0.position;
    let to = [(keys::address(&SELLER, 0), 20_000, [0; MEMO])];
    let moves = |ledger: &Ledger, place, amount, swap| {
        let (coins, fee, _) = holding(&ledger.notes, (place, amount), (1, 20_000, 0), 1).unwrap();
        let passing = Some(Passing::Paid(amount));
        unproven(&SELLER, ledger, Payment { coins: &coins, to: &to, fee, swap, passing, ..Payment::default() })
    };
    let up = moves(&ledgers[1], place, 2, Some(Swap::Sale { price: PRICE }));
    mine(vec![up], &mut ledgers);
    let [(place, 2, PRICE)] = sales(&ledgers[1])[..] else { panic!("two for sale") };
    let on_sale = ledgers[1].notes.iter().find(|(coin, _)| coin.position == place).unwrap();
    assert!(ledgers[1].own(&on_sale.0) && !ledgers[1].swapped(&on_sale.0));
    assert!(on_sale.0.owner != keys::address(&SELLER, 0).owner, "an offer names no address of the wallet's");
    let at = |rho| ledgers[1].viewer.sales.as_ref().unwrap().at(rho);
    assert!(at(&on_sale.0.note.rho).1 == on_sale.0.owner && at(&[0; 64]).1 != on_sale.0.owner, "nor two one address");
    assert!(choose([on_sale], 1, 1, 0, 1).is_none(), "no payment of coins takes it");
    assert!(sales(&ledgers[0]).is_empty() && ledgers[0].things().next().is_none());

    // The offer crosses as text. Written early, it is good until its branch of the tree is full; written then, for good.
    let (early, lacks) = ledgers[1].offer_of(place).unwrap();
    assert!(lacks > 0 && ledgers[1].offer_of(place + 1).is_none());
    crosses_as_text(&early);
    assert!(ledgers[0].offered(&early).is_some());
    // By payments of sixteen notes, for a chain that stays short.
    while ledgers[1].offer_of(place).unwrap().1 > 0 {
        let to = vec![(miner.clone(), 1, [0; MEMO]); 15];
        let (coins, fee) = choose(&ledgers[0].notes, 15, 15, 0, 1).unwrap();
        let fills = Payment { coins: &coins, to: &to, fee, ..Payment::default() };
        mine(vec![unproven(&SEED, &ledgers[0], fills)], &mut ledgers);
    }
    let (offer, _) = ledgers[1].offer_of(place).unwrap();
    assert!(ledgers[0].offered(&early).is_none() && offer != early);
    (0..5).for_each(|_| mine(vec![], &mut ledgers));
    assert!(ledgers[0].offered(&offer).is_some());
    let other = |change: &dyn Fn(&mut sale::Offer)| {
        let mut other = offer.clone();
        change(&mut other);
        ledgers[0].offered(&other).is_none()
    };
    assert!(other(&|offer| offer.price -= 1) && other(&|offer| offer.value += 1));
    assert!(other(&|offer| offer.place[1][0] ^= 1));
    assert!(other(&|offer| offer.asset = token(3)), "more than its note holds");

    // The buyer's one transaction pays and takes it, with a proof any node checks.
    let buys = |ledger: &Ledger, price, place| {
        let item = ledger.offered(&offer).unwrap();
        let notes = std::iter::once(&item).chain(&ledger.notes);
        let (coins, fee, paid) = holding(notes, (item.0.position, 2), (1, PRICE, 0), 1).unwrap();
        assert_eq!(paid, PRICE);
        let swap = Some(Swap::Buy { price, place });
        made(&SEED, ledger, Payment { coins: &coins, fee, swap, ..Payment::default() })
    };
    assert!(buys(&ledgers[0], PRICE - 1, offer.place).is_none(), "for less");
    assert!(buys(&ledgers[0], PRICE, [offer.place[0], [0; 64]]).is_none(), "to another place");
    let (bought, witness) = buys(&ledgers[0], PRICE, offer.place).unwrap();
    let bought = prove(bought, 0, &witness);
    assert!(proof::checks(&bought, 0));
    assert_eq!((bought.nullifiers.len(), bought.outputs.len()), (2, 2), "of a payment's shape");
    // Taken back instead, it shows the same nullifier: one of the two, never both.
    let back = moves(&ledgers[1], place, 2, None);
    assert_eq!(back.nullifiers[0], bought.nullifiers[0]);

    finds_the_price_and_nothing_else(&ledgers[1], (place, 2, PRICE), &bought, &back);
    mine(vec![bought], &mut ledgers);
    let holds = |ledger: &Ledger| ledger.notes.iter().map(|(coin, _)| coin.note.thing.amount).sum::<u64>();
    assert_eq!([holds(&ledgers[0]), holds(&ledgers[1])], [2, 3]);
    let seller = &ledgers[1];
    let (paid, path) = seller.notes.iter().find(|(coin, _)| coin.note.value == PRICE).unwrap();
    assert!(sales(seller).is_empty() && paid.address == 0 && paid.note.lock.is_none() && !seller.change(paid));
    // It is the seller's to spend like any note.
    let (to, coins) = ([(keys::address(&SEED, 0), PRICE - 1_000, [0; MEMO])], [(paid, *path)]);
    let spent = unproven(&SELLER, seller, Payment { coins: &coins, to: &to, fee: 1_000, ..Payment::default() });
    mine(vec![spent], &mut ledgers);
}

/// The key of the tests' private contract.
const CONTRACT: [u8; 32] = [7; 32];

/// A private contract of the escrow's rule that begins at the height `from`, once it has crossed as text.
fn escrow(from: u64) -> crate::ruled::Contracted {
    use crate::ruled::{Contracted, decode, encode};
    let rule = ::rule::text::Rule::read(include_str!("../../rule/rules/escrow.rule")).unwrap();
    let text = Contracted::new(rule, CONTRACT, from).text();
    let changed = [&text[..text.len() - 2], "", "c", &text[1..], &text.replacen("07", "08", 1)];
    assert!(changed.iter().all(|text| Contracted::parse(text).is_none()));
    let mut kept = encode(&[Contracted::parse(&text).unwrap()]);
    assert!(decode(&kept).is_some());
    kept[0] += 1;
    assert!(decode(&kept).is_none(), "its program made in another way");
    Contracted::parse(&text).unwrap()
}

/// What `viewer` finds in `blocks`, with no contract known to it.
fn found(viewer: &Viewer, blocks: &[Vec<u8>]) -> Ledger {
    let mut ledger = Ledger::new(viewer.clone());
    assert!(blocks.iter().all(|block| ledger.add(Block::decode(block).unwrap(), NOW, WORK)));
    assert!(ledger.contracts.is_empty());
    ledger
}

/// What a call takes at one place and leaves at the other comes back to who paid it in, whose wallet still finds it.
#[test]
fn a_private_contracts_note_keeps_its_way_back_at_the_other_place() {
    use crate::ruled::{Calling, Contracted, Goes, call};
    use ::rule::text::Rule;
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let rule = Rule::read("state count\nneed taken + taken2 = 1 and goes_on + goes_on2 = 1").unwrap();
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1)).following(vec![Contracted::new(rule, CONTRACT, 0)], None);
    let mut mine = |txs, ledger: &mut Ledger| {
        let next = block(&mut state, &miner, txs).encode();
        assert!(ledger.add(Block::decode(&next).unwrap(), NOW, WORK));
    };
    (0..=money::MATURITY + 2).for_each(|_| mine(vec![], &mut ledger));
    let (fee, sum, until) = (fee(4, 3, 0).unwrap(), money::COIN / 4, ledger.end.height + 90);
    let goes = |place: usize, count| {
        let mut state = [0; 16];
        state[0] = count;
        std::array::from_fn(|at| (at == place).then_some(Goes { state, value: sum, amount: 0 }))
    };
    let calls = |ledger: &Ledger, taken, next, nonce| {
        let known = &ledger.contracts[0];
        let mut places = [None; 2];
        if let Some(place) = taken {
            places[place] = known.held.first();
        }
        let coins = ledger.notes.iter().rev().take(1).map(|(coin, path)| (coin, *path)).collect();
        // What it says of the height is said only of a note that follows none.
        let until = if taken.is_none() { until } else { 5 };
        let calling =
            Calling { contract: &known.contract, taken: places, next, until, told: [0; 16], coins, to: None, fee };
        let made = call(&SEED, &calling, ledger.anchor(), ledger.end.height, [nonce; 32]);
        Tx { proof: vec![1], ..made.unwrap().0 }
    };
    // Paid in at the first place, on to the second, and back to the first.
    for (nonce, taken, next) in [(1, None, 0), (2, Some(0), 1), (3, Some(1), 0)] {
        let tx = calls(&ledger, taken, goes(next, u64::from(nonce)), nonce);
        mine(vec![tx], &mut ledger);
        assert_eq!(ledger.contracts[0].held[0].0[0], u64::from(nonce));
        let [(coin, _)] = &ledger.backs[..] else { panic!("one comes back after call {nonce}") };
        assert!(matches!(&coin.note.lock, Some(Terms::Rule(back)) if back.height == until));
        let paid_in = if nonce == 1 { vec![coin.nullifier] } else { vec![] };
        assert_eq!(ledger.contracts[0].paid_in, paid_in);
        let kept = Ledger::decode(ledger.viewer.clone(), &ledger.encode()).unwrap();
        assert_eq!(kept.contracts[0].paid_in, paid_in);
    }
}

/// A sum held between a buyer, a seller and a judge by a rule as text: paid in, released, taken, and one no one called
/// for taken back.
#[test]
fn a_private_contract_is_paid_into_called_and_left() {
    use crate::ruled::{Calling, Contracted, Goes, call, listed, name, secret};
    use ::rule::text::Rule;
    const BEN: Seed = [8; 32];
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let mut ledgers = [&SEED, &BEN].map(|seed| Ledger::new(Viewer::new(seed, 1)));
    let mut blocks: Vec<Vec<u8>> = vec![];
    let mut mine = |txs, ledgers: &mut [Ledger; 2]| {
        let next = block(&mut state, &miner, txs);
        for ledger in ledgers.iter_mut() {
            adds_in_any_crowd(ledger, &next);
        }
        blocks.push(next.encode());
    };
    (0..=money::MATURITY + 2).for_each(|_| mine(vec![], &mut ledgers));

    let from = ledgers[0].end.height;
    let given = || escrow(from);
    let mut ledgers = ledgers.map(|ledger| ledger.following(vec![given()], None));
    assert!(ledgers.iter().all(|ledger| ledger.contracts.len() == 1 && ledger.end.height > money::MATURITY));

    let [buyer, seller, judge] = [&SEED, &BEN, &[9; 32]].map(|seed| secret(seed, &CONTRACT));
    let mut begun = [0; 16];
    for (words, who) in begun.as_chunks_mut::<4>().0.iter_mut().zip([&buyer, &seller, &judge]) {
        words.copy_from_slice(&name(who)[..4]);
    }
    let (fee, sum) = (fee(4, 3, 0).unwrap(), money::COIN / 4);
    // Paid in, to come back at the height `until`.
    let pays = |ledger: &Ledger, until, nonce| {
        let next = [Some(Goes { state: begun, value: sum, amount: 0 }), None];
        let coins = ledger.notes.iter().rev().take(1).map(|(coin, path)| (coin, *path)).collect();
        let contract = &given().contract;
        let calling = Calling { contract, taken: [None; 2], next, until, told: *buyer, coins, to: None, fee };
        let made = call(&SEED, &calling, ledger.anchor(), ledger.end.height, [nonce; 32]);
        Tx { proof: vec![1], ..made.unwrap().0 }
    };
    let until = ledgers[0].end.height + 20;
    let paid = pays(&ledgers[0], until, 1);
    mine(vec![paid], &mut ledgers);
    assert!(ledgers.iter().all(|ledger| matches!(&ledger.contracts[0].held[..], [(state, (coin, _))]
        if *state == begun && coin.note.value == sum)));
    assert_eq!([ledgers[0].backs.len(), ledgers[1].backs.len()], [1, 0]);
    assert!(ledgers[1].notes.is_empty(), "nothing in it is Ben's yet");

    // One of `seed` calls it: what it goes on in, and whether the caller's own coins pay.
    let calls = |seed: &Seed, ledger: &Ledger, next: Option<Goes>, own: bool, nonce| {
        let known = &ledger.contracts[0];
        let coins = ledger.notes.iter().take(usize::from(own)).map(|(coin, path)| (coin, *path)).collect();
        let (taken, told) = ([known.held.first(), None], *secret(seed, &CONTRACT));
        let calling =
            Calling { contract: &known.contract, taken, next: [next, None], until: 0, told, coins, to: None, fee };
        let list = listed(&calling, ledger.end.height, &keys::address(seed, 0).owner);
        let holds = known.rule.asked(&list).all(|(_, holds)| holds);
        let made = call(seed, &calling, ledger.anchor(), ledger.end.height, [nonce; 32]);
        assert_eq!(holds, made.is_some(), "what a person is told is what the rule says");
        made
    };
    let mut released = begun;
    released[12] = 1;
    let on = |state, value| Some(Goes { state, value, amount: 0 });
    assert!(calls(&BEN, &ledgers[1], None, false, 2).is_none(), "not released");
    assert!(calls(&SEED, &ledgers[0], None, true, 2).is_none(), "nor given back");
    assert!(calls(&SEED, &ledgers[0], on(released, sum - 1), true, 2).is_none(), "less than it held");
    let (tx, witness) = calls(&SEED, &ledgers[0], on(released, sum), true, 2).unwrap();
    let release = prove(tx, 0, &witness);
    assert!(proof::checks(&release, 0) && release.outputs.len() == 4);
    mine(vec![release], &mut ledgers);
    assert!(ledgers.iter().all(|ledger| ledger.contracts[0].held[0].0 == released));
    assert_eq!(ledgers[0].backs.len(), 1, "it goes on, and comes back to who paid it in");

    // A view kept, and one that read past where the contract begins, come to the same.
    let same = |one: &Ledger, two: &Ledger| one.encode() == two.encode();
    let kept = ledgers.each_ref().map(|ledger| Ledger::decode(ledger.viewer.clone(), &ledger.encode()).unwrap());
    assert!(kept.iter().zip(&ledgers).all(|(kept, ledger)| same(kept, ledger)));

    // The seller has no coins of its own: what it takes pays the fee.
    let (taken, _) = calls(&BEN, &ledgers[1], None, false, 3).unwrap();
    mine(vec![Tx { proof: vec![1], ..taken }], &mut ledgers);
    assert!(ledgers.iter().all(|ledger| ledger.contracts[0].held.is_empty() && ledger.backs.is_empty()));
    assert!(matches!(&ledgers[1].notes[..], [(coin, _)] if coin.note.value == sum - fee));

    // Paid in again and never called, it is the buyer's from its height, and the words alone find it.
    let until = ledgers[0].end.height + 3;
    let paid = pays(&ledgers[0], until, 4);
    mine(vec![paid], &mut ledgers);
    let returns = |ledger: &Ledger| {
        let (coin, path) = &ledger.backs[0];
        let to = [(keys::address(&SEED, 0), sum - 1_000, [0; MEMO])];
        let pay = Payment { coins: &[(coin, *path)], to: &to, fee: 1_000, ..Payment::default() };
        spend(&SEED, pay, ledger.anchor(), ledger.end.height, [5; 32])
    };
    while ledgers[0].end.height < until {
        assert!(returns(&ledgers[0]).is_none(), "not yet");
        mine(vec![], &mut ledgers);
    }
    let (back, witness) = returns(&ledgers[0]).unwrap();
    let back = prove(back, 0, &witness);
    assert!(proof::checks(&back, 0));
    let held = ledgers[0].contracts[0].held.len();
    mine(vec![back], &mut ledgers);
    assert_eq!((held, ledgers[1].contracts[0].held.len()), (1, 0), "the contract sees it leave");
    let before = blocks.len() - 1;
    let late = found(&ledgers[0].viewer, &blocks[..before]);
    assert!(matches!(&late.backs[..], [(coin, _)] if coin.note.value == sum), "the words alone find it");
    // Another rule shown under the same key finds none of the notes.
    let other = Rule::read(include_str!("../../rule/rules/allowance.rule")).unwrap();
    let mut fooled = found(&ledgers[0].viewer, &[]).following(vec![Contracted::new(other, CONTRACT, 0)], None);
    assert!(blocks[..before].iter().all(|block| fooled.add(Block::decode(block).unwrap(), NOW, WORK)));
    assert!(fooled.contracts[0].held.is_empty());
    let mut again = late.following(vec![given()], None);
    assert_eq!(again.end.height, 0, "read again, as the contract began before");
    assert!(blocks.iter().all(|block| again.add(Block::decode(block).unwrap(), NOW, WORK)));
    assert!(same(&again, &ledgers[0]));
}

/// What lies at the address made for a site is the wallet's, as its coins there are.
#[test]
fn a_thing_at_the_address_made_for_a_site_is_found() {
    let (mut ledger, site, address) = (Ledger::new(Viewer::new(&SEED, 1)), SITES.start + 5, [8; keys::T_ADDR]);
    ledger.sites.lock().unwrap().push((site, address));
    let thing = tx::Asset::Object { issuer: [9; keys::T_ADDR], marks: 0, data: b"ticket 7".to_vec() };
    let made = vec![TOutput { value: tx::asset::DEPOSIT, t_addr: address }];
    let mut tx = crate::public::open(made, None, 5, 1);
    tx.carried = vec![(0, thing.clone())];
    let coin = Public { tx: tx.id(), index: 0, address: site, value: tx::asset::DEPOSIT };
    ledger.traded(&[tx], &Came::new(), &HashSet::new());
    assert_eq!(ledger.items, [(coin, thing)]);
    assert!(ledger.holds(&address) && !ledger.holds(&[9; keys::T_ADDR]));
}

#[test]
fn a_trades_memo_names_its_two_addresses_only_under_its_mark() {
    let (to, from) = ([1; keys::T_ADDR], [2; keys::T_ADDR]);
    assert_eq!(trade::terms(&trade::memo(&to, &from)), Some((to, from)));
    let mut other = trade::memo(&to, &from);
    other[..5].copy_from_slice(b"iten ");
    assert_eq!(trade::terms(&other), None);
    assert_eq!(trade::terms(&escrow::memo(&[3; 32])), None);
}

/// The hash of the one locked note `ledger` holds.
fn lock_hash(ledger: &Ledger) -> [u8; 32] {
    let locked = ledger.notes.iter().find_map(|(coin, _)| coin.note.swap());
    locked.unwrap().hash
}

#[test]
fn a_memo_carries_an_escrows_secret_only_under_its_mark() {
    let memo = |text: &[u8]| -> [u8; MEMO] { std::array::from_fn(|i| text.get(i).copied().unwrap_or(0)) };
    let secret = [7; 32];
    assert_eq!(escrow::carried(&escrow::memo(&secret)), Some(secret));
    assert_eq!(escrow::carried(&memo(b"escrow s0")), None);
    assert_eq!(escrow::carried(&memo(crate::lock_text('s', &secret).as_bytes())), None, "no mark, no secret");
    let mut changed = escrow::memo(&secret);
    changed[10] ^= 1;
    assert_eq!(escrow::carried(&changed), None, "the checksum holds");
}

/// The placeholder treasury's wallet (`coinbase::TREASURY`): its share of each block is a public coin of its
/// own, which it shields like any other.
#[test]
fn the_treasurys_wallet_finds_its_share_and_shields_it() {
    const TREASURY: Seed = [0x69; 32];
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let mut theirs = Ledger::new(Viewer::new(&TREASURY, 1));
    theirs.t_addrs = vec![coinbase::TREASURY];
    let mut add = |theirs: &mut Ledger, txs| assert!(theirs.add(block(&mut state, &miner, txs), NOW, WORK));
    (0..=coinbase::vests(2, 0)).for_each(|_| add(&mut theirs, vec![]));
    let shares: Vec<u64> = theirs.public.iter().map(|coin| coin.value).collect();
    let half = |h| money::treasury(h) / 2;
    assert_eq!(shares, [half(1), half(2)], "genesis pays no one; each first half vests in turn");
    let fee = fee(0, 0, tx::open_bytes(2, 1, 0, 0)).unwrap();
    let shield = Payment { public: &theirs.public, fee, ..Payment::default() };
    let (mut tx, _) = spend(&TREASURY, shield, theirs.anchor(), theirs.end.height, [3; 32]).unwrap();
    tx.proof = vec![1];
    add(&mut theirs, vec![tx]);
    let next = coinbase::vested(theirs.end.height - 1).len();
    assert_eq!(theirs.public.len(), next, "the two shielded, the coin that block vests, if one, in their place");
    // Shielded in common values, so no later spend shows the two coins' sum.
    assert_eq!(theirs.notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>(), half(1) + half(2) - fee);
}

/// `shield-to`: public coins pay others' private addresses a note each in one transaction, the change in the open.
#[test]
fn public_coins_pay_private_addresses_a_note_each_and_keep_the_change_in_the_open() {
    const THEIRS: Seed = [0x42; 32];
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let t_addr = keys::t_address(&keys::transparent(&SEED, 0));
    let (mut ours, mut theirs) = (Ledger::new(Viewer::new(&SEED, 1)), Ledger::new(Viewer::new(&THEIRS, 3)));
    ours.t_addrs = vec![t_addr];
    let mut add = |ours: &mut Ledger, theirs: &mut Ledger, txs| {
        let next = block(&mut state, &miner, txs).encode();
        assert!(
            ours.add(Block::decode(&next).unwrap(), NOW, WORK) && theirs.add(Block::decode(&next).unwrap(), NOW, WORK)
        );
    };
    (0..=money::MATURITY + 1).for_each(|_| add(&mut ours, &mut theirs, vec![]));
    let (coins, fee) = choose(&ours.notes, 0, 3 * money::COIN, 0, 1).unwrap();
    let t_to = vec![TOutput { value: 3 * money::COIN, t_addr }];
    let leave =
        Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond: None, passing: None };
    let (mut tx, _) = spend(&SEED, leave, ours.anchor(), ours.end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    add(&mut ours, &mut theirs, vec![tx]);

    let (amounts, change_addr) = ([money::COIN, money::COIN / 2, money::COIN / 4], [8; keys::T_ADDR]);
    let (amount, height) = (amounts.iter().sum(), ours.end.height);
    let loose: Vec<Public> = ours.loose().cloned().collect();
    assert!(gather(&loose, amount, 15, height, 1).is_some() && gather(&loose, amount, 16, height, 1).is_none());
    let (public, fee) = gather(&loose, amount, 3, height, 1).unwrap();
    assert_eq!(fee, crate::fee(0, 3, tx::open_bytes(1, 1, 1, height)).unwrap(), "three notes' shape, one coin");
    let change = 3 * money::COIN - amount - fee;
    let to: Vec<_> = (0..3).map(|i| (keys::address(&THEIRS, i), amounts[i as usize], [0; MEMO])).collect();
    let t_to = vec![TOutput { value: change, t_addr: change_addr }];
    let paying =
        Payment { coins: &[], public: &public, to: &to, t_to, fee, swap: None, save: None, bond: None, passing: None };
    let (mut tx, _) = spend(&SEED, paying, ours.anchor(), ours.end.height, [3; 32]).unwrap();
    assert_eq!((tx.t_outputs.len(), tx.t_outputs[0].value), (1, change), "only the change is in the open");
    tx.proof = vec![1];
    // The change goes to the address the other wallet made for a site while its chain is read.
    let (site, id) = (SITES.start + 5, tx.id());
    Arc::clone(&theirs.sites).lock().unwrap().push((site, change_addr));
    add(&mut ours, &mut theirs, vec![tx]);
    assert!(ours.public.is_empty(), "the coin is spent, its change at an address the wallet was not told of");
    assert_eq!(theirs.public, [Public { tx: id, index: 0, address: site, value: change }], "found from the next block");
    assert_eq!((theirs.payable(site), theirs.next(0)), (Some(change_addr), 0), "and it is no change of theirs");
    let notes: Vec<u64> = theirs.notes.iter().map(|(coin, _)| coin.note.value).filter(|value| *value > 0).collect();
    assert_eq!(notes, amounts, "theirs, a note to each address");
}

#[test]
fn a_ledger_follows_public_coins_and_finds_what_a_disclosure_shows() {
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let t_addr = keys::t_address(&keys::transparent(&SEED, 0));
    let (mut ours, mut blocks) = (Ledger::new(Viewer::new(&SEED, 1)), vec![]);
    ours.t_addrs = vec![t_addr];
    let mut add = |ours: &mut Ledger, txs| {
        let next = block(&mut state, &miner, txs);
        blocks.push(next.encode());
        assert!(ours.add(next, NOW, WORK));
    };
    (0..=money::MATURITY + 1).for_each(|_| add(&mut ours, vec![]));
    let (coins, fee) = choose(&ours.notes, 0, 3 * money::COIN, 0, 1).unwrap();
    let t_to = vec![TOutput { value: 3 * money::COIN, t_addr }];
    let leave =
        Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond: None, passing: None };
    let (mut tx, _) = spend(&SEED, leave, ours.anchor(), ours.end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    let id = tx.id();
    add(&mut ours, vec![tx]);
    assert_eq!(ours.public, [Public { tx: id, index: 0, address: 0, value: 3 * money::COIN }]);
    let kept = Ledger::decode(Viewer::new(&SEED, 1), &ours.encode()).unwrap();
    assert!(kept.public == ours.public && kept.t_addrs == ours.t_addrs && kept.encode() == ours.encode());
    let mut sent = Ledger::decode(Viewer::new(&SEED, 1), &ours.encode()).unwrap();
    sent.sent.push(sending(1, &ours, None, ours.public[0].mark()));
    let sent = Ledger::decode(Viewer::new(&SEED, 1), &sent.encode()).unwrap();
    assert_eq!((sent.loose().count(), sent.public.len()), (0, 1), "a coin a payment sent spends waits with it");
    let mut view = Ledger::decode(Viewer::new(&SEED, 1), &ours.encode()).unwrap();
    assert_eq!(view.loose().count(), 1);
    view.sent_since(&sent);
    assert_eq!(view.loose().count(), 0, "at once in the view the app is shown");
    let other = Public { index: 1, ..ours.public[0].clone() };
    assert_ne!(other.mark(), ours.public[0].mark());
    view.bond_addrs = vec![[7; keys::T_ADDR]];
    let again = view.again(None);
    assert_eq!(again.bond_addrs, [[7; keys::T_ADDR]], "its bonds' addresses are looked for there too");
    assert!(again.t_addrs == ours.t_addrs && again.sent == sent.sent, "on another chain it may be mined too");

    let shield = || Payment { public: &ours.public, fee, ..Payment::default() };
    let made = |randomness| spend(&SEED, shield(), ours.anchor(), ours.end.height, randomness).unwrap().0;
    let mut tx = made([3; 32]);
    let twice = made([4; 32]);
    assert_eq!(twice.nullifiers, tx.nullifiers, "made again, it shows no new notes of value 0");
    assert!(twice.outputs[0].cm != tx.outputs[0].cm && tx.nullifiers[0] != tx.nullifiers[1]);
    tx.proof = vec![1];
    ours.sent = sent.sent;
    let (first, made_by) = (tx.nullifiers[0], u32::try_from(tx.outputs.len()).unwrap());
    add(&mut ours, vec![tx]);
    assert!(ours.public.is_empty(), "spent, so no longer the wallet's");
    // In common values: the notes the shielding made are its coins less the fee.
    let made = ours.notes.iter().filter(|(coin, _)| (0..made_by).any(|i| note::rho(&first, i) == coin.note.rho));
    assert_eq!(made.map(|(coin, _)| coin.note.value).sum::<u64>(), 3 * money::COIN - fee, "shielded");

    // Someone shown a payment reads the chain for its commitment, at its place.
    let shown = Disclosure::of(&SEED, &ours.notes.last().unwrap().0).unwrap();
    let mut reader = Ledger::new(Viewer::new(&SEED, 0));
    reader.sought = vec![(shown.position, shown.cm()), (shown.position + 1, shown.cm())];
    assert!(blocks.iter().all(|bytes| reader.add(Block::decode(bytes).unwrap(), NOW, WORK)));
    assert_eq!(reader.sought, [(shown.position + 1, shown.cm())]);
}

#[test]
fn amounts_are_written_in_coins() {
    #[rustfmt::skip]
    let written = [
        ("0",          Some(0)),
        ("2.5",        Some(250_000_000)),
        ("0.00000001", Some(1)),
        ("25",         Some(25 * money::COIN)),
        ("3.",         Some(3 * money::COIN)),
        ("",           None),
        (".5",         None),
        ("1.000000001", None),
        ("-1",         None),
        ("1e3",        None),
        ("184467440738", None),
    ];
    for (text, units) in written {
        assert_eq!(amount(text), units, "{text}");
    }
    assert_eq!(
        (coins(250_000_000), coins(1), coins(25 * money::COIN), coins(0)),
        ("2.5".into(), "0.00000001".into(), "25".into(), "0".into())
    );
    assert_eq!(amount(&coins(u64::MAX)), Some(u64::MAX));
}

#[test]
fn transparent_coins_are_shielded_and_notes_leave_in_the_open() {
    let t_addr = keys::t_address(&keys::transparent(&SEED, 3));
    let public = [Public { tx: [5; 64], index: 1, address: 3, value: 50 }];
    let shield = Payment { public: &public, fee: 4, ..Payment::default() };
    let (tx, witness) = spend(&SEED, shield, [0; 64], 8, [2; 32]).unwrap();
    assert!(tx.t_inputs[0].authorized(&t_addr, &tx.id(), 0, 0) && tx.nullifiers.len() == 2);
    let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&tx.outputs));
    assert_eq!(found.iter().map(|coin| coin.note.value).collect::<Vec<_>>(), [40, 6], "in common values");
    assert_eq!(spread(0, 5_600, 0, 1), fee(0, 1, 0), "4,600 left, two digits: a shape of 2");
    assert_eq!(spread(0, 4_070_301 + fee(0, 3, 0).unwrap(), 0, 1), fee(0, 3, 0), "three digits, a shape of 4");
    let proven = prove(tx, 50, &witness);
    assert!(proof::checks(&proven, 50) && !proof::checks(&proven, 51));

    let (anchor, paths) = planted(&proven.outputs);
    let t_to = vec![TOutput { value: 30, t_addr }];
    let leave = Payment { coins: &[(&found[0], paths[0])], t_to, fee: 4, ..Payment::default() };
    let (tx, witness) = spend(&SEED, leave, anchor, 9, [3; 32]).unwrap();
    let change = Viewer::new(&SEED, 1).scan((0u64..).zip(&tx.outputs));
    assert_eq!((tx.t_out(), change[0].note.value), (30, 6), "the note of 40 less 30 and the fee");
    assert!(proof::checks(&prove(tx, 0, &witness), 0));
}

#[test]
fn a_saved_note_is_spent_with_its_secret() {
    let backup = keys::address(&[6; 32], 0);
    let rhos = [[1; 64], [2; 64]];
    let outputs = save(&SEED, 0, &backup, 70, &rhos, 1_000, [1; 32]);
    let (anchor, paths) = planted(&outputs);
    let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs));
    let pay = Payment { coins: &[(&found[0], paths[0])], to: &[(backup, 50, [0; MEMO])], fee: 1, ..Payment::default() };
    let (tx, witness) = spend(&SEED, pay, anchor, 1_001, [2; 32]).unwrap();
    assert_eq!(tx.reveal, *secret(&SEED, &rhos[0]));
    assert_eq!(tx.nullifiers[0], found[0].nullifier);
    let mut proven = prove(tx, 0, &witness);
    assert!(proof::checks(&proven, 0));
    proven.reveal[0] ^= 1;
    assert!(!proof::checks(&proven, 0), "another secret");
}

#[test]
fn a_coin_that_carries_something_is_not_paid_with_and_is_given_whole() {
    let t_addrs = [0, 1].map(|index| keys::t_address(&keys::transparent(&SEED, index)));
    let points = tx::Asset::Token(tx::Token { issuer: [9; keys::T_ADDR], name: [1; 16], marks: 0, places: 0 }, 7);
    let coins = [Public { tx: [1; 64], index: 0, address: 0, value: 50_000 }];
    let out = |value, to: usize| TOutput { value, t_addr: t_addrs[to] };
    let mut paid =
        pay(&SEED, &coins, vec![out(10_000, 0), out(30_000, 1), out(9_000, 1)], None, 1_000, 7, [1; 32]).unwrap();
    paid.carried = vec![(1, points.clone())];
    let paid = Tx::decode(&paid.encode()).unwrap();

    let plain = transparent(&t_addrs, [&paid], &Came::new());
    assert_eq!(plain.iter().map(|coin| (coin.index, coin.value)).collect::<Vec<_>>(), [(0, 10_000), (2, 9_000)]);
    let ours = held(&t_addrs, [&paid], &Came::new());
    assert_eq!(ours.iter().map(|(coin, asset)| (coin.index, asset)).collect::<Vec<_>>(), [(1, &points)]);

    let (to, change) = ([5; keys::T_ADDR], t_addrs[0]);
    let out = |value| TOutput { value, t_addr: to };
    let given = give(&SEED, (&ours[0].0, points.clone()), &plain[1..], (out(30_000), change), (1_000, 8), [2; 32]);
    let given = given.unwrap();
    let given = Tx::decode(&given.encode()).unwrap();
    assert_eq!(
        (given.t_outputs[0].value, given.t_outputs[0].t_addr, &given.carried),
        (30_000, to, &vec![(0, points.clone())])
    );
    assert_eq!((given.t_outputs[1].value, given.fee), (8_000, 1_000));
    let spent = [tx::Asset::Token(tx::Token { issuer: [9; keys::T_ADDR], name: [1; 16], marks: 0, places: 0 }, 7)];
    let (changed, issuers) = tx::asset::changes(&spent, given.carried.iter().map(|(_, asset)| asset));
    assert!(changed.is_empty() && issuers.is_empty(), "no issuer signs");
    for (input, address) in given.t_inputs.iter().zip([1, 1]) {
        assert!(input.authorized(&t_addrs[address], &given.id(), 8, 8));
    }
    let more = give(&SEED, (&ours[0].0, points.clone()), &plain[1..], (out(31_000), change), (1_000, 8), [2; 32]);
    assert_eq!(more.map(|tx| (tx.t_outputs[0].value, tx.t_outputs[1].value)), Some((31_000, 7_000)), "more with it");
    let none = give(&SEED, (&ours[0].0, points.clone()), &plain[1..], (out(37_001), change), (1_000, 8), [2; 32]);
    assert_eq!(none.map(|tx| (tx.t_outputs.len(), tx.fee)), Some((1, 1_999)), "no change of 999: it is fee");
    assert!(
        give(&SEED, (&ours[0].0, points), &plain[1..], (out(30_000), change), (9_001, 8), [2; 32]).is_none(),
        "too little"
    );
}

#[test]
fn a_transparent_payment_is_signed_by_each_coins_address() {
    let t_addrs = [0, 1].map(|index| keys::t_address(&keys::transparent(&SEED, index)));
    let coin = |address: u32, value| Public { tx: [address.to_le_bytes()[0]; 64], index: 0, address, value };
    let (coins, to) =
        ([coin(0, 40_000), coin(1, 60_000)], || vec![TOutput { value: 95_000, t_addr: [9; keys::T_ADDR] }]);
    let tx = pay(&SEED, &coins, to(), None, 5_000, 7, [1; 32]).unwrap();
    let back = Tx::decode(&tx.encode()).unwrap();
    assert!(back.t_inputs[0].authorized(&t_addrs[0], &back.id(), 0, 0));
    assert!(back.t_inputs[1].authorized(&t_addrs[1], &back.id(), 0, 0));
    assert!(pay(&SEED, &coins, to(), None, 5_001, 7, [1; 32]).is_none(), "more than the coins hold");
    assert!(pay(&SEED, &coins, to(), None, 4_999, 7, [1; 32]).is_none(), "coins left over");
}

#[test]
fn a_public_payment_takes_the_fewest_coins_of_an_address_and_pays_by_their_size() {
    let coin = |index, address, value| Public { tx: [1; 64], index, address, value };
    let coins = [coin(0, 0, 9_000), coin(1, 0, 1_000), coin(2, 1, 50_000), coin(3, 2, 30_000)];
    let paid = |amount, scale| {
        let (taken, fee) = gather(&coins, amount, 0, 0, scale)?;
        Some((taken.iter().map(|coin| coin.index).collect::<Vec<_>>(), fee))
    };
    // A coin is 7,336 bytes: one step for one, two for two.
    assert_eq!(paid(5, 1), Some((vec![0], 1_000)), "the largest coin of an address, the rest left for the next");
    assert_eq!(paid(9_000, 1), Some((vec![2], 1_000)), "one coin of another address before two of one");
    assert_eq!(paid(5, 4), Some((vec![0], 4_000)), "a busy chain: the coin of 1,000 is worth less than its place");
    let two = [coin(0, 0, 6_000), coin(1, 0, 6_000)];
    assert_eq!(gather(&two, 5_000, 0, 0, 1), Some((two[..1].to_vec(), 1_000)), "one of two is enough");
    assert_eq!(gather(&two, 9_000, 0, 0, 1), Some((two.to_vec(), 2_000)), "one is too little");
    assert_eq!(paid(60_000, 1), Some((vec![2, 3], 2_000)), "no address holds enough: those that hold most");
    assert_eq!(paid(86_000, 1), Some((vec![2, 3, 0], 3_000)), "the last only as far as it needs");
    assert_eq!(paid(86_001, 1), None);
    let many: Vec<Public> = (0..200).map(|i| coin(i, 7, 1_000 + u64::from(i))).collect();
    let most = together(&many, 7, 1, TOGETHER);
    assert_eq!((most.len(), most[0].value, together(&many, 8, 1, 5).len()), (TOGETHER, 1_199, 0), "the largest");
    // Coins worth less than their place cost their owner nothing.
    let mut dust: Vec<Public> = (0..200).map(|i| coin(i, 7, 1)).collect();
    dust.push(coin(200, 7, 50_000));
    let (taken, fee) = gather(&dust, 5, 0, 0, 1).unwrap();
    assert_eq!((taken.len(), taken[0].index, fee), (1, 200, 1_000));
    assert_eq!(gather(&dust[..200], 5, 0, 0, 1), None);
    assert_eq!((fullest(&dust[..200], 1), fullest(&dust, 1)), (None, Some(7)));
    assert_eq!((fullest(&coins, 1), fullest(&coins, 50)), (Some(1), Some(1)));
    // More than one transaction takes goes in several, no coin in two.
    let lots: Vec<Public> = (0..200).map(|i| coin(i, 7, 10_000)).collect();
    assert_eq!(gather(&lots, 1_500_000, 0, 0, 1), None, "128 coins at most");
    let parts = public_parts(&lots, 1_500_000, 0, 1).unwrap();
    let paid: u64 = parts.iter().map(|(.., paid)| paid).sum();
    let taken: std::collections::BTreeSet<u32> =
        parts.iter().flat_map(|(these, ..)| these.iter().map(|c| c.index)).collect();
    assert_eq!((parts.len(), paid, parts[0].0.len()), (2, 1_500_000, TOGETHER));
    assert_eq!(taken.len(), parts.iter().map(|(these, ..)| these.len()).sum::<usize>());
    assert_eq!(public_parts(&lots, 2_000_000, 0, 1), None, "they hold 2,000,000 less the fees");
    // Nor does one take more of many addresses, a coin each: they go as many to a transaction.
    let each: Vec<Public> = (0..300).map(|i| coin(i, i, 100_000)).collect();
    let (taken, fee) = gather(&each, 12_000_000, 0, 0, 1).unwrap();
    assert_eq!((taken.len(), fee), (122, tx::fee_floor(0, tx::open_bytes(122, 1, 2, 0))));
    assert_eq!(gather(&each, 12_700_000, 0, 0, 1), None, "128 of them hold 12,800,000 less the fee");
    let most = at_most(&each, 0, 0, 1);
    assert_eq!((most, gather(&each, most + 1, 0, 0, 1)), (12_682_000, None));
    assert_eq!(gather(&each, most, 0, 0, 1).unwrap().0.len(), TOGETHER);
    assert_eq!((at_most(&coins, 0, 0, 1), at_most(&dust[..200], 0, 0, 1)), (86_000, 0));
    let parts = public_parts(&each, 20_000_000, 0, 1).unwrap();
    assert_eq!((parts.len(), parts[0].0.len()), (2, TOGETHER));
    // With something beside them they stay under the same bytes: 128 coins and two outputs, or a coin less.
    let beside = |more, amount| gather_beside(&each, &[], (tx::open_bytes(0, 0, 2, 0) + more, false), amount, 0, 1);
    let many = |more, amount| beside(more, amount).map(|(these, _)| these.len());
    assert_eq!((many(0, 12_680_000), many(1, 12_680_000), many(1, 12_580_000)), (Some(TOGETHER), None, Some(127)));
    // Where the address that holds most holds it in too many coins, the largest coins of all pay.
    let mut small: Vec<Public> = (0..128).map(|i| coin(i, 0, 10_000)).collect();
    small.extend([coin(200, 1, 700_000), coin(201, 2, 600_000)]);
    let (taken, _) = gather(&small, 1_500_000, 0, 0, 1).unwrap();
    assert_eq!(taken[..2], small[128..], "the two large ones, then as many small ones as it needs");
    assert!(taken.len() < TOGETHER);
}

/// Whatever the amount: a rest too small for an output is fee, and so no more than a step is paid beside the fee.
#[test]
fn nothing_paid_or_left_in_the_open_is_less_than_an_output_holds() {
    let coin = |index, address, value| Public { tx: [1; 64], index, address, value };
    let holds = |value: u64| value == 0 || value >= tx::LEAST;
    let pair = [coin(0, 0, 9_000), coin(1, 1, 7_500)];
    assert_eq!(gather(&pair, 7_000, 0, 0, 1), Some((pair[..1].to_vec(), 1_000)), "a change of a step");
    assert_eq!(gather(&pair, 7_001, 0, 0, 1), Some((pair[..1].to_vec(), 1_999)), "and none of 999");
    for amount in (tx::LEAST..14_500).step_by(7) {
        let (these, fee) = gather(&pair, amount, 0, 0, 1).unwrap();
        assert!(holds(total(&these).unwrap() - amount - fee), "{amount}");
    }
    let lots: Vec<Public> = (0..200).map(|i| coin(i, 7, 10_000)).collect();
    // What one transaction pays with no change, and a little more than that.
    let most = 1_280_000 - tx::fee_floor(0, tx::open_bytes(TOGETHER, 1, 1, 0));
    for amount in (most - 2_500..most + 2_500).step_by(7) {
        let parts = public_parts(&lots, amount, 0, 1).unwrap();
        assert_eq!(parts.iter().map(|(.., paid)| paid).sum::<u64>(), amount);
        for (these, fee, paid) in parts {
            let (rest, open) = (total(&these).unwrap() - fee - paid, tx::open_bytes(these.len(), 1, 1, 0));
            assert!(holds(rest) && paid >= tx::LEAST && fee >= tx::fee_floor(0, open), "{amount}: {paid}, {rest}");
        }
    }
    for amount in (1..28_000).step_by(7) {
        let parts = shieldings(&lots[..3], 7, Some(amount), 0, 1).unwrap_or_default();
        assert!(parts.iter().all(|(.., change)| holds(*change)), "{amount}");
    }
}

#[test]
fn the_most_public_coins_a_payment_takes_fit_a_relays_packet_and_a_larger_payment_does_not_leave() {
    // The largest proof, of 4 notes and of 16, is 668 kB.
    const PROOF: usize = 669_000;
    let nodes = [1, 2, 3].map(|i| route::Keys::new([i; 64], [i; 32]));
    let path = nodes.each_ref().map(|node| (*node.name(), node.public()));
    let fits = |tx: Tx| {
        let message = Message::Stem(Box::new(tx), 0).encode();
        route::wrap(&path, &[], &message, route::Kind::Packet, || [4; 32]).is_some()
    };
    let coins: Vec<Public> =
        (0..300).map(|index| Public { tx: [1; 64], index, address: 0, value: 1_000_000 }).collect();
    let t_addr = keys::t_address(&keys::transparent(&SEED, 1));
    // In the open, to a payee and with a change.
    let (these, fee, _) = public_parts(&coins, 200_000_000, 0, 1).unwrap().swap_remove(0);
    let rest = total(&these).unwrap() - fee - 1_000;
    let out = |value| TOutput { value, t_addr };
    let tx = pay(&SEED, &these, vec![out(1_000), out(rest)], None, fee, 0, [1; 32]).unwrap();
    assert_eq!((tx.t_inputs.len(), fits(tx)), (TOGETHER, true));
    // Beside a proof, with the most notes and a change in the open.
    let (these, fee, _) = shieldings(&coins, 0, None, 0, 1).unwrap().swap_remove(0);
    let to_others = |amount| gather(&coins, amount, 15, 0, 1).map(|(these, _)| these.len());
    assert_eq!((to_others(39_900_000), to_others(39_999_999)), (Some(PROVEN), None), "as many to others' addresses");
    let most = at_most(&coins, 15, 0, 1);
    assert_eq!((most, to_others(most), to_others(most + 1)), (39_963_000, Some(PROVEN), None));
    let to: Vec<_> = (0..15).map(|_| (keys::address(&SEED, 0), 1, [7; MEMO])).collect();
    let made = |public: &[Public]| {
        let t_to = vec![out(total(public).unwrap() - fee - 15)];
        let paying =
            Payment { coins: &[], public, to: &to, t_to, fee, swap: None, save: None, bond: None, passing: None };
        let (mut tx, _) = spend(&SEED, paying, [0; 64], 0, [2; 32]).unwrap();
        tx.proof = vec![9; PROOF];
        tx
    };
    let tx = made(&these);
    assert_eq!((tx.t_inputs.len(), tx.outputs.len(), fits(tx)), (PROVEN, 16, true));
    // More is refused before any relay is reached, as a payment that never left, and so is a relay's key that is none.
    let tx = made(&coins[..TOGETHER]);
    let notice = |route| Notice {
        key: Box::new([1; peer::AM_KEY]),
        bond: [1; 64],
        place: std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
        route,
        time: 0,
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    let sent = |route, message: &[u8]| went(&[notice(route)], message, true, &[1; 32], None).unwrap_err().to_string();
    assert_eq!(sent(nodes[0].public(), &Message::Stem(Box::new(tx), 0).encode()), TOO_LARGE);
    assert_eq!(sent([0xff; route::KEY], &[1]), UNTAKEN);
}

#[test]
fn change_goes_to_an_address_never_given() {
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    ledger.change_addrs = vec![[1; keys::T_ADDR]; AHEAD];
    let paid = |address| Move { tx: [0; 64], index: 0, address, value: 1, height: 1, spent: false };
    ledger.moves.push(paid(3));
    assert!(ledger.next(0) == 0 && !ledger.worn(), "an address given out is none of them");
    // Two payments before a block go to two addresses.
    ledger.given = 1;
    assert_eq!((ledger.next(0), ledger.next(2)), (1, 2));
    // However many are never mined, one read back from the words looks far enough: at the last it may be.
    ledger.given = 1_000;
    assert_eq!(ledger.next(0), AHEAD - 1);
    ledger.moves.push(paid(CHANGE + u32::try_from(AHEAD).unwrap() - 1));
    assert!(ledger.worn(), "there may be more after those known");
    ledger.change_addrs.resize(2 * AHEAD, [1; keys::T_ADDR]);
    assert!(!ledger.worn());
    assert_eq!(ledger.next(0), 2 * AHEAD - 1);
    (ledger.given, ledger.bond_addrs) = (7, vec![[3; keys::T_ADDR]]);
    assert_eq!(ledger.next(0), AHEAD, "one past the last paid, though the count is behind");
    let kept = Ledger::decode(Viewer::new(&SEED, 1), &ledger.encode()).unwrap();
    assert!(kept.change_addrs == ledger.change_addrs && kept.encode() == ledger.encode());
    let again = kept.again(None);
    assert!(again.change_addrs == ledger.change_addrs && again.bond_addrs == ledger.bond_addrs);
    assert!(again.moves.is_empty() && again.given == 7);
}

#[test]
fn a_wallet_read_back_from_its_words_finds_change_past_payments_never_mined() {
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let t_addr = keys::t_address(&keys::transparent(&SEED, 0));
    // Made once and on every core: a transparent address's keys take about a third of a second.
    let change: Vec<TAddr> = std::thread::scope(|scope| {
        let parts: Vec<_> = (0..16u32)
            .map(|part| scope.spawn(move || (part * 8..part * 8 + 8).map(|i| keys::transparent(&SEED, CHANGE + i))))
            .collect();
        parts
            .into_iter()
            .flat_map(|part| part.join().unwrap().map(|keys| keys::t_address(&keys)).collect::<Vec<_>>())
            .collect()
    });
    assert_eq!(change.len(), 4 * AHEAD);
    let mut payer = Ledger::new(Viewer::new(&SEED, 1));
    (payer.t_addrs, payer.change_addrs) = (vec![t_addr], change.clone());
    let mut blocks = vec![];
    let mut add = |ledger: &mut Ledger, txs| {
        let next = block(&mut state, &miner, txs);
        blocks.push(next.encode());
        assert!(ledger.add(next, NOW, WORK));
    };
    (0..=money::MATURITY + 1).for_each(|_| add(&mut payer, vec![]));
    let (coins, fee) = choose(&payer.notes, 0, 3 * money::COIN, 0, 1).unwrap();
    let t_to = vec![TOutput { value: 3 * money::COIN, t_addr }];
    let leave =
        Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond: None, passing: None };
    let (mut tx, _) = spend(&SEED, leave, payer.anchor(), payer.end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    add(&mut payer, vec![tx]);
    // Each round, more payments than there are change addresses a payment may take are never mined, and the next is.
    let (mut given, stranger) = (0, keys::t_address(&keys::transparent(&[9; 32], 0)));
    for round in 0..3 {
        let mut next = 0;
        for _ in 0..2 * AHEAD {
            next = payer.next(given);
            given = u32::try_from(next + 1).unwrap();
        }
        assert_eq!(next, (round + 1) * AHEAD - 1, "as far past the last paid as a payment may go");
        let loose: Vec<Public> = payer.loose().cloned().collect();
        let (coins, fee) = gather(&loose, money::COIN / 100, 0, payer.end.height, payer.scale()).unwrap();
        let rest = total(&coins).unwrap() - money::COIN / 100 - fee;
        let to = vec![
            TOutput { value: money::COIN / 100, t_addr: stranger },
            TOutput { value: rest, t_addr: payer.change_addrs[next] },
        ];
        let tx = pay(&SEED, &coins, to, None, fee, payer.end.height, [3; 32]).unwrap();
        add(&mut payer, vec![tx]);
    }
    assert_eq!(payer.public.len(), 1);
    // Read back from the words: as the program does, again with twice the change addresses while there may be more.
    let mut looked = AHEAD;
    let found = loop {
        let mut restored = Ledger::new(Viewer::new(&SEED, 1));
        (restored.t_addrs, restored.change_addrs) = (vec![t_addr], change[..looked].to_vec());
        assert!(blocks.iter().all(|bytes| restored.add(Block::decode(bytes).unwrap(), NOW, WORK)));
        if !restored.worn() {
            break restored;
        }
        looked *= 2;
    };
    assert_eq!(
        (found.public, looked),
        (payer.public, 4 * AHEAD),
        "the change past three gaps, found in three readings"
    );
}

#[test]
fn a_transparent_address_survives_text_and_typos_do_not() {
    // One hex digit changed at `at`.
    let slip = |text: &str, at: usize| {
        let digit = if &text[at..=at] == "0" { "1" } else { "0" };
        format!("{}{digit}{}", &text[..at], &text[at + 1..])
    };
    let t_addr = [0xab; keys::T_ADDR];
    let text = t_text(&t_addr);
    // The network's prefix, `rnlz` on the test network, `tnlz` on the public one, then 85 characters.
    let cut = text.find('1').unwrap();
    assert_eq!((&text[cut - 3..cut + 2], text.len() - cut, t_parse(&text)), ("nlz1q", 85, Some(t_addr)));
    for at in [6, 40, 88] {
        assert_eq!(t_parse(&slip(&text, at)), None, "one character wrong");
    }
    assert_eq!(t_parse(&text.to_uppercase()), Some(t_addr));
    assert_eq!(t_parse(&text[4..]), None, "no network");
    let other = if text.starts_with('r') { text.replacen("rnlz", "tnlz", 1) } else { format!("r{}", &text[1..]) };
    assert_eq!(t_parse(&other), None, "another network");
    assert_eq!(t_parse(&format!("rnlz1{}", "é".repeat(84))), None, "no panic on byte boundaries");
    let address = keys::address(&SEED, 3);
    let long = super::text(&address);
    let parsed = parse(&long).unwrap();
    assert_eq!((long.len(), parsed.kem.as_slice(), parsed.owner), (3414, address.kem.as_slice(), address.owner));
    assert_eq!(parsed.owner2, address.owner2);
    assert!(parse(&slip(&long, 3000)).is_none(), "one digit wrong");
    // `nlzt0s` on the test network, `nlzt1s` on the public one: the network's digit, then the kind.
    let (network, kind) = (&long[..5], &long[..6]);
    let elsewhere = if network.ends_with('0') { "nlzt1" } else { "nlzt0" };
    assert!(parse(&long.replacen(kind, &format!("{network}t"), 1)).is_none(), "the other kind of address");
    assert!(parse(&long.replacen(network, elsewhere, 1)).is_none(), "another network");
    let unified = u_text(&t_addr, &address);
    assert_eq!(parse(&unified).map(|a| a.owner), Some(address.owner), "a unified address pays its shielded one");
    assert_eq!(t_parse(&unified), None, "and is not taken for a transparent one");
}

#[test]
fn a_secret_and_its_lock_are_text_and_one_is_not_taken_for_the_other() {
    let (secret, lock) = (lock_text('s', &[1; 32]), lock_text('k', &[1; 32]));
    assert!(lock_parse('s', &secret) == Some([1; 32]) && lock_parse('k', &lock) == Some([1; 32]));
    assert!(lock_parse('k', &secret).is_none(), "a secret is not taken for a lock");
}

#[test]
fn a_coin_any_block_spends_is_known_as_gone_while_a_relays_word_holds() {
    let (keys, coin) = (keys::transparent(&SEED, 0), ([5; 64], 0));
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    let signed = Public { tx: coin.0, index: coin.1, address: 0, value: 2_000 };
    let back = vec![TOutput { value: 1_000, t_addr: keys::t_address(&keys) }];
    let spends = [pay(&SEED, &[signed], back, None, 1_000, 0, [1; 32]).unwrap()];
    ledger.spending(&spends, 0);
    assert_eq!(ledger.gone, [(0, coin)], "the wallet's or not");
    for (height, held) in [(peer::ENDS - 1, 1), (peer::ENDS, 0)] {
        ledger.spending(&[], height);
        assert_eq!(ledger.gone.len(), held);
    }
}

#[test]
fn transparent_coins_are_found_by_address() {
    let t_addrs = [0, 1].map(|index| keys::t_address(&keys::transparent(&SEED, index)));
    let pays = |value, t_addr| tx::TOutput { value, t_addr };
    let tx = Tx {
        version: tx::VERSION,
        anchor: [0; 64],
        not_before: 0,
        reveal: [0; 32],
        pool: 0,
        moves: vec![],
        nullifiers: vec![],
        outputs: vec![],
        t_inputs: vec![],
        t_outputs: vec![pays(7, t_addrs[1]), pays(8, [9; keys::T_ADDR]), pays(9, t_addrs[0])],
        fee: 0,
        proof: vec![],
        bond: None,
        carried: vec![],
        calls: vec![],
        full: None,
        seals: vec![],
    };
    let found = transparent(&t_addrs, [&tx], &Came::new());
    let (first, second) = (Public { tx: tx.id(), index: 0, address: 1, value: 7 }, (2, 0, 9));
    assert_eq!(found[0], first);
    assert_eq!((found[1].index, found[1].address, found[1].value), second);
    assert_eq!(found.len(), 2, "someone else's output is not ours");
    // What came out of its call to a contract stands behind its own outputs.
    let points = tx::Asset::Token(tx::Token { issuer: [9; keys::T_ADDR], name: [1; 16], marks: 0, places: 0 }, 7);
    let out = |to, coins, carries| calls::Out { to, coins, carries };
    let outs =
        vec![out([9; keys::T_ADDR], 5, None), out(t_addrs[1], 6, None), out(t_addrs[0], 4, Some(points.clone()))];
    let came: Came = [(tx.id(), calls::Done { yes: true, steps: 1, outs, made: vec![] })].into();
    let last = transparent(&t_addrs, [&tx], &came).pop().unwrap();
    assert_eq!((last.index, last.address, last.value), (4, 1, 6));
    assert_eq!(held(&t_addrs, [&tx], &came), [(Public { tx: tx.id(), index: 5, address: 0, value: 4 }, points)]);
}
