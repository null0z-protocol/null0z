//! The wallet's tests: spends proven and checked, stores sealed and read back, chains followed.

use super::*;
use crate::fees::{PROVEN, TOGETHER, together};
use crate::ledger::{FULL, SEEN};
use crate::node::STATE;
use crate::relays::{again, grouped, untaken, went};
#[cfg(feature = "test-network")]
use crate::spending::LAST;
use crate::spending::denominated;
use hash::{Tag, hash};
use keys::TAddr;
use note::Lock;
use peer::{Message, Notice};
use state::Block;
use std::collections::HashSet;
use std::io::Error;
use std::net::TcpStream;
use std::sync::Arc;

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
        // The entry as the state is saved: no flag, five numbers and what its two returns are made with.
        bonds.extend([&relay.bond[..], &name(relay), &owner(relay), &[0], &[0; 5 * 8 + 6 * 64]].concat());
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
    let text = lock(&seed, "correct horse", [3; 28]);
    assert_eq!(unlock(&text, "correct horse").as_deref(), Some(&seed));
    // Invariant: another passphrase, changed text or cut text gives no seed, and the text does not hold it.
    assert!(unlock(&text, "correct horsf").is_none() && unlock(&text, "").is_none());
    let bent = text.replacen(&text[40..41], if &text[40..41] == "0" { "1" } else { "0" }, 1);
    assert!(bent == text || unlock(&bent, "correct horse").is_none());
    assert!(unlock(&text[..text.len() - 2], "correct horse").is_none());
    assert!(!text.contains(&"07".repeat(8)));
    // Fresh randomness gives another text for the same seed and passphrase.
    assert_ne!(lock(&seed, "correct horse", [4; 28]), text);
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
    let note = |value, rho: u8| Note { value, rho: [rho; 64], memo: [0; note::MEMO], lock: None };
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

#[test]
fn a_disclosure_opens_one_payment_and_no_other() {
    let to = keys::addresses(&SEED, [0, 1]);
    let note = |value, rho: u8, lock| Note { value, rho: [rho; 64], memo: [0; note::MEMO], lock };
    let lock = note::Lock { hash: [1; 32], height: 9, refund: [2; 64], with: note::LockHash::Sha256 };
    let outputs = [
        send(&note(5, 1, None), &to[1], [1; 32]),
        send(&note(5, 2, None), &to[1], [1; 32]),
        send(&note(7, 3, Some(lock)), &to[0], [1; 32]),
    ];
    let found = Viewer::new(&SEED, 2).scan((10u64..).zip(&outputs));
    let shown = Disclosure::of(&SEED, &found[0]).unwrap();
    assert_eq!((shown.position, shown.value, shown.owner, shown.rho), (10, 5, to[1].owner, [1; 64]));
    assert_eq!(shown.cm(), outputs[0].cm);
    assert_ne!(shown.cm(), outputs[1].cm, "the same amount to the same address is another payment");
    assert!(Disclosure::of(&SEED, &found[2]).is_none(), "a locked note is not disclosed");
    // A changed amount or address opens nothing.
    assert_ne!(Disclosure { value: 6, ..shown.clone() }.cm(), outputs[0].cm);
    assert_ne!(Disclosure { owner: to[0].owner, ..shown.clone() }.cm(), outputs[0].cm);
    let text = shown.text();
    assert_eq!(text.len(), 1 + 2 * (16 + 3 * 64 + 4));
    assert!(Disclosure::parse(&text) == Some(shown));
    assert!(Disclosure::parse(&text.replacen('0', "1", 1)).is_none(), "a wrong digit");
    assert!(Disclosure::parse(&text.replacen('d', "t", 1)).is_none(), "another kind of text");
}

#[test]
fn a_report_discloses_the_plain_notes_of_its_period() {
    let to = keys::address(&SEED, 0);
    let note = |value: u8, lock| Note { value: value.into(), rho: [value; 64], memo: [0; note::MEMO], lock };
    let lock = Lock { hash: [1; 32], height: 9, refund: [2; 64], with: LockHash::Sha256 };
    let notes = [note(1, None), note(2, None), note(3, Some(lock)), note(4, None), note(5, None)];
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
fn change_is_known_by_its_rho_and_left_out_of_a_report() {
    // An output of the wallet's own payment, whose `rho` points to it, is not a payment received.
    let (to, sent) = (keys::address(&SEED, 0), [7; 64]);
    let note = |rho| Note { value: 5, rho, memo: [0; note::MEMO], lock: None };
    let outputs = [note(note::rho(&sent, 1)), note([8; 64])].map(|note| send(&note, &to, [1; 32]));
    let found = Viewer::new(&SEED, 1).scan((0u64..).zip(&outputs));
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    let paid = Paid {
        nullifier: sent,
        owner: [0; 64],
        amount: 1,
        fee: 0,
        at: 0,
        mined: None,
        memo: [0; MEMO],
        public: false,
        open: false,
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
    let lock = mine[0].note.lock.clone().unwrap();
    assert_eq!((mine.len(), mine[0].address, mine[0].note.value), (1, 1, 70));
    assert!(note::unlocks(&lock, &secret(&SEED, &rhos[0])) && !note::unlocks(&lock, &secret(&SEED, &rhos[1])));
    assert!(!stale(&mine[0], 1_000 + SAVE - RENEW - 1) && stale(&mine[0], 1_000 + SAVE - RENEW));
    // The backup wallet, from its words alone, finds the same note and may spend it from the lock's height.
    let heir = Viewer::new(&HEIR, 1);
    let found = heir.scan((20u64..).zip(&outputs));
    let saved = heir.saved(&found);
    assert_eq!((found.len(), saved.len(), saved[0].note.value, saved[0].owner), (1, 1, 70, own.owner));
    assert_eq!((saved[0].cm, saved[0].nullifier), (outputs[0].cm, mine[0].nullifier));
    assert_eq!(saved[0].note.lock, Some(lock.clone()));
    assert!(!note::refundable(&lock, 1_000 + SAVE - 1) && note::refundable(&lock, 1_000 + SAVE));
    // A pointer to a note that comes back to someone else is not this wallet's, nor is a memo that is not one.
    let other = save(&SEED, 1, &keys::address(&[7; 32], 0), 70, &rhos, 1_000, [1; 32]);
    let mut pointer = Note { value: 0, rho: [3; 64], memo: found[0].note.memo, lock: None };
    let stranger = heir.scan([(0, &other[1])]);
    assert!(stranger.is_empty() && heir.saved(&mine).is_empty());
    pointer.memo[0] ^= 1;
    assert!(heir.saved(&heir.scan([(0, &send(&pointer, &backup, [1; 32]))])).is_empty());
}

/// `outputs` in a new tree: its root, and the path of each.
fn planted(outputs: &[Output]) -> (Digest, Vec<[Digest; DEPTH]>) {
    let (mut tree, mut paths) = (tree::Tree::default(), Vec::new());
    for output in outputs {
        tree.append(output.cm);
        for (position, path) in (0..).zip(&mut paths) {
            tree::follow(path, position, &tree, &output.cm);
        }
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
    let note = |value, rho: u8| Note { value, rho: [rho; 64], memo: [0; note::MEMO], lock: None };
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
        spend(
            &SEED,
            Payment { coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None, bond: None },
            anchor,
            8,
            [2; 32],
        )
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
        let pay =
            Payment { coins: &coins[..2], public: &[], to, t_to: vec![], fee: 3, swap: None, save: None, bond: None };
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
fn the_fewest_largest_notes_are_chosen_with_the_fee_of_their_shape() {
    let step = tx::STEP;
    let address = keys::address(&SEED, 0);
    let note = |value, rho: u8| Note { value, rho: [rho; 64], memo: [0; MEMO], lock: None };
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

#[test]
fn a_payment_larger_than_one_transaction_holds_goes_in_parts() {
    let (step, address) = (tx::STEP, keys::address(&SEED, 0));
    let note = |rho: u8| Note { value: 10 * step, rho: [rho; 64], memo: [0; MEMO], lock: None };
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
    // Each part is a payment of its own to the payee, the last with its change.
    let theirs = keys::address(&[6; 32], 0);
    for (coins, fee, paid) in &all {
        let to = [(theirs.clone(), *paid, [0; MEMO])];
        let pay = Payment { coins, public: &[], to: &to, t_to: vec![], fee: *fee, swap: None, save: None, bond: None };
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
    let (height, id, named) = (3, one.end.id, hash(Tag::State, &[&made]));
    let born = |birthday, checkpoint, bytes: &[u8]| {
        Ledger::from_state(Viewer::new(&SEED, 2), birthday, Some(checkpoint), bytes)
    };
    let mut started = born(Some(3), (height, id, [0; 80], named), &made).unwrap();
    assert!(born(Some(2), (height, id, [0; 80], named), &made).is_none(), "born before it");
    assert!(born(None, (height, id, [0; 80], named), &made).is_none(), "no birthday");
    assert!(born(Some(3), (height, id, [0; 80], named), &made[1..]).is_none(), "not the state named");
    assert!(born(Some(3), (height, [1; 64], [0; 80], named), &made).is_none(), "not the checkpoint's block");
    assert!(Ledger::born(Viewer::new(&SEED, 2), Some(3)).end.height == 0, "no checkpoint built in: block 0");
    // It reads on as the view that read from the first block.
    let next = block(&mut state, &miner, vec![]);
    assert!(started.add(Block::decode(&next.encode()).unwrap(), NOW, WORK) && whole.add(next, NOW, WORK));
    assert!(started.chained().encode() == whole.chained().encode());
}

fn block(state: &mut state::State, miner: &Address, txs: Vec<Tx>) -> Block {
    let height = state.height();
    if height == 0 {
        let block = state::genesis(); // every chain's first
        state.apply(&block, &[0; 32], block.header.time, |_| true).unwrap();
        return block;
    }
    let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
    let header = chain::Header {
        aux: vec![],
        version: state::VERSION,
        height,
        prev: state.tip(),
        time: chain::GENESIS_TIME + height * chain::TARGET,
        difficulty: state.difficulty(chain::GENESIS_TIME + height * chain::TARGET),
        tree: state.tree_after(&txs).unwrap(),
        txs: [0; 64],
        nonce: 0,
    };
    let coinbase = coinbase::pay(height, &[(miner.clone(), money::reward(height) + fees)], [1; 32]);
    let mut block = Block { header, coinbase, reports: vec![], wrongs: vec![], txs, merge: vec![] };
    block.header.txs = block.txs_root();
    state.apply(&block, &[0; 32], block.header.time, |_| true).unwrap();
    Block::decode(&block.encode()).unwrap()
}

/// A clock no header is ahead of, and work that meets any difficulty.
const NOW: u64 = u64::MAX;
const WORK: fn(&[u8; 32], &[u8]) -> [u8; 32] = |_, _| [0; 32];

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
    let pay = Payment {
        coins: &coins,
        public: &[],
        to: &[(theirs, 7, [0; MEMO])],
        t_to: vec![],
        fee,
        swap: None,
        save: None,
        bond: None,
    };
    let (mut tx, _) = spend(&SEED, pay, ours.anchor(), ours.end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    // The list of payments sent: a payment in it is marked once a block spends its note.
    let (nullifier, owner, at) = (tx.nullifiers[0], keys::address(&THEM, 0).owner, ours.end.height);
    let paid = Paid { nullifier, owner, amount: 7, fee, at, mined: None, memo: [4; MEMO], public: false, open: false };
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
    let sealed = store(&key, &ours.encode(), [3; 12]);
    assert!(stored(&theirs, &sealed).is_none() && stored(&key, &sealed[1..]).is_none());
    let mut kept = Ledger::decode(Viewer::new(&SEED, 2), &stored(&key, &sealed).unwrap()).unwrap();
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
    let pay_it = Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond };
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
    assert_eq!(held(&ours), change, "minted in the term's last block, in a tree from the next");
    next(&mut state, &mut ours, &miner, vec![]);
    assert_eq!(held(&ours), change + value, "no pay came, so the first return is the whole");
    while state.height() <= end + money::HOLD + 1 {
        next(&mut state, &mut ours, &miner, vec![]);
    }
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
    let pay = Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None, bond: None };
    assert!(spend(&SEED, pay, anchor, again.end.height, [4; 32]).is_some());
}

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
    let pay = Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None, bond: None };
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
}

#[test]
#[cfg(feature = "test-network")]
fn audit_161_a_note_worth_no_more_than_its_moves_fee_is_no_move() {
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    ledger.end.height = money::OPENINGS[0].1;
    let fee = fee_at(1, 0, 0, ledger.scale()).unwrap();
    let note = |value, nullifier| {
        let note = Note { value, rho: [nullifier; 64], memo: [0; MEMO], lock: None };
        let (r, nullifier) = (Zeroizing::new([0; 64]), [nullifier; 64]);
        (
            Owned { pool: 0, position: 0, height: 1, address: 0, owner: [0; 64], note, r, nullifier, returned: false },
            [[0; 64]; DEPTH],
        )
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
        let note = Note { value: 1_000_000, rho: [3; 64], memo: [0; MEMO], lock: None };
        let (r, nullifier) = (Zeroizing::new([0; 64]), hash::hash(hash::Tag::Lot, &[&n.to_le_bytes()]));
        let coin = Owned {
            pool: 0,
            position: n,
            height: *height,
            address: 0,
            owner: [0; 64],
            note,
            r,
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
        let pay =
            Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None, bond: None };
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
        Note { value: 70, rho, memo: [0; note::MEMO], lock: Some(lock) }
    };
    // The payer can take such a note back at any height: the wallet must not show it as received.
    assert!(!viewer.spendable(&locked([7; 32])));
    assert!(viewer.spendable(&locked(note::locked_by(LockHash::Sha256, &secret(&SEED, &rho)))));
    assert!(viewer.spendable(&Note { lock: None, ..locked([7; 32]) }));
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
    let pay = Payment {
        coins: &coins,
        public: &[],
        to: &[],
        t_to: vec![],
        fee,
        swap: None,
        save: Some((&backup, 70)),
        bond: None,
    };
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
        let pay =
            Payment { coins: &coins, public: &[], to: &[], t_to: vec![], fee: 1, swap: None, save: None, bond: None };
        spend(&HEIR, pay, heir.anchor(), height, [3; 32])
    };
    assert!(take(opens - 1).is_none(), "the lock is not open");
    let (taken, witness) = take(opens).unwrap();
    assert_eq!(taken.nullifiers[0], kept.0.nullifier);
    assert!(proof::checks(&prove(taken, 0, &witness), 0));
    // The saver takes it back first: the backup's view lets go of it.
    let back = Payment {
        coins: &[(&kept.0, kept.1)],
        public: &[],
        to: &[],
        t_to: vec![],
        fee: 1,
        swap: None,
        save: None,
        bond: None,
    };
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
    let pay = Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap, save: None, bond: None };
    let (mut tx, _) = spend(&SEED, pay, alice.anchor(), alice.end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    mine(vec![tx], &mut alice, &mut bobs);
    // Bob holds the note as his. Alice's view holds it as another's, by the pointer she sent herself.
    let (his, hers) = (locked(&bobs), locked(&alice));
    assert!(bobs.own(&his.0) && !alice.own(&hers.0) && his.0.nullifier == hers.0.nullifier);
    assert_eq!((his.0.note.value, hers.0.note.lock.as_ref().map(|lock| lock.height)), (70, Some(height)));
    // Bob claims with the secret and no other: the claim shows it, and the chain reads it.
    let claim = |secret| {
        let pay = Payment {
            coins: &[(&his.0, his.1)],
            public: &[],
            to: &[],
            t_to: vec![],
            fee: 1,
            swap: Some(Swap::Claim(secret)),
            save: None,
            bond: None,
        };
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
        let pay = Payment {
            coins: &[(&hers.0, hers.1)],
            public: &[],
            to: &[],
            t_to: vec![],
            fee: 1,
            swap: None,
            save: None,
            bond: None,
        };
        spend(&SEED, pay, alice.anchor(), at, [4; 32])
    };
    assert!(refund(height - 1).is_none());
    assert_eq!(refund(height).unwrap().0.nullifiers[0], nullifier, "one of the two, never both");
    mine(vec![claimed], &mut alice, &mut bobs);
    assert!(alice.shown.contains(&x) && alice.notes.iter().all(|(coin, _)| coin.note.lock.is_none()));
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
    let shield =
        Payment { coins: &[], public: &theirs.public, to: &[], t_to: vec![], fee, swap: None, save: None, bond: None };
    let (mut tx, _) = spend(&TREASURY, shield, theirs.anchor(), theirs.end.height, [3; 32]).unwrap();
    tx.proof = vec![1];
    add(&mut theirs, vec![tx]);
    let next = coinbase::vested(theirs.end.height - 1).len();
    assert_eq!(theirs.public.len(), next, "the two shielded, the coin that block vests, if one, in their place");
    // Shielded in common values, so no later spend shows the two coins' sum.
    assert_eq!(theirs.notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>(), half(1) + half(2) - fee);
}

/// What comes to an address the wallet made for a site while its chain is read is found from the next block.
#[test]
fn a_coin_at_an_address_made_for_a_site_is_found_and_is_no_change() {
    const THEIRS: Seed = [0x42; 32];
    let (mut state, miner) = (state::State::default(), keys::address(&SEED, 0));
    let (mut ours, mut theirs) = (Ledger::new(Viewer::new(&SEED, 1)), Ledger::new(Viewer::new(&THEIRS, 1)));
    let mut add = |ours: &mut Ledger, theirs: &mut Ledger, txs| {
        let next = block(&mut state, &miner, txs).encode();
        assert!(
            ours.add(Block::decode(&next).unwrap(), NOW, WORK) && theirs.add(Block::decode(&next).unwrap(), NOW, WORK)
        );
    };
    (0..=money::MATURITY + 1).for_each(|_| add(&mut ours, &mut theirs, vec![]));
    let (value, t_addr) = (3 * money::COIN, [8; keys::T_ADDR]);
    let (coins, fee) = choose(&ours.notes, 0, value, 0, 1).unwrap();
    let t_to = vec![TOutput { value, t_addr }];
    let leave = Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond: None };
    let (mut tx, _) = spend(&SEED, leave, ours.anchor(), ours.end.height, [2; 32]).unwrap();
    tx.proof = vec![1];
    let (site, id) = (SITES.start + 5, tx.id());
    Arc::clone(&theirs.sites).lock().unwrap().push((site, t_addr));
    add(&mut ours, &mut theirs, vec![tx]);
    assert_eq!(theirs.public, [Public { tx: id, index: 0, address: site, value }]);
    assert_eq!((theirs.payable(site), theirs.next(0)), (Some(t_addr), 0), "and it is no change of theirs");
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
    let leave = Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond: None };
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

    let shield =
        || Payment { coins: &[], public: &ours.public, to: &[], t_to: vec![], fee, swap: None, save: None, bond: None };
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
    let shield =
        Payment { coins: &[], public: &public, to: &[], t_to: vec![], fee: 4, swap: None, save: None, bond: None };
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
    let leave = Payment {
        coins: &[(&found[0], paths[0])],
        public: &[],
        to: &[],
        t_to,
        fee: 4,
        swap: None,
        save: None,
        bond: None,
    };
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
    let pay = Payment {
        coins: &[(&found[0], paths[0])],
        public: &[],
        to: &[(backup, 50, [0; MEMO])],
        t_to: vec![],
        fee: 1,
        swap: None,
        save: None,
        bond: None,
    };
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
    let points = tx::Asset::Token(tx::Token { issuer: [9; keys::T_ADDR], name: [1; 16], marks: 0 }, 7);
    let coins = [Public { tx: [1; 64], index: 0, address: 0, value: 50_000 }];
    let out = |value, to: usize| TOutput { value, t_addr: t_addrs[to] };
    let mut paid =
        pay(&SEED, &coins, vec![out(10_000, 0), out(30_000, 1), out(9_000, 1)], None, 1_000, 7, [1; 32]).unwrap();
    paid.carried = vec![(1, points.clone())];
    let paid = Tx::decode(&paid.encode()).unwrap();

    let plain = transparent(&t_addrs, [&paid]);
    assert_eq!(plain.iter().map(|coin| (coin.index, coin.value)).collect::<Vec<_>>(), [(0, 10_000), (2, 9_000)]);
    let ours = held(&t_addrs, [&paid]);
    assert_eq!(ours.iter().map(|(coin, asset)| (coin.index, asset)).collect::<Vec<_>>(), [(1, &points)]);

    let (to, change) = ([5; keys::T_ADDR], t_addrs[0]);
    let given = give(&SEED, (&ours[0].0, points.clone()), &plain[1..], (to, change), (1_000, 8), [2; 32]).unwrap();
    let given = Tx::decode(&given.encode()).unwrap();
    assert_eq!(
        (given.t_outputs[0].value, given.t_outputs[0].t_addr, &given.carried),
        (30_000, to, &vec![(0, points.clone())])
    );
    assert_eq!((given.t_outputs[1].value, given.fee), (8_000, 1_000));
    let spent = [tx::Asset::Token(tx::Token { issuer: [9; keys::T_ADDR], name: [1; 16], marks: 0 }, 7)];
    let (changed, issuers) = tx::asset::changes(&spent, given.carried.iter().map(|(_, asset)| asset));
    assert!(changed.is_empty() && issuers.is_empty(), "no issuer signs");
    for (input, address) in given.t_inputs.iter().zip([1, 1]) {
        assert!(input.authorized(&t_addrs[address], &given.id(), 8, 8));
    }
    assert!(give(&SEED, (&ours[0].0, points), &plain[1..], (to, change), (9_001, 8), [2; 32]).is_none(), "too little");
}

#[test]
fn a_transparent_payment_is_signed_by_each_coins_address() {
    let t_addrs = [0, 1].map(|index| keys::t_address(&keys::transparent(&SEED, index)));
    let coin = |address: u32, value| Public { tx: [address.to_le_bytes()[0]; 64], index: 0, address, value };
    let (coins, to) = ([coin(0, 40), coin(1, 60)], || vec![TOutput { value: 95, t_addr: [9; keys::T_ADDR] }]);
    let tx = pay(&SEED, &coins, to(), None, 5, 7, [1; 32]).unwrap();
    let back = Tx::decode(&tx.encode()).unwrap();
    assert!(back.t_inputs[0].authorized(&t_addrs[0], &back.id(), 0, 0));
    assert!(back.t_inputs[1].authorized(&t_addrs[1], &back.id(), 0, 0));
    assert!(pay(&SEED, &coins, to(), None, 6, 7, [1; 32]).is_none(), "more than the coins hold");
    assert!(pay(&SEED, &coins, to(), None, 4, 7, [1; 32]).is_none(), "coins left over");
}

#[test]
fn a_public_payment_takes_the_fewest_coins_of_an_address_and_pays_by_their_size() {
    let coin = |index, address, value| Public { tx: [1; 64], index, address, value };
    let coins = [coin(0, 0, 9_000), coin(1, 0, 1_000), coin(2, 1, 50_000), coin(3, 2, 30_000)];
    let paid = |amount, scale| {
        let (taken, fee) = gather(&coins, amount, 0, scale)?;
        Some((taken.iter().map(|coin| coin.index).collect::<Vec<_>>(), fee))
    };
    // A coin is 7,336 bytes: one step for one, two for two.
    assert_eq!(paid(5, 1), Some((vec![0], 1_000)), "the largest coin of an address, the rest left for the next");
    assert_eq!(paid(9_000, 1), Some((vec![2], 1_000)), "one coin of another address before two of one");
    assert_eq!(paid(5, 4), Some((vec![0], 4_000)), "a busy chain: the coin of 1,000 is worth less than its place");
    let two = [coin(0, 0, 6_000), coin(1, 0, 6_000)];
    assert_eq!(gather(&two, 5_000, 0, 1), Some((two[..1].to_vec(), 1_000)), "one of two is enough");
    assert_eq!(gather(&two, 9_000, 0, 1), Some((two.to_vec(), 2_000)), "one is too little");
    assert_eq!(paid(60_000, 1), Some((vec![2, 3], 2_000)), "no address holds enough: those that hold most");
    assert_eq!(paid(86_000, 1), Some((vec![2, 3, 0], 3_000)), "the last only as far as it needs");
    assert_eq!(paid(86_001, 1), None);
    let many: Vec<Public> = (0..200).map(|i| coin(i, 7, 1_000 + u64::from(i))).collect();
    let most = together(&many, 7, 1, TOGETHER);
    assert_eq!((most.len(), most[0].value, together(&many, 8, 1, 5).len()), (TOGETHER, 1_199, 0), "the largest");
    // Coins worth less than their place cost their owner nothing.
    let mut dust: Vec<Public> = (0..200).map(|i| coin(i, 7, 1)).collect();
    dust.push(coin(200, 7, 50_000));
    let (taken, fee) = gather(&dust, 5, 0, 1).unwrap();
    assert_eq!((taken.len(), taken[0].index, fee), (1, 200, 1_000));
    assert_eq!(gather(&dust[..200], 5, 0, 1), None);
    assert_eq!((fullest(&dust[..200], 1), fullest(&dust, 1)), (None, Some(7)));
    assert_eq!((fullest(&coins, 1), fullest(&coins, 50)), (Some(1), Some(1)));
    // More than one transaction takes goes in several, no coin in two.
    let lots: Vec<Public> = (0..200).map(|i| coin(i, 7, 10_000)).collect();
    assert_eq!(gather(&lots, 1_500_000, 0, 1), None, "128 coins at most");
    let parts = public_parts(&lots, 1_500_000, 0, 1).unwrap();
    let paid: u64 = parts.iter().map(|(.., paid)| paid).sum();
    let taken: std::collections::BTreeSet<u32> =
        parts.iter().flat_map(|(these, ..)| these.iter().map(|c| c.index)).collect();
    assert_eq!((parts.len(), paid, parts[0].0.len()), (2, 1_500_000, TOGETHER));
    assert_eq!(taken.len(), parts.iter().map(|(these, ..)| these.len()).sum::<usize>());
    assert_eq!(public_parts(&lots, 2_000_000, 0, 1), None, "they hold 2,000,000 less the fees");
    // Nor does one take more of many addresses, a coin each: they go as many to a transaction.
    let each: Vec<Public> = (0..300).map(|i| coin(i, i, 100_000)).collect();
    let (taken, fee) = gather(&each, 12_000_000, 0, 1).unwrap();
    assert_eq!((taken.len(), fee), (122, tx::fee_floor(0, tx::open_bytes(122, 1, 2, 0))));
    assert_eq!(gather(&each, 12_700_000, 0, 1), None, "128 of them hold 12,800,000 less the fee");
    let most = at_most(&each, 0, 1);
    assert_eq!((most, gather(&each, most + 1, 0, 1)), (12_682_000, None));
    assert_eq!(gather(&each, most, 0, 1).unwrap().0.len(), TOGETHER);
    assert_eq!((at_most(&coins, 0, 1), at_most(&dust[..200], 0, 1)), (86_000, 0));
    let parts = public_parts(&each, 20_000_000, 0, 1).unwrap();
    assert_eq!((parts.len(), parts[0].0.len()), (2, TOGETHER));
    // Where the address that holds most holds it in too many coins, the largest coins of all pay.
    let mut small: Vec<Public> = (0..128).map(|i| coin(i, 0, 10_000)).collect();
    small.extend([coin(200, 1, 700_000), coin(201, 2, 600_000)]);
    let (taken, _) = gather(&small, 1_500_000, 0, 1).unwrap();
    assert_eq!(taken[..2], small[128..], "the two large ones, then as many small ones as it needs");
    assert!(taken.len() < TOGETHER);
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
    let to: Vec<_> = (0..15).map(|_| (keys::address(&SEED, 0), 1, [7; MEMO])).collect();
    let made = |public: &[Public]| {
        let t_to = vec![out(total(public).unwrap() - fee - 15)];
        let paying = Payment { coins: &[], public, to: &to, t_to, fee, swap: None, save: None, bond: None };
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
    let leave = Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond: None };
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
        let (coins, fee) = gather(&loose, money::COIN / 100, payer.end.height, payer.scale()).unwrap();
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
    let mut spends = state::genesis();
    let signed = Public { tx: coin.0, index: coin.1, address: 0, value: 2_000 };
    let back = vec![TOutput { value: 1_000, t_addr: keys::t_address(&keys) }];
    spends.txs = vec![pay(&SEED, &[signed], back, None, 1_000, 0, [1; 32]).unwrap()];
    ledger.spending(&spends);
    assert_eq!(ledger.gone, [(0, coin)], "the wallet's or not");
    for (height, held) in [(peer::ENDS - 1, 1), (peer::ENDS, 0)] {
        (spends.header.height, spends.txs) = (height, vec![]);
        ledger.spending(&spends);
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
    };
    let found = transparent(&t_addrs, [&tx]);
    let (first, second) = (Public { tx: tx.id(), index: 0, address: 1, value: 7 }, (2, 0, 9));
    assert_eq!(found[0], first);
    assert_eq!((found[1].index, found[1].address, found[1].value), second);
    assert_eq!(found.len(), 2, "someone else's output is not ours");
}
