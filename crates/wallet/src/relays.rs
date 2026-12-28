//! The relays a payment goes by (`docs/network.md`): the first relays a wallet keeps, the paths it draws apart, the
//! cover it sends, and what it says when no path will do.

use crate::hand;
use coinbase::Bonds;
use hash::{Tag, hash};
use keys::TAddr;
use peer::Notice;
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::io::{self, Error, ErrorKind};

/// Why a transaction was not sent: fewer than three registered relays answered, and it would have reached the node
/// as it is, tied to the address that sent it. It starts `relays:`, for a program reading it.
pub const UNWRAPPED: &str = "relays: fewer than three registered relays answered, so the payment would reach the node \
    unwrapped and tied to this computer's address: it was not sent (--direct sends it to the node as it is)";

/// Why a transaction was not sent: no first relay offered it had room, or none was reached; nothing left this machine.
/// It starts `relays:`, so its notes are free again at once.
pub const UNTAKEN: &str = "relays: no first relay offered the payment took it, so it was not sent";

/// Why a transaction was not sent: no packet holds it ([`route::MOST`]), so nothing left this machine. It starts
/// `relays:`, so its notes are free again at once.
pub const TOO_LARGE: &str = "relays: the payment is larger than a relay's packet, so it was not sent (--direct sends \
    it to the node as it is)";

/// What a payment ends with when the first relay of its path did not answer as it should. The payment left this
/// machine and may go through: its notes are kept as sent. It starts `relay:`, for a program reading it.
pub const REFUSED: &str = "relay: the first relay did not answer as it should, so the payment may have been sent; \
    its notes wait as sent, and it is sent again or let go once its wait is out";

/// Hands `message` to the first of `path`, wrapped for its three; a `private` one waits at each, among others, and one
/// in the open goes at once, with nothing to hide.
pub(crate) fn went(
    path: &[Notice],
    message: &[u8],
    private: bool,
    randomness: &[u8; 32],
    proxy: Option<&str>,
) -> io::Result<()> {
    let keys: Vec<route::Hop> = path.iter().map(|notice| (keys::node_name(&notice.key), notice.route)).collect();
    let mut count = 100_u8;
    let fresh = || {
        count += 1;
        hash(Tag::Route, &[randomness, &[count]])[..32].try_into().unwrap_or([0; 32])
    };
    let seed = hash(Tag::Route, &[randomness, b"waits"])[..32].try_into().unwrap_or([0; 32]);
    let waits = if private { route::waits(&seed).to_vec() } else { vec![] };
    let (packet, _) = route::wrap(&keys, &waits, message, route::Kind::Packet, fresh)
        .ok_or_else(|| Error::other(if message.len() > route::MOST { TOO_LARGE } else { UNTAKEN }))?;
    let link = hash(Tag::Route, &[randomness, b"link"]);
    hand(path[0].place, &keys[0].0, proxy, packet, link)
        .map_err(|e| if untaken(&e) { e } else { Error::other(format!("{REFUSED} ({e})")) })
}

/// Whether the first relay took nothing: it had no room, or it was not reached and nothing was written to it.
pub(crate) fn untaken(e: &Error) -> bool {
    matches!(e.kind(), ErrorKind::ResourceBusy | ErrorKind::NotConnected)
}

/// The most first relays a payment is offered to before it is given up as not sent.
pub const FIRSTS: usize = 3;

/// Sends a packet that holds no payment as a private payment goes: by three of `notices` the chain stands behind, of
/// its size, held at each as long. Only the last of the three can tell, and it drops it; with one on its way now and
/// then, a payment among them is not told by its coming. The first is a payment's ([`first`]): of those `kept`, or
/// drawn from `since` at `height`, and the next when one takes nothing, [`FIRSTS`] at most.
///
/// # Errors
/// If there are not three relays for a path, or the first is not reached or has no room.
pub fn cover(
    notices: Vec<Notice>,
    relays: &Bonds,
    kept: &[[u8; 32]],
    since: &[([u8; 32], TAddr, u64)],
    height: u64,
    randomness: &[u8; 32],
    proxy: Option<&str>,
) -> io::Result<()> {
    // A first relay that takes nothing is passed over as a payment's is, so the cover goes where the payments go: a
    // reserve that saw payments and no cover would know each packet it got for one.
    let (notices, mut passed) = (backed(notices, relays), vec![]);
    loop {
        let open = notices.iter().filter(|notice| !passed.contains(&keys::node_name(&notice.key))).cloned();
        let path = first(open.collect(), kept, since, height, randomness);
        if path.len() < 3 {
            return Err(ErrorKind::NotFound.into());
        }
        // More than the size under a private payment's holds, so the packet takes that of a payment.
        match went(&path, &vec![0; route::SIZES[1]], true, randomness, proxy) {
            Err(e) if untaken(&e) && passed.len() + 1 < FIRSTS => passed.push(keys::node_name(&path[0].key)),
            sent => return sent,
        }
    }
}

/// The notices among `notices` that the chain stands behind, the latest of each relay: its bond is live among `bonds`
/// under the key's name, and the key signed the notice. One whose key for packets is none is left out, since no
/// packet can be wrapped for it: the relay counts as one without a notice until it gives a key.
#[must_use]
pub fn backed(notices: Vec<Notice>, bonds: &Bonds) -> Vec<Notice> {
    let backed = |notice: &Notice| {
        let name = keys::node_name(&notice.key);
        bonds.get(&notice.bond).is_some_and(|bond| bond.live() && bond.name == name)
            && route::is_key(&notice.route)
            && keys::notice_verify(&notice.key, &notice.signed(), &notice.signature)
    };
    let mut good: Vec<Notice> = notices.into_iter().filter(backed).collect();
    good.sort_by_key(|notice| (keys::node_name(&notice.key), Reverse(notice.time)));
    good.dedup_by_key(|notice| keys::node_name(&notice.key));
    good
}

/// How many of the relays named `held` are not in `said`, if they are more than a third (provisional), or none. An
/// answer as long as one may be has no room for all.
#[must_use]
pub fn left_out(said: &[Notice], held: &[[u8; 32]]) -> Option<usize> {
    let names: BTreeSet<_> = said.iter().map(|notice| keys::node_name(&notice.key)).collect();
    let out = held.iter().filter(|name| !names.contains(*name)).count();
    (said.len() < peer::RELAYS && 3 * out > held.len()).then_some(out)
}

/// Seconds a wallet knows a relay for after its last notice: two weeks. Provisional.
pub const KNOWN: u64 = 14 * 86_400;

/// The relays a wallet knows at `now`, each its name and the time of its latest notice, for [`left_out`]: those of
/// `said` and of `known` that have one from the last [`KNOWN`] and that the chain still registers (`since`). A relay
/// that left some out at each reading would else be held each time against what it had left. An old notice named again
/// neither keeps its relay known nor has it forgotten.
#[must_use]
pub fn known(
    mut known: Vec<([u8; 32], u64)>,
    said: &[Notice],
    since: &[([u8; 32], TAddr, u64)],
    now: u64,
) -> Vec<([u8; 32], u64)> {
    for notice in said {
        let (name, at) = (keys::node_name(&notice.key), notice.time.min(now));
        match known.iter_mut().find(|(of, _)| *of == name) {
            Some((_, last)) => *last = at.max(*last),
            None => known.push((name, at)),
        }
    }
    known.retain(|(name, at)| {
        let registered = since.iter().any(|(of, ..)| of == name);
        registered && now < at.saturating_add(KNOWN)
    });
    known
}

/// A path of three of `notices`, which bonds stand behind, drawn by `randomness`. The first sees this computer's
/// address: a wallet that keeps its first relays goes by the first of `kept` that has a notice, and with none of them
/// draws no other, since whoever can cut its line to them would otherwise make it draw until it drew theirs. One that
/// keeps none draws it from relays registered (`since`: each one's name, owner and height) for two pay periods at
/// `height`, or, while
/// fewer than three groups have, from those registered by the least height at which the relays then registered are
/// three groups: a relay bonded later is never first until it ages. A group is drawn evenly, then one of its relays:
/// relays of one owner or one part of the network are one group, so a party counts once however many relays it puts in
/// one place. The other two are drawn by [`draw`].
#[must_use]
pub fn first(
    mut notices: Vec<Notice>,
    kept: &[[u8; 32]],
    since: &[([u8; 32], TAddr, u64)],
    height: u64,
    randomness: &[u8; 32],
) -> Vec<Notice> {
    if !kept.is_empty() {
        let named = |name: &[u8; 32]| notices.iter().position(|notice| keys::node_name(&notice.key) == *name);
        let Some(at) = kept.iter().find_map(named) else { return Vec::new() };
        let first = notices.swap_remove(at);
        return onward(first, notices, since, randomness);
    }
    let ages: Vec<Option<u64>> = notices
        .iter()
        .map(|notice| keys::node_name(&notice.key))
        .map(|name| since.iter().find(|(of, ..)| *of == name).map(|(.., since)| *since))
        .collect();
    let by = |cutoff: u64| -> Vec<usize> {
        (0..notices.len()).filter(|at| ages[*at].is_some_and(|age| age <= cutoff)).collect()
    };
    let groups_of = |members: &[usize]| grouped(&members.iter().map(|at| &notices[*at]).collect::<Vec<_>>(), since);
    // Each prefix is grouped among itself alone: a relay registered later can join none of its groups, so it cannot
    // move the cutoff by bridging two early ones.
    let mut heights: Vec<u64> = ages.iter().flatten().copied().collect();
    heights.sort_unstable();
    heights.dedup();
    let third = heights.into_iter().find(|at| {
        let mut groups = groups_of(&by(*at));
        groups.sort_unstable();
        groups.dedup();
        groups.len() >= 3
    });
    let may = by(third.map_or(u64::MAX, |third| third.max(height.saturating_sub(2 * money::WEEK))));
    // The admitted alone are grouped for the draw, so no relay left out joins two of their groups into one.
    let groups = groups_of(&may);
    let mut drawn = groups.clone();
    drawn.sort_unstable();
    drawn.dedup();
    let lot = hash(Tag::Route, &[randomness, b"first"]);
    let number = |from: usize| u64::from_le_bytes(std::array::from_fn(|at| lot[from + at]));
    let Some(group) = drawn.get(usize::try_from(number(0) % drawn.len().max(1) as u64).unwrap_or(0)) else {
        return Vec::new();
    };
    let members: Vec<usize> = may.iter().zip(&groups).filter(|(_, of)| *of == group).map(|(at, _)| *at).collect();
    let at = members[usize::try_from(number(8) % members.len() as u64).unwrap_or(0)];
    let first = notices.swap_remove(at);
    onward(first, notices, since, randomness)
}

/// `first`, then two of `notices` apart from it drawn by [`draw`].
pub(crate) fn onward(
    first: Notice,
    mut notices: Vec<Notice>,
    since: &[([u8; 32], TAddr, u64)],
    randomness: &[u8; 32],
) -> Vec<Notice> {
    notices.retain(|notice| apart(notice, &first, since));
    let mut path = vec![first];
    path.extend(draw(notices, 2, since, randomness));
    path
}

/// First relays a wallet keeps: one in use and two in reserve, as Tor keeps its guards.
pub const KEPT: usize = 3;

/// How long a wallet keeps a first relay from when it drew it: 60 days.
pub const TERM: u64 = 60 * 86_400;

/// The first relays a wallet keeps at `now`, each its name and when it was drawn: `kept` less those past their
/// [`TERM`] or that the chain no longer registers (`since`), never one for being down, then new ones drawn among
/// `notices` as [`first`] draws at `height`, each of another owner than those kept and apart from those that have a
/// notice, until there are
/// [`KEPT`]. The time drawn is moved back by up to a tenth of the term, so what is kept does not say when the wallet
/// first ran.
#[must_use]
pub fn kept_firsts(
    mut kept: Vec<([u8; 32], u64)>,
    notices: &[Notice],
    since: &[([u8; 32], TAddr, u64)],
    height: u64,
    now: u64,
    randomness: &[u8; 32],
) -> Vec<([u8; 32], u64)> {
    kept.retain(|(name, drawn)| now < drawn.saturating_add(TERM) && since.iter().any(|(of, ..)| of == name));
    kept.truncate(KEPT);
    while kept.len() < KEPT {
        let lot = hash(Tag::Route, &[randomness, b"kept", &[u8::try_from(kept.len()).unwrap_or(0)]]);
        let lot: [u8; 32] = lot[..32].try_into().unwrap_or(*randomness);
        let names: Vec<[u8; 32]> = kept.iter().map(|(name, _)| *name).collect();
        let Some(drawn) = another(&names, notices, since, height, &lot) else { break };
        let back = u64::from_le_bytes(std::array::from_fn(|at| lot[at])) % (TERM / 10);
        kept.push((keys::node_name(&drawn.key), now.saturating_sub(back)));
    }
    kept
}

/// A first relay beside those `kept`, drawn by `randomness` among `notices` as [`first`] draws at `height`: of another
/// owner than theirs, and apart from those of them that have a notice. `None` if there is none.
#[must_use]
pub fn another(
    kept: &[[u8; 32]],
    notices: &[Notice],
    since: &[([u8; 32], TAddr, u64)],
    height: u64,
    randomness: &[u8; 32],
) -> Option<Notice> {
    let owner = |name: &[u8; 32]| since.iter().find(|(of, ..)| of == name).map(|(_, owner, _)| *owner);
    let held: Vec<&Notice> = notices.iter().filter(|notice| kept.contains(&keys::node_name(&notice.key))).collect();
    // A kept relay with no notice now is still kept apart from by its owner, which the chain names.
    let owners: Vec<TAddr> = kept.iter().filter_map(owner).collect();
    let free = |notice: &&Notice| owner(&keys::node_name(&notice.key)).is_none_or(|of| !owners.contains(&of));
    // No relay is apart from itself, so none of those kept is drawn.
    let open = notices.iter().filter(|notice| held.iter().all(|one| apart(notice, one, since)));
    first(open.filter(free).cloned().collect(), &[], since, height, randomness).into_iter().next()
}

/// Each of `notices`' group, as the least index of the relays it is joined to: by one owner among `registered`, or
/// one part of the network (`peer::group`), through any chain of such links.
pub(crate) fn grouped(notices: &[&Notice], registered: &[([u8; 32], TAddr, u64)]) -> Vec<usize> {
    let marks: Vec<Vec<Vec<u8>>> = notices
        .iter()
        .map(|notice| {
            let name = keys::node_name(&notice.key);
            let owner =
                registered.iter().find(|(of, ..)| *of == name).map(|(_, owner, _)| [&b"owner"[..], owner].concat());
            let place =
                (!notice.place.ip().is_loopback()).then(|| [&b"place"[..], &peer::group(&notice.place)].concat());
            [owner, place].into_iter().flatten().collect()
        })
        .collect();
    let mut groups: Vec<usize> = (0..notices.len()).collect();
    loop {
        let mut least: HashMap<&[u8], usize> = HashMap::new();
        for (marks, group) in marks.iter().zip(&groups) {
            for mark in marks {
                least.entry(mark).and_modify(|least| *least = (*least).min(*group)).or_insert(*group);
            }
        }
        let next: Vec<usize> = marks
            .iter()
            .zip(&groups)
            .map(|(marks, group)| marks.iter().fold(*group, |g, mark| g.min(least[&mark[..]])))
            .collect();
        if next == groups {
            return groups;
        }
        groups = next;
    }
}

/// `count` of `notices` drawn at random by `randomness`, no two near ([`apart`] by `registered`), or as many as there
/// are.
#[must_use]
pub fn draw(
    mut notices: Vec<Notice>,
    count: u8,
    registered: &[([u8; 32], TAddr, u64)],
    randomness: &[u8; 32],
) -> Vec<Notice> {
    let mut path: Vec<Notice> = vec![];
    for draw in 0..count {
        let lot = hash(Tag::Route, &[randomness, b"draw", &[draw]]);
        notices.retain(|notice| path.iter().all(|on| apart(notice, on, registered)));
        if !notices.is_empty() {
            path.push(notices.swap_remove(usize::from(u16::from_le_bytes([lot[0], lot[1]])) % notices.len()));
        }
    }
    path
}

/// The middle and last of a question's second asking, from `others` (each apart from the first relay), by [`apart`]
/// with the owners in `registered`: a middle apart from the `stalled` path's and from `lasts`, the relays that were a
/// last of the link, and a last as [`last`] draws it. So neither one owner nor one part of the network holds both ends
/// across the askings of a link. `None` if `others` has no such two.
pub(crate) fn again(
    others: &[Notice],
    registered: &[([u8; 32], TAddr, u64)],
    stalled: route::Name,
    [middles, lasts, lacking]: [&[route::Name]; 3],
    for_middle: &[u8; 32],
    for_last: &[u8; 32],
) -> Option<[Notice; 2]> {
    let known = [lasts, &[stalled]].concat();
    let on = others.iter().filter(|on| !near(on, &known, others, registered)).cloned().collect();
    let middle = draw(on, 1, registered, for_middle).pop()?;
    let middles = [middles, &[keys::node_name(&middle.key)]].concat();
    let end = last(others, registered, [&middles, lacking], for_last)?;
    Some([middle, end])
}

/// A question's last, from `others`: apart from `middles`, the relays that were a middle of the link and know its first
/// relay, and none of `lacking`, those that lacked a block asked of them.
pub(crate) fn last(
    others: &[Notice],
    registered: &[([u8; 32], TAddr, u64)],
    [middles, lacking]: [&[route::Name]; 2],
    randomness: &[u8; 32],
) -> Option<Notice> {
    let lacks = |on: &Notice| lacking.contains(&keys::node_name(&on.key));
    let on = others.iter().filter(|on| !near(on, middles, others, registered) && !lacks(on)).cloned().collect();
    draw(on, 1, registered, randomness).pop()
}

/// Whether `notice` is one of the relays of `others` that `names` names, or shares its owner or its part of the network
/// with one.
fn near(notice: &Notice, names: &[route::Name], others: &[Notice], registered: &[([u8; 32], TAddr, u64)]) -> bool {
    let mut these = others.iter().filter(|other| names.contains(&keys::node_name(&other.key)));
    these.any(|other| !apart(notice, other, registered))
}

/// Whether two relays may share a path: apart by `peer::apart`, and not of one owner, which the chain names for each
/// relay registered (`registered`: name, owner, height), so no owner holds two places of one path.
#[must_use]
pub fn apart(a: &Notice, b: &Notice, registered: &[([u8; 32], TAddr, u64)]) -> bool {
    let owner = |notice: &Notice| {
        let name = keys::node_name(&notice.key);
        registered.iter().find(|(of, ..)| *of == name).map(|(_, owner, _)| *owner)
    };
    peer::apart(a, b) && (owner(a).is_none() || owner(a) != owner(b))
}
