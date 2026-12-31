//! The headers of final blocks in their files (`settled`).

use super::*;

/// A node with `blocks` blocks after the first three, each final at once, and its miner's view.
fn settling(dir: &Path, blocks: usize) -> (Forks, State) {
    let (mut forks, mut state) = start(dir, 3);
    goes_on(&mut forks, &mut state, blocks);
    (forks, state)
}

fn goes_on(forks: &mut Forks, state: &mut State, blocks: usize) {
    for b in mine(state, blocks, 0) {
        assert_eq!(add(forks, &b), Ok(true));
        assert_eq!(finish(forks, &b.header.id()), Ok(Finished::Final(false)));
    }
}

#[test]
fn a_final_header_is_written_once_and_neither_memory_nor_the_snapshot_keeps_it() {
    let dir = dir("headers");
    let (mut forks, mut ours) = settling(&dir, 40);
    forks.save().unwrap();
    let holds = |forks: &Forks| (forks.active.settled(), forks.blocks.len());
    assert_eq!(holds(&forks), (43 - KEEP, KEEP));
    let size = |name: &str| fs::metadata(dir.join("headers").join(name)).unwrap().len();
    let (files, record) = ((43 - KEEP) as u64, RECORD as u64);
    assert_eq!((size("active"), size("active.ids"), size("mined")), (files * record, files * 64, 0));

    let all = forks.after(&[], 99);
    let ids: Vec<Digest> = all.iter().map(Header::id).collect();
    assert!(all.windows(2).all(|two| two[1].prev == two[0].id()) && all[0] == state::genesis().header);
    assert_eq!((all.len(), forks.at(42)), (43, Some(ours.tip())));
    let as_before = |forks: &Forks| {
        let drawn = forks.drawn();
        assert_eq!(forks.after(&[ids[4]], 7), all[5..12]);
        assert_eq!(
            (forks.header(&ids[4]).as_ref(), forks.at(4), forks.number(&ids[4])),
            (Some(&all[4]), Some(ids[4]), Some(4))
        );
        assert_eq!(forks.end(&ids[4]).map(|end| (end.id, end.height)), Some((ids[4], 5)));
        assert!(forks.is_final(&ids[4]) && forks.header(&[7; 64]).is_none() && forks.drawn() > drawn);
        assert_eq!(forks.locator().last(), Some(&ids[0]));
    };
    as_before(&forks);
    goes_on(&mut forks, &mut ours, 20);
    forks.save().unwrap();

    drop(forks);
    let mut forks = open(&dir);
    assert!(*forks.state() == ours);
    assert_eq!(holds(&forks), (63 - KEEP, KEEP));
    as_before(&forks);
    goes_on(&mut forks, &mut ours, 1);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_node_stopped_before_its_snapshot_was_written_opens_on_the_one_before() {
    let dir = dir("headers-stopped");
    let (mut forks, mut ours) = settling(&dir, 27);
    forks.save().unwrap();
    forks.save_aside(0);
    goes_on(&mut forks, &mut ours, 10);
    let all = forks.after(&[], 99);
    drop(forks.snapshot().unwrap());
    assert_eq!(forks.active.settled(), 40 - KEEP, "in the files, and in no snapshot");
    drop(forks);
    let mut forks = open(&dir);
    assert!(*forks.state() == ours);
    assert_eq!((forks.active.settled(), forks.after(&[], 99)), (30 - KEEP, all.clone()));
    forks.save().unwrap();
    drop(forks);
    let forks = open(&dir);
    assert_eq!((forks.active.settled(), forks.after(&[], 99)), (40 - KEEP, all));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_node_whose_files_of_headers_lack_some_sets_its_chain_aside() {
    let dir = dir("headers-short");
    let (mut forks, _) = settling(&dir, 27);
    forks.save().unwrap();
    drop(forks);
    let file = File::options().write(true).open(dir.join("headers/active")).unwrap();
    file.set_len(file.metadata().unwrap().len() - 1).unwrap();
    drop(file);
    let refused = Forks::open(&dir, false, Machine::here().into(), |_| true).err().map(|e| e.kind());
    assert_eq!(refused, Some(ErrorKind::InvalidData));
    let aside = set_aside(&dir).unwrap();
    assert!(aside.join("headers/active").exists() && !dir.join("headers").exists());
    assert_eq!(open(&dir).state().height(), 1, "fetched anew from block 0");
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain alone")]
#[test]
fn a_header_that_cannot_be_read_is_no_verdict_on_the_next_one() {
    let dir = dir("headers-unread");
    let (mut forks, mut ours) = start(&dir, usize::try_from(chain::ANCHOR).unwrap() + KEEP + 3);
    assert_eq!(finish(&mut forks, &ours.tip()), Ok(Finished::Final(false)));
    forks.save().unwrap();
    let headers = forks.after(&[], 1_000);
    let dated = |height| headers.iter().find(|h| h.height == height).map(|h| (h.time, h.difficulty));
    assert_eq!(forks.early, EARLY.map(dated), "in memory still");

    let before = ours.clone();
    let next = mine(&mut ours, 1, 0).remove(0);
    let file = dir.join("headers/active");
    let bytes = fs::read(&file).unwrap();
    let ends_at = |len: u64| File::options().write(true).open(&file).unwrap().set_len(len).unwrap();
    ends_at(0);
    let held = forks.blocks.len();
    for _ in 0..2 {
        assert_eq!(add(&mut forks, &next), Err(Refused::Disk(ErrorKind::UnexpectedEof)));
    }
    assert!(*forks.state() == before && forks.blocks.len() == held, "nothing is taken in and nothing forgotten");
    // Bytes that are there and not what was written say no more.
    fs::write(&file, vec![0; bytes.len()]).unwrap();
    assert_eq!(add(&mut forks, &next).map_err(|why| matches!(why, Refused::Disk(_))), Err(true));

    fs::write(&file, &bytes).unwrap();
    assert_eq!(add(&mut forks, &next), Ok(true));
    assert!(*forks.state() == ours && forks.failed().is_none());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_header_no_one_has_is_no_failed_read_and_a_spoiled_record_is() {
    let dir = dir("headers-spoiled");
    let (mut forks, _) = settling(&dir, 27);
    forks.save().unwrap();
    let (id, file) = (forks.at(4).unwrap(), dir.join("headers/active"));
    let alike: Digest = std::array::from_fn(|at| if at < 8 { id[at] } else { !id[at] });
    assert!(forks.header(&alike).is_none() && forks.failed().is_none(), "the same first bytes, and another ID");
    let mut bytes = fs::read(&file).unwrap();
    bytes[4 * RECORD + 80] ^= 1;
    fs::write(&file, bytes).unwrap();
    assert!(forks.header(&id).is_none());
    assert_eq!(forks.failed(), Some(ErrorKind::InvalidData));
    forks.anew();
    assert!(forks.failed().is_none());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_snapshot_with_every_header_is_still_read() {
    let dir = dir("headers-whole");
    let (mut forks, mut ours) = start(&dir, 30);
    forks.save().unwrap();
    assert_eq!((forks.active.settled(), forks.blocks.len()), (0, 30), "none is final");
    drop(forks);
    let snapshot = fs::read(dir.join("snapshot")).unwrap();
    // As a build from before the files wrote it: without the two numbers of blocks in them.
    fs::write(dir.join("snapshot"), [&WHOLE.to_le_bytes()[..], &snapshot[4..8], &snapshot[24..]].concat()).unwrap();
    let mut forks = open(&dir);
    assert!(*forks.state() == ours);
    goes_on(&mut forks, &mut ours, 1);
    forks.save().unwrap();
    assert_eq!((forks.active.settled(), forks.blocks.len()), (31 - KEEP, KEEP));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_archive_node_builds_its_chain_again_over_the_headers_in_the_files() {
    let dir = dir("headers-archive");
    let archive = || Forks::open(&dir, true, Machine::here().into(), |_| true).unwrap();
    let (mut all, mut ours) = (archive(), State::default());
    for b in mine(&mut ours, 5, 0) {
        let _ = add(&mut all, &b);
    }
    let last = all.at(2).unwrap();
    assert_eq!(finish(&mut all, &last), Ok(Finished::Final(false)));
    let mut theirs = ours.clone();
    for b in mine(&mut ours, 2 * KEEP, 0) {
        assert_eq!(add(&mut all, &b), Ok(true));
    }
    all.save().unwrap();
    assert_eq!(all.active.settled(), 2, "those before the last final one");

    // Its first blocks cannot be read: it stays as it was.
    let (file, away) = (dir.join("0000000000.blocks"), dir.join("away"));
    fs::rename(&file, &away).unwrap();
    let mut rival = mine(&mut theirs, 2 * KEEP + 2, 1);
    let heaviest = rival.pop().unwrap();
    let taken: Vec<_> = rival.iter().map(|b| add(&mut all, b)).collect();
    assert_eq!(taken.last(), Some(&Err(Refused::Disk(ErrorKind::NotFound))));
    assert!(*all.state() == ours && all.at(all.active.len() - 1) == Some(ours.tip()));
    fs::rename(&away, &file).unwrap();
    assert_eq!(add(&mut all, &heaviest), Ok(true));
    assert!(*all.state() == theirs, "from its first block");
    drop(all);
    assert!(*archive().state() == theirs);
    fs::remove_dir_all(&dir).unwrap();
}
