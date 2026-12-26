//! The commands that make an NFT any wallet shows (`nft::Form`): its files, each put under its name in a folder that is
//! then served as it is (`nft-file`), and the NFT itself (`nft-make`).

use super::items::{carrying, open, paying};
use super::{random, short};
use hash::Digest;
use keys::Seed;
use login::hex;
use nft::{Card, FILE, Form, PICTURES, Picture};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Error, Read};
use std::path::Path;
use tx::{Asset, TOutput, Tx};
use wallet::told::{Did, alike};
use wallet::{Ledger, Paid, Public, coins, t_text};

/// The address whose coin makes the wallet's NFTs, the first: their issuer, the same for all of them, which is what
/// tells them from another's with the same card.
const MAKER: u32 = 0;

/// `nft-file <folder> <file>...` puts each file, a picture or a card, into the folder under its name and says it. A card
/// goes in after the pictures it names, so a folder never has one without them. A picture that holds more than is seen is
/// refused: a camera's notes say where and when it was taken, and a file is there for good.
pub fn put(folder: &str, files: &[&str]) -> io::Result<()> {
    let folder = Path::new(folder);
    std::fs::create_dir_all(folder)?;
    for file in files {
        let bytes = read(Path::new(file))?;
        let name = nft::name(&bytes).ok_or_else(|| Error::other(format!("{file}: a file has 1 to {FILE} bytes")))?;
        let is = if let Some(picture) = nft::picture(&bytes) {
            bare(file, picture)?.kind
        } else {
            let none = "neither a picture (PNG, JPEG, WebP; 2,048 pixels wide and high at most) nor a card with a name and an image";
            let card = Card::read(&bytes).ok_or_else(|| Error::other(format!("{file}: {none}")))?;
            pictured(folder, &card)?;
            "card"
        };
        std::fs::write(folder.join(hex(&name)), &bytes)?;
        println!("{} {is} {file}", hex(&name));
    }
    Ok(())
}

/// `nft-make <folder> <card's name> <number> [<address>]` makes the NFT of that number with the card in the folder, whose
/// files are found at the address, for this wallet's public address 0, which is its issuer and pays for it.
pub fn made(rest: &[&str], seed: &Seed, ledger: &Ledger) -> io::Result<(Tx, u64, Paid)> {
    let (folder, card, number, from) = match rest {
        [folder, card, number] => (folder, card, number, ""),
        [folder, card, number, from] => (folder, card, number, *from),
        _ => return super::usage(),
    };
    let height = ledger.end.height;
    if !(tx::ASSETS_FROM..).contains(&height) {
        return Err(Error::other("this network's blocks do not carry NFTs yet"));
    }
    let name = login::bytes(card).and_then(|name| name.try_into().ok());
    let name: Digest = name.ok_or_else(|| Error::other("a card's name is 128 hex digits, as nft-file says it"))?;
    let card = Card::read(&kept(Path::new(folder), &name)?).ok_or_else(|| Error::other("that file is no card"))?;
    pictured(Path::new(folder), &card)?;
    let form = Form { kind: 0, number: super::number(number)?, card: name, from: from.into() };
    let data =
        form.data(&[]).ok_or_else(|| Error::other("the address is https://, a site and a path that ends with /"))?;
    let home = *ledger.t_addrs.first().ok_or(io::ErrorKind::InvalidData)?;
    let thing = Asset::Object { issuer: home, marks: 0, data };
    let deposit = thing.deposit();
    let ours: Vec<Public> = ledger.loose().filter(|coin| coin.address == MAKER).cloned().collect();
    let (paid, fee) = paying(ledger, &ours, &[], (carrying(&thing, height), false), deposit).map_err(|_| {
        let waits = ledger.public.iter().filter(|coin| coin.address == MAKER).count() > ours.len();
        let none = || Error::other("too little at this wallet's public address 0, whose coins make its NFTs");
        if waits { short(ledger) } else { none() }
    })?;
    let tx =
        wallet::carry(seed, &paid, thing, (TOutput { value: deposit, t_addr: home }, home), (fee, height), *random()?);
    let tx = tx.ok_or_else(|| Error::other("the coins do not make this NFT"))?;
    println!("makes NFT {number} of {}: {}", t_text(&home), card.name);
    println!("it holds {} NLZ, and the fee is {}", coins(deposit), coins(tx.fee));
    Ok(open(tx, &home, deposit))
}

/// Whether each thing `tx` makes is the only one of its kind and number of this wallet's, by what became of the others and
/// what the transactions `sent` and not mined yet do: nobody could tell two of one number apart.
pub fn anew(tx: &Tx, ledger: &Ledger, sent: &[Vec<u8>]) -> io::Result<()> {
    let waiting: Vec<_> =
        sent.iter().filter_map(|sent| Tx::decode(sent)).flat_map(|tx| ledger.tells(&tx, None, 0)).collect();
    let was = |asset| {
        waiting
            .iter()
            .rev()
            .chain(ledger.history.iter().rev())
            .find(|told| told.asset.as_ref().is_some_and(|is| alike(is, asset)))
    };
    if tx.carried.iter().filter_map(|(_, asset)| was(asset)).any(|told| told.did != Did::Gone) {
        return Err(Error::other("this wallet has made the NFT of that number already"));
    }
    Ok(())
}

/// Whether every picture `card` may show is in `folder`, all of one width and height, and none of its NFTs draws more than a
/// wallet fetches.
fn pictured(folder: &Path, card: &Card) -> io::Result<()> {
    let (mut long, mut sizes) = (BTreeMap::new(), BTreeSet::new());
    for name in card.pictures() {
        let file = kept(folder, &name)?;
        let picture = nft::picture(&file).ok_or_else(|| Error::other(format!("{} is no picture", hex(&name))))?;
        let picture = bare(&hex(&name), picture)?;
        sizes.insert((picture.width, picture.height));
        long.insert(name, file.len());
    }
    if sizes.len() > 1 {
        return Err(Error::other(format!(
            "the pictures of a card have one width and height, and these have {sizes:?}"
        )));
    }
    let draws = card.draws(|name| long[name]);
    let much = || {
        Error::other(format!("one NFT of the card draws {draws} bytes of pictures, and at most {PICTURES} are shown"))
    };
    (draws <= PICTURES).then_some(()).ok_or_else(much)
}

/// `picture`, the file `named`, if nothing lies in it that no one sees.
fn bare(named: &str, picture: Picture) -> io::Result<Picture> {
    if picture.notes.is_empty() {
        return Ok(picture);
    }
    let notes = picture.notes.join(", ");
    Err(Error::other(format!("{named}: it holds more than the picture: {notes}. Save it again without that")))
}

/// The file named `name` in `folder`, whose bytes give that name.
fn kept(folder: &Path, name: &Digest) -> io::Result<Vec<u8>> {
    let path = folder.join(hex(name));
    let file = read(&path)?;
    let same = nft::name(&file).as_ref() == Some(name);
    same.then_some(file).ok_or_else(|| Error::other(format!("{}: not the file of that name", path.display())))
}

/// The file at `path`, or a byte more than a file has of a longer one.
fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = vec![];
    let file = std::fs::File::open(path).map_err(|e| Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    file.take(FILE as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::folder;
    use wallet::told::Told;

    /// A PNG of `side` by `side` pixels, as far as anyone looks before it is opened, with a chunk `name` in it of `long` bytes.
    fn png(side: u8, name: [u8; 4], long: usize) -> Vec<u8> {
        let chunk = |name: &[u8], data: &[u8]| {
            [&u32::try_from(data.len()).unwrap().to_be_bytes(), name, data, &[0; 4]].concat()
        };
        let head = chunk(b"IHDR", &[0, 0, 0, side, 0, 0, 0, side, 8, 6, 0, 0, 0]);
        [&b"\x89PNG\r\n\x1a\n"[..], &head, &chunk(&name, &vec![0; long]), &chunk(b"IEND", &[])].concat()
    }

    fn said<T>(made: io::Result<T>) -> String {
        made.err().map_or_else(String::new, |e| e.to_string())
    }

    #[test]
    fn an_nft_is_made_with_every_file_its_card_names() {
        let (seed, dir) = ([7; 32], folder("coin-nft"));
        let (from, to) = (dir.join("mine"), dir.join("served"));
        std::fs::create_dir_all(&from).unwrap();
        let at = |name: &str| from.join(name).to_str().unwrap().to_owned();
        let boat = png(9, *b"IDAT", 7);
        let (picture, card) = (hex(&nft::name(&boat).unwrap()), at("card.json"));
        let written = format!(r#"{{"name":"Boat","image":"{picture}"}}"#);
        std::fs::write(at("boat.png"), &boat).unwrap();
        std::fs::write(&card, &written).unwrap();
        std::fs::write(at("page.html"), "<html>").unwrap();
        std::fs::write(at("long.png"), png(9, *b"IDAT", FILE)).unwrap();
        let served = to.to_str().unwrap();
        assert!(said(put(served, &[&card])).contains(&picture), "the card before its picture");
        assert!(said(put(served, &[&at("page.html")])).contains("neither a picture"));
        assert!(said(put(served, &[&at("long.png")])).contains("a file has 1 to"));
        assert_eq!(std::fs::read_dir(&to).unwrap().count(), 0, "nothing refused is put there");
        put(served, &[&at("boat.png"), &card]).unwrap();
        assert_eq!(std::fs::read(to.join(&picture)).unwrap(), boat);

        let mut ledger = Ledger::new(wallet::Viewer::new(&seed, 1));
        ledger.t_addrs = [0, 1].map(|index| keys::t_address(&keys::transparent(&seed, index))).to_vec();
        let coin = |address: u32, value| Public { tx: [address.to_le_bytes()[0] + 1; 64], index: 0, address, value };
        ledger.public = vec![coin(1, 9 * money::COIN)];
        ledger.end.height = 5;
        let name = nft::name(written.as_bytes()).unwrap();
        let (named, url) = (hex(&name), "https://files.example/boats/");
        let make = |ledger: &Ledger, rest: &[&str]| made(&[&[served], rest].concat(), &seed, ledger);
        if !(tx::ASSETS_FROM..).contains(&5) {
            assert!(said(make(&ledger, &[&named, "412", url])).contains("do not carry"));
            return std::fs::remove_dir_all(&dir).unwrap();
        }
        assert!(
            said(make(&ledger, &[&named, "412", url])).contains("public address 0"),
            "another address pays for none"
        );
        ledger.public.push(coin(0, tx::asset::DEPOSIT));
        assert!(said(make(&ledger, &[&named, "412", url])).contains("public address 0"), "the deposit and no fee");
        ledger.public[1].value = money::COIN;
        let (tx, _, paid) = make(&ledger, &[&named, "412", url]).unwrap();
        let home = ledger.t_addrs[0];
        let [(0, Asset::Object { issuer, marks: 0, data })] = &tx.carried[..] else { panic!("one object") };
        let form = Form { kind: 0, number: 412, card: name, from: url.into() };
        assert_eq!((*issuer, Form::read(data)), (home, Some((form, &[][..]))));
        assert_eq!((tx.t_outputs[0].value, paid.fee), (tx.carried[0].1.deposit(), tx.fee));
        assert!(tx.t_outputs.iter().all(|out| out.t_addr == home), "the change makes the next");
        assert!(matches!(&tx.t_inputs[..], [input] if input.tx == [1; 64] && input.authorized(&home, &tx.id(), 5, 5)));
        assert_eq!(tx.t_outputs.iter().map(|out| out.value).sum::<u64>() + tx.fee, money::COIN);
        assert!(tx.fee >= tx::fee_floor(2, tx.encode().len()), "{} for {} bytes", tx.fee, tx.encode().len());

        // One of the number is all there is, be it on its way, held or given away, and until it is no more.
        let kept = [tx.encode()];
        assert!(anew(&tx, &ledger, &[]).is_ok() && said(anew(&tx, &ledger, &kept)).contains("already"));
        let other = make(&ledger, &[&named, "413"]).unwrap().0;
        assert!(anew(&other, &ledger, &kept).is_ok());
        let told = ledger.tells(&tx, None, 6).remove(0);
        for (did, free) in [(Did::Made, false), (Did::Given, false), (Did::Gone, true)] {
            ledger.history.push(Told { did, ..told.clone() });
            assert_eq!((anew(&tx, &ledger, &[]).is_ok(), anew(&other, &ledger, &[]).is_ok()), (free, true), "{did:?}");
        }

        let bare = make(&ledger, &[&named, "412"]).unwrap().0;
        assert!(matches!(&bare.carried[0].1, Asset::Object { data, .. } if data.len() == 74), "of no address");
        for (rest, why) in [
            (&[&*named, "412", "http://files.example/"][..], "the address is"),
            (&[&named[2..], "412", url], "128 hex digits"),
            (&[&*picture, "412", url], "no card"),
            (&[&*named, "-1", url], ""),
        ] {
            assert!(make(&ledger, rest).is_err() && said(make(&ledger, rest)).contains(why), "{rest:?}");
        }
        ledger.sent.push(wallet::Sent::of(&tx, 5));
        assert!(said(make(&ledger, &[&named, "413", url])).contains("until your last"), "its change waits for it");
        ledger.sent.clear();
        std::fs::write(to.join(&picture), png(9, *b"IDAT", 8)).unwrap();
        assert!(said(make(&ledger, &[&named, "412", url])).contains("not the file of that name"));
        std::fs::remove_file(to.join(&picture)).unwrap();
        assert!(said(make(&ledger, &[&named, "412", url])).contains(&picture), "a picture that is gone");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_picture_with_notes_and_a_card_no_wallet_shows_are_refused() {
        let dir = folder("coin-nft-notes");
        let served = dir.to_str().unwrap();
        let puts = |name: &str, bytes: &[u8]| {
            let at = dir.join(name);
            std::fs::write(&at, bytes).unwrap();
            put(served, &[at.to_str().unwrap()]).map(|()| hex(&nft::name(bytes).unwrap()))
        };
        let why = said(puts("home.png", &png(9, *b"eXIf", 7)));
        assert!(why.contains("home.png") && why.contains("eXIf"), "{why}");
        let [one, other] = [9, 8].map(|side| puts("boat.png", &png(side, *b"IDAT", 7)).unwrap());
        let large = puts("large.png", &png(9, *b"IDAT", FILE - 100)).unwrap();
        let card = |image: &str, layers: usize| {
            let layer = format!(r#"{{"bytes":[0],"images":{{"80":"{large}"}}}}"#);
            format!(r#"{{"name":"Boat","image":"{image}","layers":[{}]}}"#, vec![layer; layers].join(","))
        };
        assert!(said(puts("card.json", card(&other, 1).as_bytes())).contains("one width and height"));
        assert!(said(puts("card.json", card(&one, 9).as_bytes())).contains("draws"));
        puts("card.json", card(&one, 8).as_bytes()).unwrap();
        let hidden = png(9, *b"tEXt", 7);
        let name = hex(&nft::name(&hidden).unwrap());
        std::fs::write(dir.join(&name), &hidden).unwrap();
        assert!(said(puts("card.json", card(&name, 0).as_bytes())).contains("tEXt"), "put there by another program");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
