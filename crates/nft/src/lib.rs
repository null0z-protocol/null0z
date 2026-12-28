//! NFTs any wallet can show: the form an object's data begins with (`tx::Asset::Object`), what names a file, and what
//! the card says, the file an object names. No rule of the chain: an object with other data is as good there, and a
//! wallet then shows its number and its issuer alone. A wallet takes a file from anyone who has it, since the name says
//! whether it is the right one.

mod card;
mod draw;
mod picture;
mod table;

pub use card::{CARD, Card, Drawing, LAYERS, PICTURES, TABLES, TOLD, line};
pub use draw::{Canvas, DRAWN, Pixels, draw};
use hash::{Digest, Tag, hash};
pub use picture::{Picture, SIDE, picture};
pub use table::{Place, TABLE, Table};

/// Most bytes of a file.
pub const FILE: usize = 1 << 20;
/// How many kinds of thing one issuer can tell apart: a first byte above theirs is kept for a later form.
pub const KINDS: u8 = 64;
/// What the first byte of the data holds beside the kind: that the rest is in this form.
const CARDED: u8 = 128;
/// The bytes of the form before the address: the kind, the number, the card's name and the address's length.
const HEAD: usize = 74;
/// The bytes of a file hashed as one: who has the name alone can check any one piece, with the hashes beside its way up.
const PIECE: usize = 1024;

/// What an NFT's data begins with. The issuer's own bytes follow, and wallets leave them alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Form {
    /// Which of the issuer's kinds of thing it is, below [`KINDS`].
    pub kind: u8,
    /// Which one: a site's request names a thing by its number, in the same place as in data of no form.
    pub number: u64,
    /// The name of its card.
    pub card: Digest,
    /// Where its files are, `https://` and a path that ends with a slash, after which goes a file's name in hex; or
    /// nothing.
    pub from: String,
}

impl Form {
    /// The form `data` begins with, and the issuer's own bytes after it.
    #[must_use]
    pub fn read(data: &[u8]) -> Option<(Self, &[u8])> {
        let (head, rest) = data.split_first_chunk::<HEAD>()?;
        let kind = head[0].checked_sub(CARDED).filter(|kind| *kind < KINDS)?;
        let (from, own) = rest.split_at_checked(head[HEAD - 1].into())?;
        let from = std::str::from_utf8(from).ok().filter(|from| from.is_empty() || address(from))?;
        let (number, card) = (u64::from_le_bytes(*head[1..].first_chunk()?), *head[9..].first_chunk()?);
        Some((Self { kind, number, card, from: from.into() }, own))
    }

    /// The data that begins with this and has `own` after it, or `None` if no wallet would read it so.
    #[must_use]
    pub fn data(&self, own: &[u8]) -> Option<Vec<u8>> {
        let long = u8::try_from(self.from.len()).ok()?;
        let head = [&[self.kind | CARDED][..], &self.number.to_le_bytes(), &self.card, &[long]].concat();
        let data = [&head, self.from.as_bytes(), own].concat();
        let reads = data.len() <= tx::DATA && Self::read(&data).is_some_and(|read| read == (self.clone(), own));
        reads.then_some(data)
    }
}

/// Whether `from` is a site's name and a path on it that ends with a slash.
fn address(from: &str) -> bool {
    let site = from.match_indices('/').nth(2).map(|(at, _)| from.split_at(at));
    site.is_some_and(|(site, path)| login::site(site) && login::path(path) && path.ends_with('/'))
}

/// The name of `file`, or `None` for one of no bytes or more than [`FILE`]: the hash of its length and of the top of the
/// tree over its pieces of 1,024 bytes, in which one left over goes up as it is.
#[must_use]
pub fn name(file: &[u8]) -> Option<Digest> {
    let long = u64::try_from(file.len()).ok().filter(|_| (1..=FILE).contains(&file.len()))?;
    let mut row: Vec<Digest> = file.chunks(PIECE).map(|piece| hash(Tag::File, &[piece])).collect();
    while row.len() > 1 {
        let up = |pair: &[Digest]| if let [left, right] = pair { hash(Tag::File, &[left, right]) } else { pair[0] };
        row = row.chunks(2).map(up).collect();
    }
    Some(hash(Tag::File, &[&long.to_le_bytes(), row.first()?]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boat() -> Form {
        Form { kind: 3, number: 412, card: [7; 64], from: "https://files.example/boats/".into() }
    }

    #[test]
    fn data_is_read_as_it_was_written_with_the_issuers_own_bytes_after_it() {
        let data = boat().data(&[1, 2]).unwrap();
        assert_eq!(data[..9], [131, 156, 1, 0, 0, 0, 0, 0, 0], "the kind and the number, where a site's request looks");
        assert_eq!((&data[9..73], data[73], &data[74..102]), (&[7; 64][..], 28, boat().from.as_bytes()));
        assert_eq!(Form::read(&data), Some((boat(), &[1, 2][..])));
        let thing = tx::Asset::Object { issuer: [1; 48], marks: 0, data };
        assert_eq!((login::number(&thing), login::kind(&thing)), (Some(412), Some(([1; 48], 0, 131))));
        let bare = Form { from: String::new(), ..boat() };
        assert_eq!(bare.data(&[]).unwrap().len(), HEAD);
        assert_eq!(bare.data(&[0; tx::DATA - HEAD]).map(|data| data.len()), Some(tx::DATA));
        assert_eq!(bare.data(&[0; tx::DATA - HEAD + 1]), None, "more than an object says");
    }

    #[test]
    fn data_of_another_form_is_no_nfts() {
        let data = boat().data(&[]).unwrap();
        for long in 0..data.len() {
            assert_eq!(Form::read(&data[..long]), None, "{long} bytes");
        }
        for first in [0, 1, 127, 192, 255] {
            assert_eq!(Form::read(&[&[first][..], &data[1..]].concat()), None, "{first}");
        }
        assert!(Form { kind: KINDS, ..boat() }.data(&[]).is_none() && Form { kind: 131, ..boat() }.data(&[]).is_none());
        let elsewhere = [
            "https://files.example",
            "https://files.example/boats",
            "http://files.example/",
            "https://10.0.0.1/",
            "https://files.example/../",
            "https://files.example//",
            "https://files.example/?a=/",
            "files",
            "a/b/c/",
        ];
        for from in elsewhere {
            assert_eq!(Form { from: from.into(), ..boat() }.data(&[]), None, "{from}");
        }
        assert!(Form { from: "https://files.example/".into(), ..boat() }.data(&[]).is_some());
    }

    /// Names from another program's reading of the same words: pycryptodome 4.7.0.
    #[test]
    fn a_file_has_the_name_another_program_gives_it() {
        let file = |long| (0..long).map(|at: usize| u8::try_from(at % 251).unwrap()).collect::<Vec<_>>();
        for (long, starts) in NAMES {
            assert_eq!(login::hex(&name(&file(long)).unwrap()), starts, "{long} bytes");
        }
        assert!(name(&[]).is_none() && name(&file(FILE + 1)).is_none());
    }

    #[rustfmt::skip]
    const NAMES: [(usize, &str); 7] = [
        (1, "19d1a90d07544dd627ecbc024e271ad45f37e35d0e661b9f8a2049b4f9910982ee3416070e825ab9d75e965c337f8ecd2ca072ed4af0915c196a4c2587506ffd"),
        (1024, "9dd33eccc689181e734c92c53c91984cd84164452ab2ed55941b2624b9c1298b45e67dc54101aee894f8fbe4686fc3da5fe3fe31c34feeee7e33e5c3f6cf5200"),
        (1025, "ad302efc1a96c3878952b17758456b73069db294904f3c9d665df9c93967626c51dd43c418e09f30ba8d57e698f611b8598b924e2155fbd7b11e9b7705732a08"),
        (3000, "a2aa82e66d1f16fa9566d9e4dfb9c4160f97543182b7fa27950f36bcb6a51253b748c260eece4b3431612067ef3446e9fa43923f6cb4bbb3b7d63ed258bffd81"),
        (3072, "4ec22089d77cbd5e4678cac2108d87231c020760ef7613d9c3d16ace84767b3c4e919297f9cfc3e875db62e79eee4756abefac4632c8e460b4fdc21b623e0bc5"),
        (5127, "3fb1ac9ed94de2e539b8bcb63f39e44c4f580482dc940754b38a8489e2ab1929e6cd573052ad9095a563f058aea45bb5776a608029864af85177a2698c5dadad"),
        (1_048_576, "ff4b06a083ae1723b74f31b33b5cf0647071c07e67fcf60d9e798c6522af0f6f714b1bb3a9faa0e89ba510327b5f8cd8d19dab3dde1df11a66204faf25bea232"),
    ];
}
