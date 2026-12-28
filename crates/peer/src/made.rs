//! A relay's block as nodes pass it on (spec: "Final blocks", "Relays make the blocks"): with its payments' IDs and
//! hashes in place of the payments, since a node that relayed them holds them already, and asks for the few it lacks.

use super::{BATCH, HEADER, Message, PLACES, places, read_pieces};
use chain::Header;
use hash::Digest;
use state::Block;
use tx::Tx;

/// A relay's block without its payments, and what stands for them.
pub struct Made {
    /// The block, with no payments in it.
    pub block: Block,
    /// Of each of its payments, in their order, the ID, by which a node finds one that waits there, and the hash by
    /// which the block's root has it (`state::leaf`). An ID is only a hint: the root says nothing of it.
    pub txs: Vec<(Digest, Digest)>,
}

impl Made {
    /// The form in which `block` is passed on.
    #[must_use]
    pub fn of(block: Block) -> Made {
        let txs = block.txs.iter().map(|tx| (tx.id(), state::leaf(tx))).collect();
        Made { block: Block { txs: vec![], ..block }, txs }
    }

    /// Whether all of it is what the block's header says: false for what no honest node passes on.
    #[must_use]
    pub fn rooted(&self) -> bool {
        self.block.rooted_by(&self.txs.iter().map(|(_, leaf)| *leaf).collect::<Vec<_>>())
    }

    /// Its bytes: how many payments there are, the ID and the hash of each, and the block.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let count = u32::try_from(self.txs.len()).unwrap_or(0).to_le_bytes();
        let txs: Vec<u8> = self.txs.iter().flat_map(|(id, leaf)| [*id, *leaf].concat()).collect();
        [&count[..], &txs, &self.block.encode()].concat()
    }

    /// What [`Made::encode`] wrote, or `None` if it is none of a relay's, or of more payments than one holds.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Made> {
        let (count, rest) = b.split_first_chunk()?;
        let count = usize::try_from(u32::from_le_bytes(*count)).ok().filter(|count| *count <= state::HELD)?;
        let (txs, block) = rest.split_at_checked(count * size_of::<[Digest; 2]>())?;
        let block = Block::decode(block).filter(|block| block.txs.is_empty() && block.header.difficulty == 0)?;
        let of = |two: &[u8; 128]| Some((two[..64].try_into().ok()?, two[64..].try_into().ok()?));
        Some(Made { block, txs: txs.as_chunks().0.iter().map(of).collect::<Option<_>>()? })
    }
}

/// The message of `kind`, one of those about relays' blocks, that `body` is.
pub(super) fn read(kind: u8, body: &[u8]) -> Option<Message> {
    let headers = body.as_chunks::<HEADER>();
    Some(match kind {
        50 if body.len() <= tx::BLOCK => Message::Made(Box::new(Made::decode(body)?)),
        51 => Message::GetMade(body.try_into().ok()?),
        52 => places(body).map(|(id, places)| Message::GetPayments(id, places))?,
        53 if body.len() == size_of::<Digest>() => Message::Payments(body.try_into().ok()?, vec![]),
        53 if body.len() <= tx::BLOCK + tx::PROOFS + 68 * PLACES => {
            let (id, txs) = read_pieces(body)?;
            Message::Payments(id, txs.iter().map(|tx| Tx::decode(tx)).collect::<Option<_>>()?)
        }
        54 => Message::GetRan(body.try_into().ok()?),
        55 if headers.1.is_empty() && headers.0.len() <= BATCH => {
            Message::Ran(headers.0.iter().map(|header| Header::decode(&mut &header[..])).collect::<Option<_>>()?)
        }
        56 => {
            let (place, link) = body.split_first_chunk()?;
            Message::Place(u64::from_le_bytes(*place), Box::new(link.try_into().ok()?))
        }
        _ => return None,
    })
}
